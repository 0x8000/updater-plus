use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};

use super::archive::{fastcdc_saved_percent, synthetic_binary_blob};
use crate::deb::{repack_deb, repack_deb_with_spool};

pub(super) fn write_test_deb(
    path: &Path,
    control_name: &str,
    control: &[u8],
    data_tar_name: &str,
    data_payload: &[u8],
) {
    let mut out = Vec::new();
    out.extend_from_slice(b"!<arch>\n");
    for (name, body) in [
        ("debian-binary", b"2.0\n".as_slice()),
        (control_name, control),
        (data_tar_name, data_payload),
    ] {
        let hdr = format!(
            "{name:<16}1700000000  0     0     100644  {:<10}`\n",
            body.len()
        );
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    std::fs::write(path, out).expect("write deb");
}

pub(super) fn parse_test_ar(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    assert_eq!(&raw[..8], b"!<arch>\n");
    let mut pos = 8usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        let header = &raw[pos..pos + 60];
        assert_eq!(&header[58..60], b"`\n", "ar header terminator");
        let name = std::str::from_utf8(&header[0..16])
            .expect("name")
            .trim_end()
            .trim_end_matches('/')
            .to_string();
        let mtime = std::str::from_utf8(&header[16..28]).expect("mtime").trim();
        let uid = std::str::from_utf8(&header[28..34]).expect("uid").trim();
        let gid = std::str::from_utf8(&header[34..40]).expect("gid").trim();
        let mode = std::str::from_utf8(&header[40..48]).expect("mode").trim();
        assert_eq!((mtime, uid, gid, mode), ("0", "0", "0", "100644"));
        let sz: usize = std::str::from_utf8(&header[48..58])
            .expect("sz")
            .trim()
            .parse()
            .expect("parse sz");
        let body_start = pos + 60;
        let body_end = body_start + sz;
        out.push((name, raw[body_start..body_end].to_vec()));
        if sz % 2 == 1 {
            assert_eq!(raw[body_end], b'\n', "odd-sized ar member must have LF pad");
        }
        pos = body_end + (sz & 1);
    }
    out
}

#[test]
fn repack_deb_preserves_control_setuid_reorders_hardlinks_and_enables_blockmap_reuse() {
    let temp = tempfile::tempdir().expect("temp dir");
    let control = b"fake-control-tar-gz-bytes";
    let large_lib = synthetic_binary_blob(450_000, 321);

    let build_solid_data = |app_bytes: &[u8]| {
        let gz = GzBuilder::new()
            .mtime(1_700_000_000)
            .write(Vec::new(), Compression::best());
        let mut tar = tar::Builder::new(gz);

        // Place hardlink BEFORE its target to verify repack-deb orders non-hardlinks first.
        let mut link_hdr = tar::Header::new_gnu();
        link_hdr.set_entry_type(tar::EntryType::Link);
        link_hdr.set_mode(0o755);
        link_hdr.set_mtime(1_700_000_001);
        link_hdr.set_uid(1000);
        link_hdr.set_gid(1000);
        link_hdr.set_size(0);
        tar.append_link(&mut link_hdr, "usr/bin/a-alias", "usr/bin/app")
            .expect("append hardlink");

        let mut app_hdr = tar::Header::new_gnu();
        app_hdr.set_entry_type(tar::EntryType::Regular);
        app_hdr.set_mode(0o755);
        app_hdr.set_mtime(1_700_000_002);
        app_hdr.set_uid(1000);
        app_hdr.set_gid(1000);
        app_hdr.set_size(app_bytes.len() as u64);
        tar.append_data(&mut app_hdr, "usr/bin/app", Cursor::new(app_bytes))
            .expect("append app");

        let mut suid_hdr = tar::Header::new_gnu();
        suid_hdr.set_entry_type(tar::EntryType::Regular);
        suid_hdr.set_mode(0o4755);
        suid_hdr.set_mtime(1_700_000_003);
        suid_hdr.set_uid(1000);
        suid_hdr.set_gid(1000);
        suid_hdr.set_size(4);
        tar.append_data(&mut suid_hdr, "usr/lib/sandbox", Cursor::new(b"suid"))
            .expect("append setuid");

        let mut lib_hdr = tar::Header::new_gnu();
        lib_hdr.set_entry_type(tar::EntryType::Regular);
        lib_hdr.set_mode(0o644);
        lib_hdr.set_mtime(1_700_000_004);
        lib_hdr.set_uid(1000);
        lib_hdr.set_gid(1000);
        lib_hdr.set_size(large_lib.len() as u64);
        tar.append_data(&mut lib_hdr, "usr/lib/libcore.so", Cursor::new(&large_lib))
            .expect("append large lib");

        tar.into_inner().expect("inner").finish().expect("gz")
    };

    let solid_v1 = temp.path().join("v1_solid.deb");
    let solid_v2 = temp.path().join("v2_solid.deb");
    write_test_deb(
        &solid_v1,
        "control.tar.gz",
        control,
        "data.tar.gz",
        &build_solid_data(b"app-v1"),
    );
    write_test_deb(
        &solid_v2,
        "control.tar.gz",
        control,
        "data.tar.gz",
        &build_solid_data(b"app-v2-changed"),
    );

    let repacked_v1 = temp.path().join("v1_repacked.deb");
    let repacked_v2 = temp.path().join("v2_repacked.deb");
    let spilled_v2 = temp.path().join("v2_spilled.deb");
    repack_deb(&solid_v1, &repacked_v1).expect("repack v1");
    repack_deb(&solid_v2, &repacked_v2).expect("repack v2");
    // Force disk spillover (1 KiB spool threshold on a 450 KiB payload) and verify byte parity.
    repack_deb_with_spool(&solid_v2, &spilled_v2, 1024).expect("repack v2 spilled");

    let before_inplace = std::fs::read(&repacked_v2).expect("read v2");
    assert_eq!(
        std::fs::read(&spilled_v2).expect("read spilled"),
        before_inplace,
        "on-disk spooled repack-deb must match default spool byte-for-byte"
    );
    repack_deb(&repacked_v2, &repacked_v2).expect("repack in-place");
    assert_eq!(std::fs::read(&repacked_v2).expect("after"), before_inplace);

    let solid_saved = fastcdc_saved_percent(
        &std::fs::read(&solid_v1).expect("s1"),
        &std::fs::read(&solid_v2).expect("s2"),
    );
    let repacked_saved =
        fastcdc_saved_percent(&std::fs::read(&repacked_v1).expect("r1"), &before_inplace);
    assert!(
        solid_saved < 5.0,
        "solid .deb should lose reuse on early binary edit, got {solid_saved:.2}%"
    );
    assert!(
        repacked_saved > 65.0,
        "repacked .deb must achieve high blockmap reuse, got {repacked_saved:.2}%"
    );

    let members = parse_test_ar(&before_inplace);
    let member_names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        member_names,
        vec!["debian-binary", "control.tar.gz", "data.tar.gz"]
    );
    assert_eq!(members[0].1, b"2.0\n");
    assert_eq!(members[1].1, control);

    let mut tar = tar::Archive::new(GzDecoder::new(Cursor::new(&members[2].1)));
    let mut order = Vec::new();
    let mut suid_mode = 0u32;
    let mut seen_app = Vec::new();
    let mut seen_suid = Vec::new();
    let mut seen_lib = Vec::new();
    let mut seen_link_target = None;
    for entry in tar.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        assert_eq!(entry.header().mtime().expect("mtime"), 0);
        assert_eq!(entry.header().uid().expect("uid"), 0);
        assert_eq!(entry.header().gid().expect("gid"), 0);
        assert_eq!(entry.header().username().expect("user"), Some(""));
        assert_eq!(entry.header().groupname().expect("group"), Some(""));
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        if path == "usr/bin/app" {
            entry.read_to_end(&mut seen_app).expect("read app");
        } else if path == "usr/lib/sandbox" {
            suid_mode = entry.header().mode().expect("mode");
            entry.read_to_end(&mut seen_suid).expect("read suid");
        } else if path == "usr/lib/libcore.so" {
            entry.read_to_end(&mut seen_lib).expect("read lib");
        } else if path == "usr/bin/a-alias" {
            assert!(entry.header().entry_type().is_hard_link());
            seen_link_target = entry
                .link_name()
                .expect("link")
                .map(|p| p.to_string_lossy().into_owned());
        }
        order.push((path, entry.header().entry_type().is_hard_link()));
    }
    let app_idx = order
        .iter()
        .position(|(p, is_link)| p == "usr/bin/app" && !is_link)
        .expect("app");
    let link_idx = order
        .iter()
        .position(|(p, is_link)| p == "usr/bin/a-alias" && *is_link)
        .expect("hardlink");
    assert!(
        app_idx < link_idx,
        "non-hardlink target must precede hardlink: {order:?}"
    );
    assert_eq!(suid_mode & 0o7777, 0o4755, "setuid bit must be preserved");
    assert_eq!(seen_app, b"app-v2-changed");
    assert_eq!(seen_suid, b"suid");
    assert_eq!(seen_lib, large_lib);
    assert_eq!(seen_link_target.as_deref(), Some("usr/bin/app"));
}

#[test]
fn repack_deb_handles_uncompressed_data_tar_trailing_slashes_and_rejects_invalid_inputs() {
    let temp = tempfile::tempdir().expect("temp dir");
    let control = b"control-bytes";

    let mut tar_builder = tar::Builder::new(Vec::new());
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_mode(0o644);
    hdr.set_size(5);
    tar_builder
        .append_data(&mut hdr, "usr/share/readme", Cursor::new(b"hello"))
        .expect("append");
    let plain_tar = tar_builder.into_inner().expect("finish tar");

    let plain_deb = temp.path().join("plain.deb");
    write_test_deb(
        &plain_deb,
        "control.tar.gz",
        control,
        "data.tar/",
        &plain_tar,
    );
    let repacked = temp.path().join("plain_repacked.deb");
    repack_deb(&plain_deb, &repacked).expect("repack uncompressed data.tar");

    let members = parse_test_ar(&std::fs::read(&repacked).expect("read"));
    let data_gz = &members
        .iter()
        .find(|(n, _)| n == "data.tar.gz")
        .expect("data.tar.gz")
        .1;
    let mut archive = tar::Archive::new(GzDecoder::new(Cursor::new(data_gz)));
    let mut entries = archive.entries().expect("entries");
    let mut first = entries.next().expect("one entry").expect("entry");
    assert_eq!(
        first.path().expect("path").to_str(),
        Some("usr/share/readme")
    );
    let mut text = String::new();
    first.read_to_string(&mut text).expect("read");
    assert_eq!(text, "hello");

    // Unsupported data.tar.xz fails cleanly and leaves in-place input untouched.
    let xz_deb = temp.path().join("unsupported.deb");
    write_test_deb(
        &xz_deb,
        "control.tar.gz",
        control,
        "data.tar.xz",
        b"fake-xz",
    );
    let original_xz = std::fs::read(&xz_deb).expect("read xz");
    assert!(matches!(
        repack_deb(&xz_deb, &xz_deb),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("data.tar.xz")
    ));
    assert_eq!(std::fs::read(&xz_deb).expect("after"), original_xz);

    // Non-ar, missing data.tar*, and truncated ar inputs all fail explicitly.
    let bad_file = temp.path().join("not_ar.deb");
    std::fs::write(&bad_file, b"not-an-ar-archive").expect("write bad");
    assert!(matches!(
        repack_deb(&bad_file, &temp.path().join("out2.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("GNU ar")
    ));

    let no_data_deb = temp.path().join("no_data.deb");
    let mut no_data = b"!<arch>\n".to_vec();
    no_data.extend_from_slice(
        format!(
            "{:<16}0           0     0     100644  {:<10}`\n",
            "debian-binary", 4
        )
        .as_bytes(),
    );
    no_data.extend_from_slice(b"2.0\n");
    std::fs::write(&no_data_deb, &no_data).expect("write no_data");
    assert!(matches!(
        repack_deb(&no_data_deb, &temp.path().join("out3.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("data.tar*")
    ));

    let truncated_deb = temp.path().join("truncated.deb");
    std::fs::write(&truncated_deb, &original_xz[..original_xz.len() - 4]).expect("write trunc");
    assert!(matches!(
        repack_deb(&truncated_deb, &temp.path().join("out4.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("truncated")
    ));
}
