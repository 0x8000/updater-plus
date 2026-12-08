use std::io::{Cursor, ErrorKind, Read};

use flate2::read::GzDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use super::archive::synthetic_binary_blob;
use super::deb::{parse_test_ar, write_test_deb};
use crate::deb::repack_deb;

#[test]
fn repack_deb_converts_ubuntu_control_and_multi_frame_data_tar_zst_to_rsyncable_data_tar_gz() {
    let temp = tempfile::tempdir().expect("temp dir");
    let control = b"ubuntu-control-tar-zst-bytes!";
    let large_lib = synthetic_binary_blob(200_000, 777);

    let mut tar_builder = tar::Builder::new(Vec::new());

    // Include hardlink before target, directory, symlink, and setuid regular file.
    let mut link_hdr = tar::Header::new_gnu();
    link_hdr.set_entry_type(tar::EntryType::Link);
    link_hdr.set_mode(0o755);
    link_hdr.set_mtime(1_700_000_123);
    link_hdr.set_size(0);
    tar_builder
        .append_link(&mut link_hdr, "usr/bin/a-link", "usr/bin/app")
        .expect("append hardlink");

    let mut dir_hdr = tar::Header::new_gnu();
    dir_hdr.set_entry_type(tar::EntryType::Directory);
    dir_hdr.set_mode(0o755);
    dir_hdr.set_mtime(1_700_000_120);
    dir_hdr.set_size(0);
    tar_builder
        .append_data(&mut dir_hdr, "usr/share/myapp", std::io::empty())
        .expect("append dir");

    let mut sym_hdr = tar::Header::new_gnu();
    sym_hdr.set_entry_type(tar::EntryType::Symlink);
    sym_hdr.set_mode(0o777);
    sym_hdr.set_mtime(1_700_000_121);
    sym_hdr.set_size(0);
    tar_builder
        .append_link(&mut sym_hdr, "usr/bin/current", "app")
        .expect("append symlink");

    let mut app_hdr = tar::Header::new_gnu();
    app_hdr.set_entry_type(tar::EntryType::Regular);
    app_hdr.set_mode(0o4755);
    app_hdr.set_mtime(1_700_000_124);
    app_hdr.set_uid(500);
    app_hdr.set_gid(500);
    app_hdr.set_size(large_lib.len() as u64);
    tar_builder
        .append_data(&mut app_hdr, "usr/bin/app", Cursor::new(&large_lib))
        .expect("append app");

    let raw_tar = tar_builder.into_inner().expect("finish tar");
    let split = raw_tar.len() / 2;
    let mut zst_payload =
        compress_to_vec(Cursor::new(&raw_tar[..split]), CompressionLevel::Fastest);
    zst_payload.extend_from_slice(&compress_to_vec(
        Cursor::new(&raw_tar[split..]),
        CompressionLevel::Fastest,
    ));
    zst_payload.extend_from_slice(&0x184D_2A5Eu32.to_le_bytes());
    zst_payload.extend_from_slice(&6u32.to_le_bytes());
    zst_payload.extend_from_slice(b"seek6!");

    let zst_deb = temp.path().join("ubuntu.deb");
    write_test_deb(
        &zst_deb,
        "control.tar.zst",
        control,
        "data.tar.zst",
        &zst_payload,
    );

    let repacked = temp.path().join("ubuntu_repacked.deb");
    repack_deb(&zst_deb, &repacked).expect("repack data.tar.zst");

    let members = parse_test_ar(&std::fs::read(&repacked).expect("read repacked"));
    let member_names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        member_names,
        vec!["debian-binary", "control.tar.zst", "data.tar.gz"]
    );
    assert_eq!(members[0].1, b"2.0\n");
    assert_eq!(members[1].1, control);

    let mut archive = tar::Archive::new(GzDecoder::new(Cursor::new(&members[2].1)));
    let mut entries = Vec::new();
    let mut extracted_app = Vec::new();
    let mut hardlink_target = None;
    let mut symlink_target = None;
    for entry in archive.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        assert_eq!(entry.header().mtime().expect("mtime"), 0);
        assert_eq!(entry.header().uid().expect("uid"), 0);
        assert_eq!(entry.header().gid().expect("gid"), 0);
        assert_eq!(entry.header().username().expect("user"), Some(""));
        assert_eq!(entry.header().groupname().expect("group"), Some(""));
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        if path == "usr/bin/app" {
            assert_eq!(entry.header().mode().expect("mode") & 0o7777, 0o4755);
            entry.read_to_end(&mut extracted_app).expect("read app");
        } else if path == "usr/bin/a-link" {
            assert!(entry.header().entry_type().is_hard_link());
            hardlink_target = entry
                .link_name()
                .expect("hardlink target")
                .map(|p| p.to_string_lossy().into_owned());
        } else if path == "usr/bin/current" {
            assert!(entry.header().entry_type().is_symlink());
            symlink_target = entry
                .link_name()
                .expect("symlink target")
                .map(|p| p.to_string_lossy().into_owned());
        } else if path == "usr/share/myapp" {
            assert!(entry.header().entry_type().is_dir());
        }
        entries.push((path, entry.header().entry_type().is_hard_link()));
    }
    assert_eq!(
        entries,
        vec![
            ("usr/bin/app".to_string(), false),
            ("usr/bin/current".to_string(), false),
            ("usr/share/myapp".to_string(), false),
            ("usr/bin/a-link".to_string(), true),
        ]
    );
    assert_eq!(extracted_app, large_lib);
    assert_eq!(hardlink_target.as_deref(), Some("usr/bin/app"));
    assert_eq!(symlink_target.as_deref(), Some("app"));

    // Corrupt data.tar.zst fails with InvalidData and preserves in-place input intact.
    let corrupt_deb = temp.path().join("corrupt_zst.deb");
    write_test_deb(
        &corrupt_deb,
        "control.tar.zst",
        control,
        "data.tar.zst",
        &[0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF],
    );
    let original_corrupt = std::fs::read(&corrupt_deb).expect("read corrupt");
    let err = repack_deb(&corrupt_deb, &corrupt_deb).expect_err("corrupt data.tar.zst must fail");
    assert!(
        matches!(err, updater_plus::Error::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidData),
        "expected InvalidData, got {err:?}"
    );
    assert_eq!(
        std::fs::read(&corrupt_deb).expect("in-place preserved"),
        original_corrupt
    );
}

#[test]
fn repack_deb_rejects_malformed_ar_headers() {
    let temp = tempfile::tempdir().expect("temp dir");

    // Truncated header (<60 bytes after magic)
    let short_hdr = temp.path().join("short_hdr.deb");
    std::fs::write(&short_hdr, b"!<arch>\ndebian-binary").expect("write short");
    assert!(matches!(
        repack_deb(&short_hdr, &temp.path().join("o1.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("truncated")
    ));

    // Invalid ar header terminator (missing "`\n")
    let bad_term = temp.path().join("bad_term.deb");
    let mut raw = b"!<arch>\n".to_vec();
    raw.extend_from_slice(b"debian-binary   0           0     0     100644  4         XX");
    raw.extend_from_slice(b"2.0\n");
    std::fs::write(&bad_term, &raw).expect("write bad term");
    assert!(matches!(
        repack_deb(&bad_term, &temp.path().join("o2.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("terminator")
    ));

    // Non-numeric ar size field
    let bad_size = temp.path().join("bad_size.deb");
    let mut raw = b"!<arch>\n".to_vec();
    raw.extend_from_slice(b"debian-binary   0           0     0     100644  notanint  `\n");
    std::fs::write(&bad_size, &raw).expect("write bad size");
    assert!(matches!(
        repack_deb(&bad_size, &temp.path().join("o3.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("invalid ar size")
    ));
}
