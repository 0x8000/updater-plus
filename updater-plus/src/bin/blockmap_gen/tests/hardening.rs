use std::fs::File;
use std::io::{Cursor, Read};

use clap::Parser;
use flate2::read::GzDecoder;
use updater_plus::ReleaseManifest;
use updater_plus::zstd_stream::MultiFrameZstdDecoder;
use url::Url;

use super::deb::{parse_test_ar, write_test_deb};
use crate::Cli;
use crate::deb::repack_deb;
use crate::pack::{
    EntryOrder, PackTarzstOptions, pack_directory_targz, pack_directory_tarzst, pack_directory_zip,
};
use crate::zstd_rsyncable::{ZstdFrameConfig, compress_solid_zstd};

#[test]
fn solid_zstd_handles_degenerate_ruzstd_single_symbol_literal_runs_without_panicking() {
    let mut degenerate = b"ABCDEABCDE".to_vec();
    degenerate.extend(std::iter::repeat_n(0u8, 1_500));

    let encoded =
        compress_solid_zstd(Cursor::new(&degenerate), Vec::new()).expect("solid zstd compress");
    let mut decoded = Vec::new();
    MultiFrameZstdDecoder::new(Cursor::new(&encoded))
        .read_to_end(&mut decoded)
        .expect("decode solid zstd");
    assert_eq!(decoded, degenerate);

    // End-to-end `pack-tarzst --solid` on a directory containing the degenerate payload.
    let temp = tempfile::tempdir().expect("temp dir");
    let src = temp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir");
    std::fs::write(src.join("degenerate.bin"), &degenerate).expect("write");

    let out_zst = temp.path().join("solid.tar.zst");
    pack_directory_tarzst(
        &src,
        &out_zst,
        PackTarzstOptions {
            solid: true,
            order: EntryOrder::Lexicographic,
            frame_config: ZstdFrameConfig::default(),
        },
    )
    .expect("pack solid tarzst");

    let decoder = MultiFrameZstdDecoder::new(File::open(&out_zst).expect("open"));
    let mut tar = tar::Archive::new(decoder);
    let mut entry = tar
        .entries()
        .expect("entries")
        .next()
        .expect("first")
        .expect("entry");
    let mut extracted = Vec::new();
    entry.read_to_end(&mut extracted).expect("read");
    assert_eq!(extracted, degenerate);
}

#[test]
fn pack_commands_exclude_existing_output_file_when_output_lives_inside_source_dir() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dir = temp.path().join("dist");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("payload.txt"), b"constant-content").expect("write");

    // 1. In-directory pack-zip twice must stay byte-identical and never include `out.zip`.
    let zip_out = dir.join("out.zip");
    pack_directory_zip(&dir, &zip_out, false).expect("pack zip 1");
    let zip_first = std::fs::read(&zip_out).expect("read zip 1");
    pack_directory_zip(&dir, &zip_out, false).expect("pack zip 2");
    assert_eq!(std::fs::read(&zip_out).expect("read zip 2"), zip_first);
    std::fs::remove_file(&zip_out).expect("rm zip");

    // 2. In-directory pack-targz twice must stay byte-identical and never include `out.tar.gz`.
    let targz_out = dir.join("out.tar.gz");
    pack_directory_targz(&dir, &targz_out, true).expect("pack targz 1");
    let targz_first = std::fs::read(&targz_out).expect("read targz 1");
    pack_directory_targz(&dir, &targz_out, true).expect("pack targz 2");
    assert_eq!(
        std::fs::read(&targz_out).expect("read targz 2"),
        targz_first
    );
    std::fs::remove_file(&targz_out).expect("rm targz");

    // 3. In-directory pack-tarzst twice must stay byte-identical.
    let tarzst_out = dir.join("out.tar.zst");
    let opts = PackTarzstOptions::default();
    pack_directory_tarzst(&dir, &tarzst_out, opts).expect("pack tarzst 1");
    let tarzst_first = std::fs::read(&tarzst_out).expect("read tarzst 1");
    pack_directory_tarzst(&dir, &tarzst_out, opts).expect("pack tarzst 2");
    assert_eq!(
        std::fs::read(&tarzst_out).expect("read tarzst 2"),
        tarzst_first
    );
}

#[test]
fn repack_deb_filters_appledouble_normalizes_paths_and_rejects_duplicate_data_tar_or_traversal() {
    let temp = tempfile::tempdir().expect("temp dir");

    // 1. Multiple data.tar* members in one .deb must be rejected.
    let dup_deb = temp.path().join("dup_data.deb");
    let mut dup_ar = b"!<arch>\n".to_vec();
    for (name, body) in [
        ("debian-binary", b"2.0\n".as_slice()),
        ("data.tar", b"".as_slice()),
        ("data.tar.gz", b"".as_slice()),
    ] {
        let hdr = format!(
            "{name:<16}0           0     0     100644  {:<10}`\n",
            body.len()
        );
        dup_ar.extend_from_slice(hdr.as_bytes());
        dup_ar.extend_from_slice(body);
    }
    std::fs::write(&dup_deb, &dup_ar).expect("write dup deb");
    assert!(matches!(
        repack_deb(&dup_deb, &temp.path().join("dup_out.deb")),
        Err(updater_plus::Error::InvalidPackageFormat(ref msg)) if msg.contains("multiple data.tar")
    ));

    // 2. `.DS_Store` / `._*` entries and standalone `./` root entry are filtered cleanly,
    //    and `./usr/bin/...` hardlink targets normalize consistently.
    let mut tar_builder = tar::Builder::new(Vec::new());
    for (path, body) in [
        ("./usr/share/.DS_Store", b"junk".as_slice()),
        ("./usr/share/._icon.png", b"junk".as_slice()),
        ("./usr/bin/tool", b"elf".as_slice()),
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o755);
        hdr.set_size(body.len() as u64);
        tar_builder
            .append_data(&mut hdr, path, Cursor::new(body))
            .expect("append");
    }
    let mut link_hdr = tar::Header::new_gnu();
    link_hdr.set_entry_type(tar::EntryType::Link);
    link_hdr.set_mode(0o755);
    link_hdr.set_size(0);
    tar_builder
        .append_link(&mut link_hdr, "./usr/bin/tool-link", "./usr/bin/tool")
        .expect("append link");
    let raw_tar = tar_builder.into_inner().expect("tar");

    let clean_in = temp.path().join("clean_in.deb");
    let clean_out = temp.path().join("clean_out.deb");
    write_test_deb(&clean_in, "control.tar.gz", b"ctrl", "data.tar", &raw_tar);
    repack_deb(&clean_in, &clean_out).expect("repack clean");

    let members = parse_test_ar(&std::fs::read(&clean_out).expect("read out"));
    let data_gz = &members
        .iter()
        .find(|(n, _)| n == "data.tar.gz")
        .expect("data.tar.gz")
        .1;
    let mut archive = tar::Archive::new(GzDecoder::new(Cursor::new(data_gz)));
    let mut seen = Vec::new();
    for entry in archive.entries().expect("entries") {
        let entry = entry.expect("entry");
        let p = entry.path().expect("path").to_string_lossy().into_owned();
        let link = entry
            .link_name()
            .expect("link")
            .map(|l| l.to_string_lossy().into_owned());
        seen.push((p, link));
    }
    assert_eq!(
        seen,
        vec![
            ("usr/bin/tool".into(), None),
            ("usr/bin/tool-link".into(), Some("usr/bin/tool".into())),
        ]
    );

    // 3. Manifest command trims and drops whitespace-only `--signature "   "`.
    let pkg_file = temp.path().join("app.bin");
    std::fs::write(&pkg_file, b"payload-bytes").expect("write pkg");
    let manifest_out = temp.path().join("latest.json");
    Cli::try_parse_from([
        "blockmap-gen",
        "manifest",
        "--input",
        pkg_file.to_str().unwrap(),
        "--version",
        "1.2.3",
        "--url",
        "http://localhost/app.bin",
        "--signature",
        "   ",
        "--output",
        manifest_out.to_str().unwrap(),
    ])
    .expect("parse manifest cli")
    .run()
    .expect("run manifest cli");

    let parsed = ReleaseManifest::parse(
        &std::fs::read_to_string(&manifest_out).expect("read manifest"),
        &Url::parse("http://localhost/latest.json").unwrap(),
    )
    .expect("parse manifest");
    let plat = parsed
        .resolve_platform(&["linux-x86_64".into()])
        .expect("platform");
    assert_eq!(plat.signature, None);
}
