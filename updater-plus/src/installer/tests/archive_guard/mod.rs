use std::io::Write;
use std::path::Path;

use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::Error;
use crate::installer::archive_guard::{
    ArchiveLimits, copy_bounded, extract_zip_no_symlinks_bounded, validate_link_target,
    validate_relative_archive_str,
};

#[cfg(unix)]
mod unix;
#[test]
fn rejects_path_traversal_absolute_paths_and_drive_prefixes_across_separators() {
    for invalid in [
        "",
        ".",
        "./",
        "/",
        "\\windows\\system32",
        "/etc/hosts",
        "../outside",
        "a/../../outside",
        "a\\..\\..\\outside",
        "C:\\Program Files\\App\\app.exe",
        "d:relative.exe",
        "sub/C:bad",
        "bad\0name",
    ] {
        let err = validate_relative_archive_str(invalid)
            .expect_err(&format!("unsafe path '{invalid}' must fail"));
        assert!(matches!(err, Error::InvalidPackageFormat(_)), "got {err:?}");
    }

    assert_eq!(
        validate_relative_archive_str("./MyApp.app/Contents//MacOS/./MyApp")
            .expect("valid relative path"),
        Path::new("MyApp.app")
            .join("Contents")
            .join("MacOS")
            .join("MyApp")
    );
}

#[test]
fn validates_bundle_symlink_and_hardlink_containment() {
    // Valid macOS framework symlinks staying strictly inside `MyApp.app/`.
    validate_link_target(
        Path::new("MyApp.app/Contents/Frameworks/Core.framework/Versions/Current"),
        Path::new("A"),
        false,
        true,
    )
    .expect("valid sibling symlink");
    validate_link_target(
        Path::new("MyApp.app/Contents/Frameworks/Core.framework/Core"),
        Path::new("Versions/Current/Core"),
        false,
        true,
    )
    .expect("valid nested symlink");
    validate_link_target(
        Path::new("MyApp.app/Contents/Helpers/Helper"),
        Path::new("../MacOS/MyApp"),
        false,
        true,
    )
    .expect("valid internal relative parent symlink");
    validate_link_target(
        Path::new("MyApp.app/Contents/MacOS/Alias"),
        Path::new("MyApp.app/Contents/MacOS/MyApp"),
        true,
        true,
    )
    .expect("valid internal hardlink");

    // Escaping or malformed link targets must be rejected.
    for (entry, target, is_hard) in [
        ("MyApp.app", "Other.app", false),
        ("MyApp.app/Contents/MacOS/bad", "/usr/bin/env", false),
        ("MyApp.app/Contents/MacOS/bad", "\\\\server\\share", false),
        (
            "MyApp.app/Contents/MacOS/bad",
            "C:\\Windows\\cmd.exe",
            false,
        ),
        ("MyApp.app/Contents/MacOS/bad", "../../..", false),
        ("MyApp.app/Contents/MacOS/bad", "../../../outside", false),
        ("MyApp.app/Contents/bad", "..", false),
        (
            "MyApp.app/Contents/MacOS/bad",
            "Other.app/Contents/MacOS/bin",
            true,
        ),
    ] {
        let err = validate_link_target(Path::new(entry), Path::new(target), is_hard, true)
            .expect_err(&format!("link {entry} -> {target} must fail"));
        assert!(matches!(err, Error::InvalidPackageFormat(_)), "got {err:?}");
    }
}

#[test]
fn bounded_zip_extractor_rejects_symlinks_traversal_and_oversized_streams() {
    let temp = tempfile::tempdir().expect("temp dir");

    // 1. Rejects symlink inside installer zip.
    let sym_zip = temp.path().join("symlink.zip");
    {
        let mut writer = ZipWriter::new(std::fs::File::create(&sym_zip).expect("create"));
        writer
            .add_symlink("setup.exe", "target.exe", SimpleFileOptions::default())
            .expect("add symlink");
        writer.finish().expect("finish");
    }
    let sym_dest = temp.path().join("sym_out");
    std::fs::create_dir_all(&sym_dest).expect("mkdir");
    assert!(matches!(
        extract_zip_no_symlinks_bounded(&sym_zip, &sym_dest, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("symbolic links")
    ));

    // 2. Rejects backslash `..` traversal in zip member name on all platforms.
    let trav_zip = temp.path().join("traversal.zip");
    {
        let mut writer = ZipWriter::new(std::fs::File::create(&trav_zip).expect("create"));
        writer
            .start_file("sub\\..\\..\\escape.exe", SimpleFileOptions::default())
            .expect("start");
        writer.write_all(b"MZ").expect("write");
        writer.finish().expect("finish");
    }
    let trav_dest = temp.path().join("trav_out");
    std::fs::create_dir_all(&trav_dest).expect("mkdir");
    assert!(matches!(
        extract_zip_no_symlinks_bounded(&trav_zip, &trav_dest, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("..")
    ));
    assert!(!temp.path().join("escape.exe").exists());

    // 3. Enforces entry count and decompressed byte caps via actual streaming read.
    let cap_zip = temp.path().join("capped.zip");
    {
        let mut writer = ZipWriter::new(std::fs::File::create(&cap_zip).expect("create"));
        writer
            .start_file("a.bin", SimpleFileOptions::default())
            .expect("start a");
        writer.write_all(&[0x41u8; 2048]).expect("write a");
        writer
            .start_file("b.bin", SimpleFileOptions::default())
            .expect("start b");
        writer.write_all(&[0x42u8; 2048]).expect("write b");
        writer.finish().expect("finish");
    }
    let entry_cap_dest = temp.path().join("entry_cap_out");
    std::fs::create_dir_all(&entry_cap_dest).expect("mkdir");
    assert!(matches!(
        extract_zip_no_symlinks_bounded(
            &cap_zip,
            &entry_cap_dest,
            ArchiveLimits {
                max_entries: 1,
                max_total_bytes: 10_000,
                max_single_file_bytes: 10_000,
            }
        ),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("entries")
    ));

    let byte_cap_dest = temp.path().join("byte_cap_out");
    std::fs::create_dir_all(&byte_cap_dest).expect("mkdir");
    assert!(matches!(
        extract_zip_no_symlinks_bounded(
            &cap_zip,
            &byte_cap_dest,
            ArchiveLimits {
                max_entries: 10,
                max_total_bytes: 3000,
                max_single_file_bytes: 3000,
            }
        ),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("exceeds maximum allowed")
    ));

    let mut slice = &[0u8; 128][..];
    let mut out = Vec::new();
    assert!(copy_bounded(&mut slice, &mut out, 64).is_err());
}
