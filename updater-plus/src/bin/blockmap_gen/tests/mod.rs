use std::fs::File;
use std::io::Read;

use super::*;

mod archive;
mod cli;
mod deb;
mod deb_zstd;
mod hardening;
mod ordering_delta;
mod ordering_tiers;
mod tarzst_frames;
mod tarzst_pack;

#[test]
fn pack_zip_preserves_app_bundle_root_permissions_and_symlinks() {
    let temp = tempfile::tempdir().expect("temp dir");
    let app_dir = temp.path().join("MyApp.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let fw_dir = app_dir.join("Contents/Frameworks/Core.framework/Versions/A");
    std::fs::create_dir_all(&macos_dir).expect("mkdir MacOS");
    std::fs::create_dir_all(&fw_dir).expect("mkdir Frameworks");

    let bin_path = macos_dir.join("MyApp");
    std::fs::write(&bin_path, b"#!/bin/sh\necho hi\n").expect("write bin");
    std::fs::write(fw_dir.join("Core"), b"dylib-bytes").expect("write fw");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        symlink(
            "Versions/A/Core",
            app_dir.join("Contents/Frameworks/Core.framework/Core"),
        )
        .expect("symlink");
    }

    let out_zip = temp.path().join("MyApp.app.zip");
    pack::pack_directory_zip(&app_dir, &out_zip, false).expect("pack zip");

    let mut archive =
        zip::ZipArchive::new(File::open(&out_zip).expect("open zip")).expect("zip archive");
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).expect("entry").name().to_string())
        .collect();
    assert!(
        names.iter().all(|n| n.starts_with("MyApp.app/")),
        "every entry in packed .app zip must keep MyApp.app/ prefix: {names:?}"
    );
    assert!(names.contains(&"MyApp.app/Contents/MacOS/MyApp".to_string()));

    let mut bin_bytes = Vec::new();
    archive
        .by_name("MyApp.app/Contents/MacOS/MyApp")
        .expect("bin entry")
        .read_to_end(&mut bin_bytes)
        .expect("read bin");
    assert_eq!(bin_bytes, b"#!/bin/sh\necho hi\n");

    let mut fw_bytes = Vec::new();
    archive
        .by_name("MyApp.app/Contents/Frameworks/Core.framework/Versions/A/Core")
        .expect("fw entry")
        .read_to_end(&mut fw_bytes)
        .expect("read fw");
    assert_eq!(fw_bytes, b"dylib-bytes");

    #[cfg(unix)]
    {
        let bin_entry = archive
            .by_name("MyApp.app/Contents/MacOS/MyApp")
            .expect("bin entry");
        assert_eq!(bin_entry.unix_mode().expect("mode") & 0o777, 0o755);
        drop(bin_entry);

        let mut link_entry = archive
            .by_name("MyApp.app/Contents/Frameworks/Core.framework/Core")
            .expect("symlink entry");
        assert!(link_entry.is_symlink(), "framework link must stay symlink");
        let mut link_target = String::new();
        link_entry.read_to_string(&mut link_target).expect("read");
        assert_eq!(link_target, "Versions/A/Core");
    }
}

#[test]
fn pack_zip_and_targz_exclude_macos_metadata_junk_but_keep_legitimate_dotfiles() {
    let temp = tempfile::tempdir().expect("temp dir");
    let app_dir = temp.path().join("MyApp.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let res_dir = app_dir.join("Contents/Resources");
    let empty_with_junk = app_dir.join("Contents/EmptyWithJunk");
    std::fs::create_dir_all(&macos_dir).expect("mkdir MacOS");
    std::fs::create_dir_all(&res_dir).expect("mkdir Resources");
    std::fs::create_dir_all(&empty_with_junk).expect("mkdir EmptyWithJunk");

    // macOS Finder & AppleDouble junk that must be excluded at every depth.
    std::fs::write(app_dir.join(".DS_Store"), b"finder-root").expect("write root DS_Store");
    std::fs::write(app_dir.join("Contents/.DS_Store"), b"finder-contents")
        .expect("write contents DS_Store");
    std::fs::write(empty_with_junk.join(".DS_Store"), b"finder-empty")
        .expect("write empty DS_Store");
    std::fs::write(macos_dir.join("._MyApp"), b"appledouble-bin").expect("write ._MyApp");
    std::fs::write(res_dir.join("._data.json"), b"appledouble-res").expect("write ._data.json");

    // Legitimate files and non-junk dotfiles that must be preserved.
    std::fs::write(macos_dir.join("MyApp"), b"binary-bytes").expect("write MyApp");
    std::fs::write(res_dir.join(".env.example"), b"FOO=bar\n").expect("write .env.example");
    std::fs::write(res_dir.join(".keep"), b"").expect("write .keep");
    std::fs::write(res_dir.join("data.json"), b"{}").expect("write data.json");

    let expected = vec![
        "MyApp.app/Contents/EmptyWithJunk".to_string(),
        "MyApp.app/Contents/MacOS/MyApp".to_string(),
        "MyApp.app/Contents/Resources/.env.example".to_string(),
        "MyApp.app/Contents/Resources/.keep".to_string(),
        "MyApp.app/Contents/Resources/data.json".to_string(),
    ];

    for rsyncable in [false, true] {
        let zip_path = temp.path().join(format!("MyApp-{rsyncable}.zip"));
        pack::pack_directory_zip(&app_dir, &zip_path, rsyncable).expect("pack zip");
        let mut archive =
            zip::ZipArchive::new(File::open(&zip_path).expect("open zip")).expect("zip archive");
        let mut names: Vec<String> = (0..archive.len())
            .map(|i| {
                archive
                    .by_index(i)
                    .expect("zip entry")
                    .name()
                    .trim_end_matches('/')
                    .to_string()
            })
            .collect();
        names.sort();
        assert_eq!(names, expected, "zip (rsyncable={rsyncable}) mismatch");
    }

    for rsyncable in [false, true] {
        let targz_path = temp.path().join(format!("MyApp-{rsyncable}.tar.gz"));
        pack::pack_directory_targz(&app_dir, &targz_path, rsyncable).expect("pack targz");
        let decoder = flate2::read::GzDecoder::new(File::open(&targz_path).expect("open targz"));
        let mut archive = tar::Archive::new(decoder);
        let mut names: Vec<String> = archive
            .entries()
            .expect("tar entries")
            .map(|entry| {
                entry
                    .expect("tar entry")
                    .path()
                    .expect("tar path")
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_string()
            })
            .collect();
        names.sort();
        assert_eq!(names, expected, "targz (rsyncable={rsyncable}) mismatch");
    }
}

#[test]
fn pack_zip_strips_plain_dir_prefix_is_deterministic_and_errors_on_missing_dir() {
    let temp = tempfile::tempdir().expect("temp dir");
    let plain_dir = temp.path().join("payload");
    std::fs::create_dir_all(plain_dir.join("sub")).expect("mkdir");
    std::fs::write(plain_dir.join("b.txt"), b"beta").expect("write b");
    std::fs::write(plain_dir.join("sub/a.txt"), b"alpha").expect("write a");

    let zip1 = temp.path().join("one.zip");
    let zip2 = temp.path().join("two.zip");
    pack::pack_directory_zip(&plain_dir, &zip1, false).expect("pack 1");
    pack::pack_directory_zip(&plain_dir, &zip2, false).expect("pack 2");
    assert_eq!(
        std::fs::read(&zip1).expect("read zip 1"),
        std::fs::read(&zip2).expect("read zip 2")
    );

    let mut archive =
        zip::ZipArchive::new(File::open(&zip1).expect("open zip")).expect("zip archive");
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).expect("entry").name().to_string())
        .collect();
    assert_eq!(names, vec!["b.txt", "sub/a.txt"]);
    let mut b_bytes = Vec::new();
    archive
        .by_name("b.txt")
        .expect("b.txt")
        .read_to_end(&mut b_bytes)
        .expect("read b");
    assert_eq!(b_bytes, b"beta");
    let mut a_bytes = Vec::new();
    archive
        .by_name("sub/a.txt")
        .expect("sub/a.txt")
        .read_to_end(&mut a_bytes)
        .expect("read a");
    assert_eq!(a_bytes, b"alpha");

    let missing = temp.path().join("does-not-exist");
    let err_zip = temp.path().join("err.zip");
    let err = pack::pack_directory_zip(&missing, &err_zip, false)
        .expect_err("missing source directory fails");
    assert!(
        matches!(
            err,
            updater_plus::Error::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
        ),
        "expected NotFound I/O error, got {err:?}"
    );
    assert!(!err_zip.exists(), "failed pack must not leave output file");
}
