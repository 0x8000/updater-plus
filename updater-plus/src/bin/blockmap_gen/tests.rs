use super::*;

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
    Cli::pack_directory_zip(&app_dir, &out_zip).expect("pack zip");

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
fn pack_zip_strips_plain_dir_prefix_is_deterministic_and_errors_on_missing_dir() {
    let temp = tempfile::tempdir().expect("temp dir");
    let plain_dir = temp.path().join("payload");
    std::fs::create_dir_all(plain_dir.join("sub")).expect("mkdir");
    std::fs::write(plain_dir.join("b.txt"), b"beta").expect("write b");
    std::fs::write(plain_dir.join("sub/a.txt"), b"alpha").expect("write a");

    let zip1 = temp.path().join("one.zip");
    let zip2 = temp.path().join("two.zip");
    Cli::pack_directory_zip(&plain_dir, &zip1).expect("pack 1");
    Cli::pack_directory_zip(&plain_dir, &zip2).expect("pack 2");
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

    let missing = temp.path().join("does-not-exist");
    let err_zip = temp.path().join("err.zip");
    let err =
        Cli::pack_directory_zip(&missing, &err_zip).expect_err("missing source directory fails");
    assert!(
        matches!(
            err,
            updater_plus::Error::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
        ),
        "expected NotFound I/O error, got {err:?}"
    );
}

#[test]
fn manifest_command_embeds_custom_chunker_config_in_generated_blockmap() {
    let temp = tempfile::tempdir().expect("temp dir");
    let artifact_path = temp.path().join("app.tar.gz");
    let payload: Vec<u8> = (0..100_000u32).map(|i| ((i * 17) % 251) as u8).collect();
    std::fs::write(&artifact_path, &payload).expect("write artifact");

    let manifest_path = temp.path().join("latest.json");
    let blockmap_path = temp.path().join("app.tar.gz.blockmap");
    let cli = Cli::try_parse_from([
        "blockmap-gen",
        "manifest",
        "--input",
        artifact_path.to_str().expect("utf8"),
        "--version",
        "1.2.3",
        "--url",
        "https://releases.example.com/app.tar.gz",
        "--output",
        manifest_path.to_str().expect("utf8"),
        "--blockmap-output",
        blockmap_path.to_str().expect("utf8"),
        "--min-size",
        "4096",
        "--avg-size",
        "16384",
        "--max-size",
        "65536",
    ])
    .expect("parse manifest args");
    cli.run().expect("run manifest");

    let decoded =
        BlockMap::from_bytes(&std::fs::read(&blockmap_path).expect("read map")).expect("decode");
    assert_eq!(
        decoded.chunker,
        Some(ChunkerConfig {
            min_size: 4096,
            avg_size: 16384,
            max_size: 65536,
        })
    );
    assert_eq!(decoded.total_size(), payload.len() as u64);
}
