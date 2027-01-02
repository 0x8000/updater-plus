use std::io::Write;

use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::Error;
use crate::installer::archive_guard::ArchiveLimits;

#[test]
fn unpack_app_tar_bounded_blocks_symlink_escapes_and_ancestor_traversal() {
    use std::io::Cursor;

    use crate::installer::archive_guard::{
        unpack_app_tar_bounded, validate_macos_zip_archive, verify_extracted_bundle_tree,
    };

    let temp = tempfile::tempdir().expect("temp dir");

    // 1. Rejects tar containing a symlink escaping `.app`.
    let mut escape_tar = tar::Builder::new(Vec::new());
    let mut sym_hdr = tar::Header::new_gnu();
    sym_hdr.set_entry_type(tar::EntryType::Symlink);
    sym_hdr.set_mode(0o777);
    sym_hdr.set_size(0);
    escape_tar
        .append_link(
            &mut sym_hdr,
            "MyApp.app/Contents/Resources/escape",
            "../../../outside",
        )
        .expect("append link");
    let escape_bytes = escape_tar.into_inner().expect("tar");
    let dest1 = temp.path().join("dest1");
    std::fs::create_dir_all(&dest1).expect("mkdir");
    assert!(matches!(
        unpack_app_tar_bounded(Cursor::new(&escape_bytes), &dest1, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("escapes bundle boundary")
    ));

    // 2. Rejects writing regular file through a prior symlinked directory entry.
    let mut hop_tar = tar::Builder::new(Vec::new());
    let mut dir_hdr = tar::Header::new_gnu();
    dir_hdr.set_entry_type(tar::EntryType::Directory);
    dir_hdr.set_mode(0o755);
    dir_hdr.set_size(0);
    hop_tar
        .append_data(&mut dir_hdr, "MyApp.app/Contents/RealDir", std::io::empty())
        .expect("append dir");
    let mut hop_sym = tar::Header::new_gnu();
    hop_sym.set_entry_type(tar::EntryType::Symlink);
    hop_sym.set_mode(0o777);
    hop_sym.set_size(0);
    hop_tar
        .append_link(&mut hop_sym, "MyApp.app/Contents/AliasDir", "RealDir")
        .expect("append alias");
    let mut file_hdr = tar::Header::new_gnu();
    file_hdr.set_entry_type(tar::EntryType::Regular);
    file_hdr.set_mode(0o644);
    file_hdr.set_size(4);
    hop_tar
        .append_data(
            &mut file_hdr,
            "MyApp.app/Contents/AliasDir/payload",
            Cursor::new(b"data"),
        )
        .expect("append through symlink");
    let hop_bytes = hop_tar.into_inner().expect("tar");
    let dest2 = temp.path().join("dest2");
    std::fs::create_dir_all(&dest2).expect("mkdir");
    assert!(matches!(
        unpack_app_tar_bounded(Cursor::new(&hop_bytes), &dest2, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("symlink")
    ));

    // 3. Rejects macOS `.zip` with escaping symlink, case-insensitive symlink-hop traversal,
    //    or reverse-order symlink collision.
    let bad_mac_zip = temp.path().join("bad_macos.zip");
    {
        let mut writer = ZipWriter::new(std::fs::File::create(&bad_mac_zip).expect("create"));
        writer
            .add_symlink(
                "MyApp.app/Contents/MacOS/out",
                "../../../outside",
                SimpleFileOptions::default(),
            )
            .expect("add symlink");
        writer.finish().expect("finish");
    }
    assert!(matches!(
        validate_macos_zip_archive(&bad_mac_zip, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("escapes bundle boundary")
    ));

    let ci_hop_zip = temp.path().join("ci_hop_macos.zip");
    {
        let mut writer = ZipWriter::new(std::fs::File::create(&ci_hop_zip).expect("create"));
        writer
            .add_symlink("MyApp.app/Contents/A/B", "..", SimpleFileOptions::default())
            .expect("add hop 1");
        writer
            .add_symlink(
                "MyApp.app/Contents/a/b/C",
                "../..",
                SimpleFileOptions::default(),
            )
            .expect("add case-variant hop 2");
        writer.finish().expect("finish");
    }
    assert!(matches!(
        validate_macos_zip_archive(&ci_hop_zip, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("symlink")
    ));

    let reverse_sym_zip = temp.path().join("reverse_sym_macos.zip");
    {
        let mut writer = ZipWriter::new(std::fs::File::create(&reverse_sym_zip).expect("create"));
        writer
            .start_file(
                "MyApp.app/Contents/Dir/payload.bin",
                SimpleFileOptions::default(),
            )
            .expect("start file");
        writer.write_all(b"ok").expect("write");
        writer
            .add_symlink(
                "MyApp.app/Contents/dir",
                "MacOS",
                SimpleFileOptions::default(),
            )
            .expect("add colliding symlink");
        writer.finish().expect("finish");
    }
    assert!(matches!(
        validate_macos_zip_archive(&reverse_sym_zip, ArchiveLimits::DEFAULT),
        Err(Error::InvalidPackageFormat(ref msg)) if msg.contains("collides")
    ));

    // 4. Strips setuid/setgid/sticky bits from extracted tar files.
    {
        use std::os::unix::fs::PermissionsExt;

        let mut suid_tar = tar::Builder::new(Vec::new());
        let mut suid_hdr = tar::Header::new_gnu();
        suid_hdr.set_entry_type(tar::EntryType::Regular);
        suid_hdr.set_mode(0o6755);
        suid_hdr.set_size(3);
        suid_tar
            .append_data(
                &mut suid_hdr,
                "MyApp.app/Contents/MacOS/MyApp",
                Cursor::new(b"bin"),
            )
            .expect("append suid file");
        let suid_bytes = suid_tar.into_inner().expect("tar");
        let suid_dest = temp.path().join("suid_dest");
        std::fs::create_dir_all(&suid_dest).expect("mkdir");
        unpack_app_tar_bounded(Cursor::new(&suid_bytes), &suid_dest, ArchiveLimits::DEFAULT)
            .expect("unpack suid tar");
        let mode = std::fs::metadata(suid_dest.join("MyApp.app/Contents/MacOS/MyApp"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755);
    }

    // 5. Post-extraction bundle verifier catches out-of-bundle symlink on disk.
    let app_root = temp.path().join("Check.app");
    std::fs::create_dir_all(app_root.join("Contents/MacOS")).expect("mkdir");
    std::fs::write(app_root.join("Contents/MacOS/Check"), b"bin").expect("write");
    verify_extracted_bundle_tree(&app_root).expect("clean bundle passes");
    std::os::unix::fs::symlink("../../../outside", app_root.join("Contents/MacOS/bad_link"))
        .expect("create bad link");
    assert!(matches!(
        verify_extracted_bundle_tree(&app_root),
        Err(Error::InvalidPackageFormat(_))
    ));
}

#[cfg(all(feature = "native-installer", target_os = "macos"))]
#[test]
fn macos_installer_rejects_non_app_target_dir_without_touching_existing_files() {
    use crate::installer::InstallContext;
    use crate::installer::macos::MacosInstaller;

    let temp = tempfile::tempdir().expect("temp dir");
    let cli_bin_dir = temp.path().join("bin");
    std::fs::create_dir_all(&cli_bin_dir).expect("mkdir");
    let precious = cli_bin_dir.join("keep.txt");
    std::fs::write(&precious, b"do-not-delete").expect("write");

    let dummy_pkg = temp.path().join("pkg.zip");
    std::fs::write(&dummy_pkg, b"PK\x03\x04").expect("write pkg");

    let ctx = InstallContext {
        app_name: "MyApp".into(),
        version: "1.0.0".into(),
        extract_path: cli_bin_dir,
        bundle_type: None,
        restart_after_install: false,
        is_downgrade: false,
        windows: None,
    };
    let err = MacosInstaller::install(&dummy_pkg, &ctx).expect_err("non-.app target must fail");
    assert!(matches!(err, Error::UnsupportedPlatform), "got {err:?}");
    assert_eq!(
        std::fs::read(&precious).expect("preserved"),
        b"do-not-delete"
    );
}
