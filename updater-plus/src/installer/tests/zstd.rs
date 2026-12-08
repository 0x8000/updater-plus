#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::io::{Cursor, ErrorKind};
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(all(feature = "native-installer", target_os = "linux"))]
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

#[cfg(all(feature = "native-installer", target_os = "linux"))]
use super::sorted_dir_entries;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use crate::Error;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use crate::installer::linux::LinuxInstaller;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use crate::installer::{InstallContext, PlatformInstaller, UpdateInstaller};

#[cfg(all(feature = "native-installer", target_os = "linux"))]
fn build_tar_bytes(entries: &[(&str, bool, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for &(name, is_dir, payload) in entries {
        let mut header = tar::Header::new_gnu();
        if is_dir {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            tar.append_data(&mut header, name, std::io::empty())
                .expect("append dir");
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o755);
            header.set_size(payload.len() as u64);
            tar.append_data(&mut header, name, Cursor::new(payload))
                .expect("append file");
        }
    }
    tar.into_inner().expect("finish tar")
}

#[cfg(all(feature = "native-installer", target_os = "linux"))]
fn make_skippable(nibble: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&(0x184D_2A50u32 | u32::from(nibble & 0x0F)).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[cfg(all(feature = "native-installer", target_os = "linux"))]
#[test]
fn extracts_appimage_from_single_and_multi_frame_tarzst_and_cleans_stage_on_failure() {
    let dir = tempfile::tempdir().expect("temp dir");
    let target = dir.path().join("MyApp.AppImage");
    std::fs::write(&target, b"old-appimage").expect("write old");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o750)).expect("chmod");

    // 1. Single-frame .tar.zst with bundle_type = None (magic auto-detection).
    let single_tar = build_tar_bytes(&[("MyApp_v1.AppImage", false, b"zstd-appimage-v1-elf")]);
    let single_pkg = dir.path().join("v1.tar.zst");
    std::fs::write(
        &single_pkg,
        compress_to_vec(Cursor::new(&single_tar), CompressionLevel::Fastest),
    )
    .expect("write single tarzst");
    let auto_ctx = InstallContext {
        app_name: "myapp".into(),
        version: "0.1.0".into(),
        extract_path: target.clone(),
        bundle_type: None,
        restart_after_install: false,
        is_downgrade: false,
        windows: None,
    };
    PlatformInstaller::current()
        .install(&single_pkg, &auto_ctx)
        .expect("install single-frame tar.zst AppImage");
    assert_eq!(
        std::fs::read(&target).expect("read v1"),
        b"zstd-appimage-v1-elf"
    );

    // 2. Multi-frame .tar.zst with leading AND trailing skippable frames + misleading directory.
    let raw_tar = build_tar_bytes(&[
        ("fake.AppImage/", true, b""),
        ("bundle/MyApp_v2.AppImage", false, b"zstd-appimage-v2-elf"),
    ]);
    let split = raw_tar.len() / 2;
    let mut multi_zst = make_skippable(0x0, b"lead");
    multi_zst.extend_from_slice(&compress_to_vec(
        Cursor::new(&raw_tar[..split]),
        CompressionLevel::Fastest,
    ));
    multi_zst.extend_from_slice(&compress_to_vec(
        Cursor::new(&raw_tar[split..]),
        CompressionLevel::Fastest,
    ));
    multi_zst.extend_from_slice(&make_skippable(0xE, b"seektbl!"));

    let pkg_path = dir.path().join("MyApp.AppImage.tar.zst");
    std::fs::write(&pkg_path, &multi_zst).expect("write tarzst");

    let ctx = InstallContext {
        app_name: "myapp".into(),
        version: "0.2.0".into(),
        extract_path: target.clone(),
        bundle_type: Some("appimage".into()),
        restart_after_install: false,
        is_downgrade: false,
        windows: None,
    };
    PlatformInstaller::current()
        .install(&pkg_path, &ctx)
        .expect("install multi-frame tar.zst AppImage");

    let v2_ino = std::fs::metadata(&target).expect("meta").ino();
    assert_eq!(
        std::fs::read(&target).expect("read target"),
        b"zstd-appimage-v2-elf"
    );
    assert_eq!(
        std::fs::metadata(&target)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o750
    );

    // 3. Archive without an .AppImage file fails cleanly through install() and leaves target untouched.
    let no_appimage_tar = build_tar_bytes(&[("README.txt", false, b"no binary here")]);
    let missing_pkg = dir.path().join("missing.tar.zst");
    std::fs::write(
        &missing_pkg,
        compress_to_vec(Cursor::new(&no_appimage_tar), CompressionLevel::Fastest),
    )
    .expect("write missing");
    let err = LinuxInstaller::install(&missing_pkg, &ctx)
        .expect_err("missing AppImage in tar.zst must fail");
    assert!(
        matches!(err, Error::InvalidPackageFormat(ref msg) if msg.contains("tar.zst")),
        "expected tar.zst InvalidPackageFormat, got {err:?}"
    );
    assert_eq!(std::fs::metadata(&target).expect("ino").ino(), v2_ino);
    assert_eq!(
        std::fs::read(&target).expect("target preserved"),
        b"zstd-appimage-v2-elf"
    );

    // 4. Corrupt zstd frame fails with InvalidData without touching target or leaking staging dir.
    let corrupt_pkg = dir.path().join("corrupt.tar.zst");
    std::fs::write(
        &corrupt_pkg,
        [0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0xFF, 0xFF],
    )
    .expect("write corrupt");
    let corrupt_err =
        LinuxInstaller::install(&corrupt_pkg, &ctx).expect_err("corrupt zstd must fail");
    assert!(
        matches!(corrupt_err, Error::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidData),
        "expected InvalidData I/O error, got {corrupt_err:?}"
    );
    assert_eq!(std::fs::metadata(&target).expect("ino").ino(), v2_ino);
    assert_eq!(
        std::fs::read(&target).expect("target preserved after corrupt"),
        b"zstd-appimage-v2-elf"
    );

    // 5. RPM header must be rejected when bundle_type is explicitly "appimage".
    let fake_rpm = dir.path().join("fake.rpm");
    let mut rpm_bytes = vec![0xED, 0xAB, 0xEE, 0xDB];
    rpm_bytes.resize(128, 0);
    std::fs::write(&fake_rpm, &rpm_bytes).expect("write fake rpm");
    let rpm_err = LinuxInstaller::install(&fake_rpm, &ctx)
        .expect_err("rpm package must be rejected for appimage bundle_type");
    assert!(
        matches!(rpm_err, Error::InvalidPackageFormat(ref msg) if msg.contains("expected an AppImage")),
        "got {rpm_err:?}"
    );

    assert_eq!(
        sorted_dir_entries(dir.path()),
        vec![
            "MyApp.AppImage",
            "MyApp.AppImage.tar.zst",
            "corrupt.tar.zst",
            "fake.rpm",
            "missing.tar.zst",
            "v1.tar.zst",
        ]
    );
}

#[cfg(all(feature = "native-installer", target_os = "macos"))]
#[test]
fn installs_macos_app_bundle_from_multi_frame_tarzst_and_rejects_invalid_archives() {
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;

    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use crate::Error;
    use crate::installer::InstallContext;
    use crate::installer::macos::MacosInstaller;

    let temp = tempfile::tempdir().expect("temp dir");
    let existing_app = temp.path().join("MyApp.app");
    std::fs::create_dir_all(existing_app.join("Contents/MacOS")).expect("mkdir old");
    std::fs::write(existing_app.join("Contents/MacOS/MyApp"), b"old-bin").expect("write old");

    // Build a multi-frame .app.tar.zst with leading/trailing skippable frames, executable binary,
    // and an internal framework symlink.
    let mut tar = tar::Builder::new(Vec::new());
    let mut bin_hdr = tar::Header::new_gnu();
    bin_hdr.set_entry_type(tar::EntryType::Regular);
    bin_hdr.set_mode(0o755);
    bin_hdr.set_size(12);
    tar.append_data(
        &mut bin_hdr,
        "MyApp.app/Contents/MacOS/MyApp",
        Cursor::new(b"macho-binary"),
    )
    .expect("append bin");
    let mut link_hdr = tar::Header::new_gnu();
    link_hdr.set_entry_type(tar::EntryType::Symlink);
    link_hdr.set_mode(0o777);
    link_hdr.set_size(0);
    tar.append_link(&mut link_hdr, "MyApp.app/Contents/MacOS/Current", "MyApp")
        .expect("append symlink");
    let raw_tar = tar.into_inner().expect("finish tar");

    let split = raw_tar.len() / 2;
    let mut zst = Vec::new();
    zst.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    zst.extend_from_slice(&4u32.to_le_bytes());
    zst.extend_from_slice(b"lead");
    zst.extend_from_slice(&compress_to_vec(
        Cursor::new(&raw_tar[..split]),
        CompressionLevel::Fastest,
    ));
    zst.extend_from_slice(&compress_to_vec(
        Cursor::new(&raw_tar[split..]),
        CompressionLevel::Fastest,
    ));
    zst.extend_from_slice(&0x184D_2A5Eu32.to_le_bytes());
    zst.extend_from_slice(&4u32.to_le_bytes());
    zst.extend_from_slice(b"tail");

    let pkg_path = temp.path().join("MyApp.app.tar.zst");
    std::fs::write(&pkg_path, &zst).expect("write tarzst");

    let ctx = InstallContext {
        app_name: "MyApp".into(),
        version: "0.2.0".into(),
        extract_path: existing_app.clone(),
        bundle_type: Some("app".into()),
        restart_after_install: false,
        is_downgrade: false,
        windows: None,
    };
    MacosInstaller::install(&pkg_path, &ctx).expect("install macOS .app.tar.zst");

    let installed_bin = existing_app.join("Contents/MacOS/MyApp");
    assert_eq!(
        std::fs::read(&installed_bin).expect("read"),
        b"macho-binary"
    );
    assert_eq!(
        std::fs::metadata(&installed_bin)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::read_link(existing_app.join("Contents/MacOS/Current"))
            .expect("readlink")
            .to_str(),
        Some("MyApp")
    );

    // Regular file named `fake.app` inside .tar.zst must not be treated as a bundle directory.
    let mut bad_tar = tar::Builder::new(Vec::new());
    let mut fake_hdr = tar::Header::new_gnu();
    fake_hdr.set_entry_type(tar::EntryType::Regular);
    fake_hdr.set_mode(0o644);
    fake_hdr.set_size(4);
    bad_tar
        .append_data(&mut fake_hdr, "fake.app", Cursor::new(b"file"))
        .expect("append fake.app");
    let bad_zst_path = temp.path().join("no_bundle.tar.zst");
    std::fs::write(
        &bad_zst_path,
        compress_to_vec(
            Cursor::new(&bad_tar.into_inner().expect("tar")),
            CompressionLevel::Fastest,
        ),
    )
    .expect("write bad zst");
    let missing_err =
        MacosInstaller::install(&bad_zst_path, &ctx).expect_err("missing .app must fail");
    assert!(matches!(missing_err, Error::InvalidPackageFormat(_)));

    // Unsupported raw bytes must mention `.app.tar.zst`.
    let raw_pkg = temp.path().join("raw.bin");
    std::fs::write(&raw_pkg, b"plain-raw-bytes").expect("write raw");
    let fmt_err = MacosInstaller::install(&raw_pkg, &ctx).expect_err("raw bytes must fail");
    assert!(matches!(
        fmt_err,
        Error::InvalidPackageFormat(ref msg) if msg.contains(".app.tar.zst")
    ));
}
