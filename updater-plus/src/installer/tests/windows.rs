#[cfg(all(feature = "native-installer", target_os = "windows"))]
#[test]
fn sweeps_only_matching_stale_windows_staging_directories() {
    use crate::installer::windows::WindowsInstaller;

    let temp_root = tempfile::tempdir().expect("temp root");
    let stale_new = temp_root.path().join("MyApp-updater-0.3.0-abc123");
    let stale_new_pre = temp_root.path().join("MyApp-updater-0.2.0-beta.1-abc123");
    let stale_legacy_v1 = temp_root.path().join("MyApp-0.1.0-updater-abc123");
    let stale_legacy_v_prefix = temp_root.path().join("MyApp-v0.1.0-updater-abc123");
    let stale_legacy_pre = temp_root.path().join("MyApp-0.2.0-beta.1-updater-xyz999");
    let other_app = temp_root.path().join("MyAppOther-0.1.0-updater-abc123");
    let hyphen_sibling_legacy = temp_root.path().join("MyApp-Helper-0.1.0-updater-abc123");
    let hyphen_sibling_new = temp_root.path().join("MyApp-Helper-updater-0.1.0-abc123");
    let unrelated = temp_root.path().join("MyApp-logs");
    let empty_ver = temp_root.path().join("MyApp--updater-abc123");
    let empty_ver_new = temp_root.path().join("MyApp-updater--abc123");
    let empty_suffix = temp_root.path().join("MyApp-0.1.0-updater-");
    let empty_suffix_new = temp_root.path().join("MyApp-updater-0.1.0-");
    let lone_v = temp_root.path().join("MyApp-v-updater-abc123");
    let matching_file = temp_root.path().join("MyApp-updater-0.1.0-file.txt");

    for dir in [
        &stale_new,
        &stale_new_pre,
        &stale_legacy_v1,
        &stale_legacy_v_prefix,
        &stale_legacy_pre,
        &other_app,
        &hyphen_sibling_legacy,
        &hyphen_sibling_new,
        &unrelated,
        &empty_ver,
        &empty_ver_new,
        &empty_suffix,
        &empty_suffix_new,
        &lone_v,
    ] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    std::fs::write(stale_new.join("setup.exe"), b"old").expect("write stale");
    std::fs::write(&matching_file, b"keep").expect("write file");

    WindowsInstaller::sweep_stale_staging_dirs(temp_root.path(), "MyApp");

    for swept in [
        &stale_new,
        &stale_new_pre,
        &stale_legacy_v1,
        &stale_legacy_v_prefix,
        &stale_legacy_pre,
    ] {
        assert!(
            !swept.exists(),
            "stale staging dir must be swept: {swept:?}"
        );
    }
    for kept in [
        &other_app,
        &hyphen_sibling_legacy,
        &hyphen_sibling_new,
        &unrelated,
        &empty_ver,
        &empty_ver_new,
        &empty_suffix,
        &empty_suffix_new,
        &lone_v,
        &matching_file,
    ] {
        assert!(
            kept.exists(),
            "non-matching entry must stay intact: {kept:?}"
        );
    }
}

#[cfg(all(feature = "native-installer", target_os = "windows"))]
#[test]
fn stages_zstd_compressed_exe_and_msi_installers_in_isolated_root_and_cleans_on_error() {
    use std::io::{Cursor, ErrorKind};
    use std::path::PathBuf;

    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use crate::Error;
    use crate::installer::InstallContext;
    use crate::installer::windows::WindowsInstaller;

    let input_dir = tempfile::tempdir().expect("input dir");
    let stage_root = tempfile::tempdir().expect("stage root");
    let ctx = InstallContext {
        app_name: "MyApp".into(),
        version: "0.2.0".into(),
        extract_path: PathBuf::from("C:\\Program Files\\MyApp"),
        bundle_type: None,
        restart_after_install: false,
        is_downgrade: false,
        windows: None,
    };

    // Multi-frame + skippable-frame MZ/PE header matched by infer::app::is_exe.
    let mut exe_bytes = vec![0u8; 64];
    exe_bytes[0] = b'M';
    exe_bytes[1] = b'Z';
    let mut exe_zst_bytes =
        compress_to_vec(Cursor::new(&exe_bytes[..32]), CompressionLevel::Fastest);
    exe_zst_bytes.extend_from_slice(&compress_to_vec(
        Cursor::new(&exe_bytes[32..]),
        CompressionLevel::Fastest,
    ));
    exe_zst_bytes.extend_from_slice(&0x184D_2A5Eu32.to_le_bytes());
    exe_zst_bytes.extend_from_slice(&4u32.to_le_bytes());
    exe_zst_bytes.extend_from_slice(b"seek");

    let exe_zst = input_dir.path().join("setup.exe.zst");
    std::fs::write(&exe_zst, &exe_zst_bytes).expect("write exe.zst");
    let (guard, staged_exe, is_msi) =
        WindowsInstaller::prepare_installer_in(&exe_zst, &ctx, stage_root.path())
            .expect("stage multi-frame exe.zst");
    assert!(!is_msi);
    assert_eq!(staged_exe.extension().and_then(|e| e.to_str()), Some("exe"));
    assert_eq!(std::fs::read(&staged_exe).expect("read exe"), exe_bytes);
    drop(guard);

    // CFB/MSI header matched by infer::archive::is_msi.
    let mut msi_bytes = vec![0u8; 512];
    msi_bytes[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let msi_zst = input_dir.path().join("setup.msi.zst");
    std::fs::write(
        &msi_zst,
        compress_to_vec(Cursor::new(&msi_bytes), CompressionLevel::Fastest),
    )
    .expect("write msi.zst");
    let (guard, staged_msi, is_msi) =
        WindowsInstaller::prepare_installer_in(&msi_zst, &ctx, stage_root.path())
            .expect("stage msi.zst");
    assert!(is_msi);
    assert_eq!(staged_msi.extension().and_then(|e| e.to_str()), Some("msi"));
    assert_eq!(std::fs::read(&staged_msi).expect("read msi"), msi_bytes);
    drop(guard);

    // Non-installer payload inside .zst fails cleanly and leaves stage_root empty.
    let bad_zst = input_dir.path().join("bad.zst");
    std::fs::write(
        &bad_zst,
        compress_to_vec(Cursor::new(b"plain text"), CompressionLevel::Fastest),
    )
    .expect("write bad.zst");
    let err = WindowsInstaller::prepare_installer_in(&bad_zst, &ctx, stage_root.path())
        .expect_err("non-exe/msi zst must fail");
    assert!(matches!(
        err,
        Error::InvalidPackageFormat(ref msg) if msg.contains(".exe or .msi")
    ));
    assert_eq!(
        std::fs::read_dir(stage_root.path()).expect("read").count(),
        0
    );

    // Corrupt zstd fails with InvalidData and leaves stage_root empty.
    let corrupt_zst = input_dir.path().join("corrupt.zst");
    std::fs::write(
        &corrupt_zst,
        [0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0xFF, 0xFF],
    )
    .expect("write corrupt");
    let corrupt_err = WindowsInstaller::prepare_installer_in(&corrupt_zst, &ctx, stage_root.path())
        .expect_err("corrupt zst must fail");
    assert!(matches!(
        corrupt_err,
        Error::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidData
    ));
    assert_eq!(
        std::fs::read_dir(stage_root.path()).expect("read").count(),
        0
    );
}

#[cfg(all(feature = "native-installer", target_os = "windows"))]
#[test]
fn builds_launch_arguments_without_consuming_owned_windows_configuration() {
    use std::ffi::OsString;
    use std::path::Path;

    use crate::config::{WindowsConfig, WindowsInstallMode};
    use crate::installer::InstallContext;
    use crate::installer::windows::WindowsInstaller;

    let windows = WindowsConfig {
        install_mode: WindowsInstallMode::Quiet,
        installer_args: vec!["/D=C:\\FastNet".into()],
        ..WindowsConfig::default()
    };
    let context = InstallContext {
        app_name: "FastNet".into(),
        version: "0.2.0".into(),
        extract_path: "C:\\FastNet".into(),
        bundle_type: Some("nsis".into()),
        restart_after_install: true,
        is_downgrade: false,
        windows: Some(windows.clone()),
    };
    let installer_path = Path::new("C:\\Updates\\setup.exe");

    let (program, arguments) = WindowsInstaller::build_launch_args(installer_path, false, &context)
        .expect("build Windows installer launch arguments");

    assert_eq!(program, installer_path.as_os_str());
    assert_eq!(arguments, OsString::from("/S /UPDATE /R /D=C:\\FastNet"));
    assert_eq!(context.windows, Some(windows));
}
