#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::io::ErrorKind;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::os::unix::fs::PermissionsExt;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::path::Path;

#[cfg(all(feature = "native-installer", target_os = "linux"))]
use crate::Error;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use crate::installer::linux::{LinuxInstaller, LinuxPackageKind};

#[cfg(all(feature = "native-installer", target_os = "linux"))]
#[test]
fn selects_linux_package_manager_commands_for_upgrades_and_downgrades() {
    let deb_path = Path::new("/var/cache/myapp/update.deb");
    for is_downgrade in [false, true] {
        let apt_cmd = LinuxInstaller::select_system_package_command(
            LinuxPackageKind::Deb,
            deb_path,
            is_downgrade,
            |tool| tool == "apt-get",
        );
        assert_eq!(apt_cmd.program, "apt-get");
        assert_eq!(
            apt_cmd.args,
            vec![
                "install",
                "-y",
                "--no-remove",
                "--allow-downgrades",
                "-o",
                "DPkg::Lock::Timeout=120",
                "--",
                "/var/cache/myapp/update.deb",
            ]
        );

        let dpkg_cmd = LinuxInstaller::select_system_package_command(
            LinuxPackageKind::Deb,
            deb_path,
            is_downgrade,
            |_| false,
        );
        assert_eq!(dpkg_cmd.program, "dpkg");
        assert_eq!(
            dpkg_cmd.args,
            vec!["-i", "--", "/var/cache/myapp/update.deb"]
        );
    }

    let rpm_path = Path::new("/var/cache/myapp/update.rpm");
    let dnf_upgrade = LinuxInstaller::select_system_package_command(
        LinuxPackageKind::Rpm,
        rpm_path,
        false,
        |tool| tool == "dnf" || tool == "zypper",
    );
    assert_eq!(dnf_upgrade.program, "dnf");
    assert_eq!(
        dnf_upgrade.args,
        vec![
            "install",
            "-y",
            "--setopt=localpkg_gpgcheck=0",
            "/var/cache/myapp/update.rpm",
        ]
    );

    let dnf_downgrade = LinuxInstaller::select_system_package_command(
        LinuxPackageKind::Rpm,
        rpm_path,
        true,
        |tool| tool == "dnf" || tool == "zypper",
    );
    assert_eq!(dnf_downgrade.program, "dnf");
    assert_eq!(
        dnf_downgrade.args,
        vec![
            "downgrade",
            "-y",
            "--setopt=localpkg_gpgcheck=0",
            "/var/cache/myapp/update.rpm",
        ]
    );

    let zypper_upgrade = LinuxInstaller::select_system_package_command(
        LinuxPackageKind::Rpm,
        rpm_path,
        false,
        |tool| tool == "zypper",
    );
    assert_eq!(zypper_upgrade.program, "zypper");
    assert_eq!(
        zypper_upgrade.args,
        vec![
            "--non-interactive",
            "install",
            "--allow-unsigned-rpm",
            "/var/cache/myapp/update.rpm",
        ]
    );

    let zypper_downgrade = LinuxInstaller::select_system_package_command(
        LinuxPackageKind::Rpm,
        rpm_path,
        true,
        |tool| tool == "zypper",
    );
    assert_eq!(zypper_downgrade.program, "zypper");
    assert_eq!(
        zypper_downgrade.args,
        vec![
            "--non-interactive",
            "install",
            "--allow-unsigned-rpm",
            "--oldpackage",
            "/var/cache/myapp/update.rpm",
        ]
    );

    let rpm_upgrade = LinuxInstaller::select_system_package_command(
        LinuxPackageKind::Rpm,
        rpm_path,
        false,
        |_| false,
    );
    assert_eq!(rpm_upgrade.program, "rpm");
    assert_eq!(
        rpm_upgrade.args,
        vec!["-U", "--", "/var/cache/myapp/update.rpm"]
    );

    let rpm_downgrade = LinuxInstaller::select_system_package_command(
        LinuxPackageKind::Rpm,
        rpm_path,
        true,
        |_| false,
    );
    assert_eq!(rpm_downgrade.program, "rpm");
    assert_eq!(
        rpm_downgrade.args,
        vec!["-U", "--oldpackage", "--", "/var/cache/myapp/update.rpm"]
    );
}

#[cfg(all(feature = "native-installer", target_os = "linux"))]
#[test]
fn stages_system_package_paths_and_enforces_lowercase_extension() {
    let dir = tempfile::tempdir().expect("temp dir");
    let cached_pkg = dir.path().join("current.pkg");
    std::fs::write(&cached_pkg, b"pkg-bytes").expect("write pkg");

    for (kind, expected_ext) in [
        (LinuxPackageKind::Deb, "deb"),
        (LinuxPackageKind::Rpm, "rpm"),
    ] {
        let (staged, guard) =
            LinuxInstaller::stage_system_package_path(&cached_pkg, kind).expect("stage pkg");
        assert!(guard.is_some());
        let stage_mode = std::fs::metadata(staged.parent().expect("stage dir"))
            .expect("stage meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(stage_mode, 0o700);
        assert_eq!(
            staged.extension().and_then(|e| e.to_str()),
            Some(expected_ext)
        );
        assert_eq!(std::fs::read(&staged).expect("read staged"), b"pkg-bytes");
        drop(guard);
        assert!(
            !staged.exists(),
            "staging guard drop must clean up temp file"
        );
        assert_eq!(
            std::fs::read(&cached_pkg).expect("cached source must survive hard-link cleanup"),
            b"pkg-bytes"
        );
    }

    // Exact lowercase suffix is reused directly; uppercase `.DEB` / mismatched `.rpm` must stage.
    let named_deb = dir.path().join("already.deb");
    std::fs::write(&named_deb, b"deb-bytes").expect("write named");
    let (direct_deb, no_guard) =
        LinuxInstaller::stage_system_package_path(&named_deb, LinuxPackageKind::Deb)
            .expect("direct deb");
    assert!(no_guard.is_none());
    assert_eq!(direct_deb, named_deb);

    let upper_deb = dir.path().join("UPPER.DEB");
    std::fs::write(&upper_deb, b"upper-deb").expect("write upper");
    let (staged_upper, upper_guard) =
        LinuxInstaller::stage_system_package_path(&upper_deb, LinuxPackageKind::Deb)
            .expect("stage upper");
    assert!(upper_guard.is_some());
    assert_eq!(
        staged_upper.extension().and_then(|e| e.to_str()),
        Some("deb")
    );
    assert_eq!(std::fs::read(&staged_upper).expect("read"), b"upper-deb");
    drop(upper_guard);

    let wrong_ext = dir.path().join("actually-deb.rpm");
    std::fs::write(&wrong_ext, b"wrong-ext").expect("write wrong");
    let (staged_wrong, wrong_guard) =
        LinuxInstaller::stage_system_package_path(&wrong_ext, LinuxPackageKind::Deb)
            .expect("stage wrong ext");
    assert!(wrong_guard.is_some());
    assert_eq!(
        staged_wrong.extension().and_then(|e| e.to_str()),
        Some("deb")
    );
    drop(wrong_guard);

    // Missing source file fails with NotFound.
    let missing = dir.path().join("missing.pkg");
    let err = LinuxInstaller::stage_system_package_path(&missing, LinuxPackageKind::Deb)
        .expect_err("missing source must fail");
    assert!(matches!(err, Error::Io(ref io_err) if io_err.kind() == ErrorKind::NotFound));
}

#[cfg(all(feature = "native-installer", target_os = "linux"))]
#[test]
fn trims_only_trailing_newlines_from_password_output() {
    assert_eq!(
        LinuxInstaller::trim_password_output(b"  secret pass  \n"),
        "  secret pass  "
    );
    assert_eq!(
        LinuxInstaller::trim_password_output(b"\tspaced\t\r\n"),
        "\tspaced\t"
    );
    assert_eq!(LinuxInstaller::trim_password_output(b"plain"), "plain");
    assert_eq!(LinuxInstaller::trim_password_output(b""), "");
    assert_eq!(LinuxInstaller::trim_password_output(b"\r\n"), "");
    assert_eq!(LinuxInstaller::trim_password_output(b"pw\n\n"), "pw");
    assert_eq!(LinuxInstaller::trim_password_output(b"a\nb\n"), "a\nb");
}

#[cfg(all(feature = "native-installer", target_os = "linux"))]
#[test]
fn extract_appimage_from_tar_enforces_cumulative_max_total_bytes_across_preceding_entries() {
    use std::io::Cursor;

    use crate::installer::archive_guard::ArchiveLimits;

    let dir = tempfile::tempdir().expect("temp dir");
    let out_path = dir.path().join("out.AppImage");

    let mut builder = tar::Builder::new(Vec::new());
    for name in ["pad_a.bin", "pad_b.bin"] {
        let payload = [0x55u8; 1024];
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(payload.len() as u64);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, name, Cursor::new(payload))
            .expect("append padding");
    }
    let app_payload = [0x7Fu8; 1024];
    let mut app_hdr = tar::Header::new_gnu();
    app_hdr.set_entry_type(tar::EntryType::Regular);
    app_hdr.set_mode(0o755);
    app_hdr.set_size(app_payload.len() as u64);
    app_hdr.set_cksum();
    builder
        .append_data(&mut app_hdr, "MyApp.AppImage", Cursor::new(app_payload))
        .expect("append appimage");
    let tar_bytes = builder.into_inner().expect("tar");

    // 1. Overflow while draining preceding non-AppImage entries (2048 > 1500) aborts before creating out_path.
    let skip_err = LinuxInstaller::extract_appimage_from_tar_bounded(
        Cursor::new(&tar_bytes),
        &out_path,
        "tar.gz",
        ArchiveLimits {
            max_entries: 16,
            max_total_bytes: 1500,
            max_single_file_bytes: 2048,
        },
    )
    .expect_err("preceding entries exceeding max_total_bytes must fail");
    assert!(
        matches!(skip_err, Error::InvalidPackageFormat(ref msg) if msg.contains("exceeds maximum allowed 476 bytes")),
        "got {skip_err:?}"
    );
    assert!(
        !out_path.exists(),
        "must not create target before reaching AppImage entry"
    );

    // 2. Entry-count cap (3 entries > max_entries = 2) is enforced before extracting entry 3.
    let entry_err = LinuxInstaller::extract_appimage_from_tar_bounded(
        Cursor::new(&tar_bytes),
        &out_path,
        "tar.gz",
        ArchiveLimits {
            max_entries: 2,
            max_total_bytes: 3072,
            max_single_file_bytes: 1024,
        },
    )
    .expect_err("exceeding max_entries must fail");
    assert!(
        matches!(entry_err, Error::InvalidPackageFormat(ref msg) if msg.contains("tar.gz archive exceeds maximum entry limit")),
        "got {entry_err:?}"
    );
    assert!(!out_path.exists());

    // 3. Off-by-one cumulative limit (3071 < 3072) fails on the AppImage entry with remaining cap = 1023.
    let err = LinuxInstaller::extract_appimage_from_tar_bounded(
        Cursor::new(&tar_bytes),
        &out_path,
        "tar.gz",
        ArchiveLimits {
            max_entries: 16,
            max_total_bytes: 3071,
            max_single_file_bytes: 2048,
        },
    )
    .expect_err("cumulative decompressed bytes exceeding max_total_bytes by 1 byte must fail");
    assert!(
        matches!(err, Error::InvalidPackageFormat(ref msg) if msg.contains("exceeds maximum allowed 1023 bytes")),
        "got {err:?}"
    );

    // 4. Exact inclusive boundaries (3 entries, 1024 single-file, 3072 cumulative) succeed.
    LinuxInstaller::extract_appimage_from_tar_bounded(
        Cursor::new(&tar_bytes),
        &out_path,
        "tar.gz",
        ArchiveLimits {
            max_entries: 3,
            max_total_bytes: 3072,
            max_single_file_bytes: 1024,
        },
    )
    .expect("exact cumulative limit succeeds");
    assert_eq!(std::fs::read(&out_path).expect("read"), app_payload);
}
