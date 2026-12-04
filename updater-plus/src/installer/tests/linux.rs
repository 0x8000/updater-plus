#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::os::unix::fs::PermissionsExt;
#[cfg(all(feature = "native-installer", target_os = "linux"))]
use std::path::Path;

#[cfg(all(feature = "native-installer", target_os = "linux"))]
use crate::installer::linux::{LinuxInstaller, LinuxPackageKind};

#[cfg(all(feature = "native-installer", target_os = "linux"))]
#[test]
fn selects_linux_package_managers_stages_extension_and_preserves_password_spaces() {
    let deb_path = Path::new("/var/cache/myapp/update.deb");
    let apt_cmd =
        LinuxInstaller::select_system_package_command(LinuxPackageKind::Deb, deb_path, |tool| {
            tool == "apt-get"
        });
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

    let dpkg_cmd =
        LinuxInstaller::select_system_package_command(LinuxPackageKind::Deb, deb_path, |_| false);
    assert_eq!(dpkg_cmd.program, "dpkg");
    assert_eq!(
        dpkg_cmd.args,
        vec!["-i", "--", "/var/cache/myapp/update.deb"]
    );

    let rpm_path = Path::new("/var/cache/myapp/update.rpm");
    let dnf_over_zypper =
        LinuxInstaller::select_system_package_command(LinuxPackageKind::Rpm, rpm_path, |tool| {
            tool == "dnf" || tool == "zypper"
        });
    assert_eq!(dnf_over_zypper.program, "dnf");
    assert_eq!(
        dnf_over_zypper.args,
        vec![
            "install",
            "-y",
            "--setopt=localpkg_gpgcheck=0",
            "/var/cache/myapp/update.rpm",
        ]
    );

    let zypper_cmd =
        LinuxInstaller::select_system_package_command(LinuxPackageKind::Rpm, rpm_path, |tool| {
            tool == "zypper"
        });
    assert_eq!(zypper_cmd.program, "zypper");
    assert_eq!(
        zypper_cmd.args,
        vec![
            "--non-interactive",
            "install",
            "--allow-unsigned-rpm",
            "/var/cache/myapp/update.rpm",
        ]
    );

    let rpm_cmd =
        LinuxInstaller::select_system_package_command(LinuxPackageKind::Rpm, rpm_path, |_| false);
    assert_eq!(rpm_cmd.program, "rpm");
    assert_eq!(
        rpm_cmd.args,
        vec!["-U", "--", "/var/cache/myapp/update.rpm"]
    );

    // PackageCache writes `current.pkg`; staging must give apt/dnf/zypper `.deb`/`.rpm` suffix
    // inside a 0700 directory without removing the cached source on drop.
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

    let named_deb = dir.path().join("already.deb");
    std::fs::write(&named_deb, b"deb-bytes").expect("write named");
    let (direct_deb, no_guard) =
        LinuxInstaller::stage_system_package_path(&named_deb, LinuxPackageKind::Deb)
            .expect("direct deb");
    assert!(no_guard.is_none());
    assert_eq!(direct_deb, named_deb);

    // Password parsing trims only trailing CR/LF while preserving leading/trailing spaces.
    assert_eq!(
        LinuxInstaller::trim_password_output(b"  secret pass  \n"),
        "  secret pass  "
    );
    assert_eq!(
        LinuxInstaller::trim_password_output(b"\tspaced\t\r\n"),
        "\tspaced\t"
    );
    assert_eq!(LinuxInstaller::trim_password_output(b"plain"), "plain");
}
