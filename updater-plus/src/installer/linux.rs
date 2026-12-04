use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::MultiGzDecoder;

use super::InstallContext;
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinuxPackageKind {
    Deb,
    Rpm,
}

impl LinuxPackageKind {
    fn extension(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Rpm => "rpm",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemPackageCommand {
    pub(crate) program: &'static str,
    pub(crate) args: Vec<OsString>,
}

pub(crate) struct LinuxInstaller;

impl LinuxInstaller {
    pub(crate) fn install(package_path: &Path, context: &InstallContext) -> Result<()> {
        let header = Self::read_header(package_path)?;
        match context.bundle_type.as_deref() {
            Some("deb") => {
                if !infer::archive::is_deb(&header) {
                    return Err(Error::InvalidPackageFormat(
                        "expected a .deb package for deb installation".into(),
                    ));
                }
                return Self::install_system_package(package_path, LinuxPackageKind::Deb);
            }
            Some("rpm") => {
                if !infer::archive::is_rpm(&header) {
                    return Err(Error::InvalidPackageFormat(
                        "expected a .rpm package for rpm installation".into(),
                    ));
                }
                return Self::install_system_package(package_path, LinuxPackageKind::Rpm);
            }
            Some("appimage") => {
                if infer::archive::is_deb(&header) || infer::archive::is_rpm(&header) {
                    return Err(Error::InvalidPackageFormat(
                        "expected an AppImage package for appimage installation".into(),
                    ));
                }
                return Self::install_appimage(package_path, &header, &context.extract_path);
            }
            _ => {}
        }
        if infer::archive::is_deb(&header) {
            return Self::install_system_package(package_path, LinuxPackageKind::Deb);
        }
        if infer::archive::is_rpm(&header) {
            return Self::install_system_package(package_path, LinuxPackageKind::Rpm);
        }
        Self::install_appimage(package_path, &header, &context.extract_path)
    }

    pub(crate) fn install_appimage(
        package_path: &Path,
        header: &[u8],
        target_path: &Path,
    ) -> Result<()> {
        let target_meta = target_path.metadata()?;
        if !target_meta.is_file() {
            return Err(Error::UnsupportedPlatform);
        }
        let target_perms = target_meta.permissions();
        let target_dir = target_path.parent().ok_or_else(|| {
            Error::Install("cannot determine parent directory of target AppImage".into())
        })?;

        // Stage inside the destination directory (same filesystem) so `rename` atomically replaces
        // the target AppImage without ever leaving it missing, matching electron-updater's AppImageUpdater.
        let stage_dir = tempfile::Builder::new()
            .prefix(".updater-plus-appimage-stage-")
            .tempdir_in(target_dir)?;
        std::fs::set_permissions(stage_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let staged_path = stage_dir.path().join("update.AppImage");

        if infer::archive::is_gz(header) {
            Self::extract_appimage_from_targz(package_path, &staged_path)?;
        } else if infer::archive::is_zip(header) {
            Self::extract_appimage_from_zip(package_path, &staged_path)?;
        } else {
            std::fs::copy(package_path, &staged_path)?;
        }

        let final_perms = if target_perms.mode() & 0o100 != 0 {
            target_perms
        } else {
            std::fs::Permissions::from_mode(0o755)
        };
        std::fs::set_permissions(&staged_path, final_perms)?;
        std::fs::rename(&staged_path, target_path)?;
        Ok(())
    }

    fn extract_appimage_from_targz(archive_path: &Path, target_path: &Path) -> Result<()> {
        let file = File::open(archive_path)?;
        let decoder = MultiGzDecoder::new(file);
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let is_appimage_file = entry.header().entry_type().is_file()
                && entry
                    .path()
                    .ok()
                    .and_then(|path| {
                        path.extension()
                            .map(|ext| ext.eq_ignore_ascii_case("AppImage"))
                    })
                    .unwrap_or(false);
            if is_appimage_file {
                entry.unpack(target_path)?;
                return Ok(());
            }
        }
        Err(Error::InvalidPackageFormat(
            "AppImage binary not found in tar.gz archive".into(),
        ))
    }

    fn extract_appimage_from_zip(archive_path: &Path, target_path: &Path) -> Result<()> {
        let file = File::open(archive_path)?;
        let mut archive = zip::ZipArchive::new(file)?;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            let is_appimage_file = entry.is_file()
                && Path::new(entry.name())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("AppImage"));
            if is_appimage_file {
                let mut out = File::create(target_path)?;
                std::io::copy(&mut entry, &mut out)?;
                return Ok(());
            }
        }
        Err(Error::InvalidPackageFormat(
            "AppImage binary not found in zip archive".into(),
        ))
    }

    pub(crate) fn select_system_package_command(
        kind: LinuxPackageKind,
        package_path: &Path,
        tool_available: impl Fn(&str) -> bool,
    ) -> SystemPackageCommand {
        let pkg = package_path.as_os_str().to_os_string();
        match kind {
            LinuxPackageKind::Deb => {
                if tool_available("apt-get") {
                    SystemPackageCommand {
                        program: "apt-get",
                        args: vec![
                            OsString::from("install"),
                            OsString::from("-y"),
                            OsString::from("--no-remove"),
                            OsString::from("--allow-downgrades"),
                            OsString::from("-o"),
                            OsString::from("DPkg::Lock::Timeout=120"),
                            OsString::from("--"),
                            pkg,
                        ],
                    }
                } else {
                    SystemPackageCommand {
                        program: "dpkg",
                        args: vec![OsString::from("-i"), OsString::from("--"), pkg],
                    }
                }
            }
            LinuxPackageKind::Rpm => {
                if tool_available("dnf") {
                    SystemPackageCommand {
                        program: "dnf",
                        args: vec![
                            OsString::from("install"),
                            OsString::from("-y"),
                            OsString::from("--setopt=localpkg_gpgcheck=0"),
                            pkg,
                        ],
                    }
                } else if tool_available("zypper") {
                    SystemPackageCommand {
                        program: "zypper",
                        args: vec![
                            OsString::from("--non-interactive"),
                            OsString::from("install"),
                            OsString::from("--allow-unsigned-rpm"),
                            pkg,
                        ],
                    }
                } else {
                    SystemPackageCommand {
                        program: "rpm",
                        args: vec![OsString::from("-U"), OsString::from("--"), pkg],
                    }
                }
            }
        }
    }

    pub(crate) fn stage_system_package_path(
        package_path: &Path,
        kind: LinuxPackageKind,
    ) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
        let abs_path = if package_path.is_absolute() {
            package_path.to_path_buf()
        } else {
            std::fs::canonicalize(package_path).unwrap_or_else(|_| {
                if package_path.starts_with(".") {
                    package_path.to_path_buf()
                } else {
                    Path::new(".").join(package_path)
                }
            })
        };

        // `apt-get`, `dnf`, and `zypper` require local package paths to carry the `.deb`/`.rpm`
        // extension, whereas `PackageCache` stores artifacts as `current.pkg`.
        if abs_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(kind.extension()))
        {
            return Ok((abs_path, None));
        }

        let stage_dir = match abs_path.parent() {
            Some(parent) => tempfile::Builder::new()
                .prefix(".updater-plus-pkg-stage-")
                .tempdir_in(parent)
                .or_else(|_| {
                    tempfile::Builder::new()
                        .prefix("updater-plus-pkg-stage-")
                        .tempdir()
                })?,
            None => tempfile::Builder::new()
                .prefix("updater-plus-pkg-stage-")
                .tempdir()?,
        };
        std::fs::set_permissions(stage_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let staged_path = stage_dir
            .path()
            .join(format!("update.{}", kind.extension()));
        if std::fs::hard_link(&abs_path, &staged_path).is_err() {
            std::fs::copy(&abs_path, &staged_path)?;
        }
        Ok((staged_path, Some(stage_dir)))
    }

    fn command_exists_in_path(tool: &str) -> bool {
        let is_executable = |path: PathBuf| {
            std::fs::metadata(&path)
                .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
                .unwrap_or(false)
        };
        if let Some(path_var) = std::env::var_os("PATH")
            && std::env::split_paths(&path_var).any(|dir| is_executable(dir.join(tool)))
        {
            return true;
        }
        ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .into_iter()
            .any(|dir| is_executable(Path::new(dir).join(tool)))
    }

    fn install_system_package(package_path: &Path, kind: LinuxPackageKind) -> Result<()> {
        let (resolved_path, _stage_guard) = Self::stage_system_package_path(package_path, kind)?;
        let cmd =
            Self::select_system_package_command(kind, &resolved_path, Self::command_exists_in_path);

        match Command::new("pkexec")
            .arg(cmd.program)
            .args(&cmd.args)
            .status()
        {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) if status.code() == Some(126) => {
                return Err(Error::Install(
                    "package installation cancelled by user".into(),
                ));
            }
            Ok(status) if status.code() != Some(127) => {
                return Err(Error::Install(format!(
                    "package installation via `pkexec {}` exited with status {status}",
                    cmd.program
                )));
            }
            _ => {}
        }

        if let Some(password) = Self::prompt_graphical_password() {
            let mut child = Command::new("sudo")
                .arg("-S")
                .arg(cmd.program)
                .args(&cmd.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                writeln!(stdin, "{password}")?;
            }
            let output = child.wait_with_output()?;
            if output.status.success() {
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Install(format!(
                "package installation via `sudo -S {}` exited with status {}: {}",
                cmd.program,
                output.status,
                stderr.trim()
            )));
        }

        let status = Command::new("sudo")
            .arg("-n")
            .arg(cmd.program)
            .args(&cmd.args)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(Error::Install(format!(
                "package installation via `{}` exited with status {status}",
                cmd.program
            )))
        }
    }

    pub(crate) fn trim_password_output(stdout: &[u8]) -> String {
        String::from_utf8_lossy(stdout)
            .trim_end_matches(['\r', '\n'])
            .to_string()
    }

    fn prompt_graphical_password() -> Option<String> {
        let zenity = Command::new("zenity")
            .args([
                "--password",
                "--title=Authentication Required",
                "--text=Enter your password to install the update:",
            ])
            .output();
        if let Ok(output) = zenity
            && output.status.success()
        {
            return Some(Self::trim_password_output(&output.stdout));
        }
        let kdialog = Command::new("kdialog")
            .args(["--password", "Enter your password to install the update:"])
            .output();
        if let Ok(output) = kdialog
            && output.status.success()
        {
            return Some(Self::trim_password_output(&output.stdout));
        }
        None
    }

    fn read_header(path: &Path) -> Result<Vec<u8>> {
        let mut file = File::open(path)?;
        let mut header = vec![0u8; 512];
        let len = file.read(&mut header)?;
        header.truncate(len);
        Ok(header)
    }
}
