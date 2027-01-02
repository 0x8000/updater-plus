use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::LinuxInstaller;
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

impl LinuxInstaller {
    pub(crate) fn select_system_package_command(
        kind: LinuxPackageKind,
        package_path: &Path,
        is_downgrade: bool,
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
                    let subcommand = if is_downgrade { "downgrade" } else { "install" };
                    SystemPackageCommand {
                        program: "dnf",
                        args: vec![
                            OsString::from(subcommand),
                            OsString::from("-y"),
                            OsString::from("--setopt=localpkg_gpgcheck=0"),
                            pkg,
                        ],
                    }
                } else if tool_available("zypper") {
                    let mut args = vec![
                        OsString::from("--non-interactive"),
                        OsString::from("install"),
                        OsString::from("--allow-unsigned-rpm"),
                    ];
                    if is_downgrade {
                        args.push(OsString::from("--oldpackage"));
                    }
                    args.push(pkg);
                    SystemPackageCommand {
                        program: "zypper",
                        args,
                    }
                } else {
                    let mut args = vec![OsString::from("-U")];
                    if is_downgrade {
                        args.push(OsString::from("--oldpackage"));
                    }
                    args.push(OsString::from("--"));
                    args.push(pkg);
                    SystemPackageCommand {
                        program: "rpm",
                        args,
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

        // `apt-get`, `dnf`, and `zypper` require local package paths to carry the lowercase
        // `.deb`/`.rpm` extension, whereas `PackageCache` stores artifacts as `current.pkg`.
        if abs_path
            .extension()
            .is_some_and(|ext| ext == kind.extension())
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

    pub(super) fn install_system_package(
        package_path: &Path,
        kind: LinuxPackageKind,
        is_downgrade: bool,
    ) -> Result<()> {
        let (resolved_path, _stage_guard) = Self::stage_system_package_path(package_path, kind)?;
        let cmd = Self::select_system_package_command(
            kind,
            &resolved_path,
            is_downgrade,
            Self::command_exists_in_path,
        );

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
                .arg("--")
                .arg(cmd.program)
                .args(&cmd.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take()
                && let Err(err) = writeln!(stdin, "{password}")
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err.into());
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
}
