use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOW;
use windows_sys::w;

use super::InstallContext;
use super::archive_guard::{ArchiveLimits, copy_bounded, extract_zip_no_symlinks_bounded};
use super::authenticode::{AuthenticodePolicy, WindowsAuthenticodeVerifier};
use crate::config::WindowsInstallMode;
use crate::zstd_stream::{MultiFrameZstdDecoder, is_zstd_magic};
use crate::{Error, Result};

pub(crate) struct WindowsInstaller;

impl WindowsInstaller {
    pub(crate) fn install(package_path: &Path, context: &InstallContext) -> Result<()> {
        let (temp_dir, installer_path, is_msi) = Self::prepare_installer(package_path, context)?;

        if let Some(windows) = context.windows.as_ref()
            && !windows.publisher_name.is_empty()
        {
            WindowsAuthenticodeVerifier::verify_file(
                &installer_path,
                &AuthenticodePolicy {
                    publisher_names: &windows.publisher_name,
                    allow_catalog_signature: windows.allow_catalog_signature,
                },
            )?;
        }

        let (executable, parameters) = Self::build_launch_args(&installer_path, is_msi, context)?;

        let file_wide = Self::encode_wide(&executable);
        let params_wide = Self::encode_wide(&parameters);
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                w!("open"),
                file_wide.as_ptr(),
                params_wide.as_ptr(),
                std::ptr::null(),
                SW_SHOW,
            )
        };
        let code = result as isize;
        if code <= 32 {
            return Err(Error::Install(format!(
                "ShellExecuteW failed to launch Windows installer with code {code}"
            )));
        }
        // Keep the staging directory only after the OS installer process has launched.
        // Return cleanly so the host application can complete IPC replies, run Drop handlers,
        // and shut down gracefully while the detached installer runs.
        let _ = temp_dir.keep();
        Ok(())
    }

    pub(crate) fn prepare_installer(
        package_path: &Path,
        context: &InstallContext,
    ) -> Result<(tempfile::TempDir, PathBuf, bool)> {
        Self::prepare_installer_in(package_path, context, &std::env::temp_dir())
    }

    pub(crate) fn prepare_installer_in(
        package_path: &Path,
        context: &InstallContext,
        temp_root: &Path,
    ) -> Result<(tempfile::TempDir, PathBuf, bool)> {
        let mut header = [0u8; 512];
        let len = File::open(package_path)?.read(&mut header)?;
        let header = &header[..len];
        let safe_name = Self::sanitize_stem(&context.app_name);
        let safe_version = Self::sanitize_stem(&context.version);
        Self::sweep_stale_staging_dirs(temp_root, &safe_name);

        let temp_dir = tempfile::Builder::new()
            .prefix(&format!("{safe_name}-updater-{safe_version}-"))
            .tempdir_in(temp_root)?;

        if infer::archive::is_zip(header) {
            extract_zip_no_symlinks_bounded(package_path, temp_dir.path(), ArchiveLimits::DEFAULT)?;
            if let Some((installer_path, is_msi)) = Self::find_extracted_installer(temp_dir.path())?
            {
                return Ok((temp_dir, installer_path, is_msi));
            }
            return Err(Error::InvalidPackageFormat(
                "Windows installer (.exe or .msi) not found inside zip archive".into(),
            ));
        }

        if is_zstd_magic(header) {
            return Self::stage_zstd_installer(package_path, temp_dir, &safe_name, &safe_version);
        }
        if infer::app::is_exe(header) {
            let dest = temp_dir
                .path()
                .join(format!("{safe_name}-{safe_version}-setup.exe"));
            std::fs::copy(package_path, &dest)?;
            return Ok((temp_dir, dest, false));
        }
        if infer::archive::is_msi(header) {
            let dest = temp_dir
                .path()
                .join(format!("{safe_name}-{safe_version}.msi"));
            std::fs::copy(package_path, &dest)?;
            return Ok((temp_dir, dest, true));
        }
        Err(Error::InvalidPackageFormat(
            "Windows update package must be .exe, .msi, .zip, or .zst".into(),
        ))
    }

    fn find_extracted_installer(dir: &Path) -> Result<Option<(PathBuf, bool)>> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|entry| entry.path())
            .collect();
        entries.sort();

        let mut subdirs = Vec::new();
        for path in entries {
            let meta = std::fs::symlink_metadata(&path)?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                subdirs.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                return Ok(Some((path, false)));
            }
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"))
            {
                return Ok(Some((path, true)));
            }
        }
        for sub in subdirs {
            if let Some(found) = Self::find_extracted_installer(&sub)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn stage_zstd_installer(
        package_path: &Path,
        temp_dir: tempfile::TempDir,
        safe_name: &str,
        safe_version: &str,
    ) -> Result<(tempfile::TempDir, PathBuf, bool)> {
        let raw_path = temp_dir.path().join("payload.bin");
        let mut decoder = MultiFrameZstdDecoder::new(File::open(package_path)?);
        let mut out = File::create(&raw_path)?;
        copy_bounded(
            &mut decoder,
            &mut out,
            ArchiveLimits::DEFAULT.max_single_file_bytes,
        )?;
        drop(out);

        let mut inner_header = [0u8; 512];
        let inner_len = File::open(&raw_path)?.read(&mut inner_header)?;
        let inner_header = &inner_header[..inner_len];
        if infer::app::is_exe(inner_header) {
            let dest = temp_dir
                .path()
                .join(format!("{safe_name}-{safe_version}-setup.exe"));
            std::fs::rename(&raw_path, &dest)?;
            return Ok((temp_dir, dest, false));
        }
        if infer::archive::is_msi(inner_header) {
            let dest = temp_dir
                .path()
                .join(format!("{safe_name}-{safe_version}.msi"));
            std::fs::rename(&raw_path, &dest)?;
            return Ok((temp_dir, dest, true));
        }
        Err(Error::InvalidPackageFormat(
            "zstd-compressed Windows update package must contain a .exe or .msi installer".into(),
        ))
    }

    pub(super) fn build_launch_args(
        installer_path: &Path,
        is_msi: bool,
        context: &InstallContext,
    ) -> Result<(OsString, OsString)> {
        let windows = context.windows.clone().unwrap_or_default();

        if is_msi {
            let system_root = std::env::var("SystemRoot")
                .or_else(|_| std::env::var("windir"))
                .ok();
            let msiexec = WindowsAuthenticodeVerifier::windows_system32_path(
                system_root.as_deref(),
                "msiexec.exe",
            )
            .map_err(|err| Error::Install(err.to_string()))?;
            let mut args = vec![format!("/i \"{}\"", installer_path.display())];
            match windows.install_mode {
                WindowsInstallMode::Passive => args.push("/passive".into()),
                WindowsInstallMode::Quiet => args.push("/quiet".into()),
                WindowsInstallMode::BasicUi => args.push("/qb".into()),
            }
            if context.restart_after_install {
                args.push("LAUNCHAPPONEXIT=1".into());
            }
            args.extend(windows.installer_args.iter().cloned());
            return Ok((OsString::from(msiexec), OsString::from(args.join(" "))));
        }

        let args = windows.build_exe_args(context.restart_after_install);
        Ok((
            installer_path.as_os_str().to_os_string(),
            OsString::from(args.join(" ")),
        ))
    }

    pub(crate) fn sweep_stale_staging_dirs(temp_root: &Path, safe_name: &str) {
        let Ok(entries) = std::fs::read_dir(temp_root) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            // Skip symlinks and NTFS junctions when sweeping a shared temp directory.
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if Self::is_stale_staging_dir_name(name_str, safe_name) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }

    pub(crate) fn is_stale_staging_dir_name(name: &str, safe_name: &str) -> bool {
        // Current format: `<safe_name>-updater-<safe_version>-<random>`.
        if let Some(rest) = name
            .strip_prefix(safe_name)
            .and_then(|s| s.strip_prefix("-updater-"))
        {
            return rest
                .rsplit_once('-')
                .is_some_and(|(version, suffix)| !version.is_empty() && !suffix.is_empty());
        }

        // Legacy v0.5.1 format: `<safe_name>-<safe_version>-updater-<random>`.
        // Require `version_part` to start with a version digit (or `v<digit>`) so hyphenated
        // sibling app names such as `<safe_name>-Helper-0.1.0-updater-xxx` are never matched.
        let Some(rest) = name
            .strip_prefix(safe_name)
            .and_then(|s| s.strip_prefix('-'))
        else {
            return false;
        };
        let Some((version_part, suffix)) = rest.rsplit_once("-updater-") else {
            return false;
        };
        let mut chars = version_part.chars();
        let looks_like_version = match chars.next() {
            Some(ch) if ch.is_ascii_digit() => true,
            Some('v' | 'V') => chars.next().is_some_and(|ch| ch.is_ascii_digit()),
            _ => false,
        };
        looks_like_version && !suffix.is_empty()
    }

    pub(crate) fn sanitize_stem(raw: &str) -> String {
        let cleaned: String = raw
            .chars()
            .map(|ch| {
                if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                    || ch.is_control()
                {
                    '_'
                } else {
                    ch
                }
            })
            .collect();
        let trimmed = cleaned.trim_matches([' ', '.']);
        if trimmed.is_empty() {
            "app".into()
        } else {
            trimmed.to_string()
        }
    }

    fn encode_wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }
}
