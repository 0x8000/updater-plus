use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use flate2::read::MultiGzDecoder;

use super::InstallContext;
use super::archive_guard::{
    ArchiveLimits, copy_bounded, validate_relative_archive_path, validate_relative_archive_str,
};
use crate::zstd_stream::{MultiFrameZstdDecoder, is_zstd_magic};
use crate::{Error, Result};

mod system_package;

#[cfg(test)]
pub(crate) use system_package::LinuxPackageKind;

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
                return Self::install_system_package(
                    package_path,
                    system_package::LinuxPackageKind::Deb,
                    context.is_downgrade,
                );
            }
            Some("rpm") => {
                if !infer::archive::is_rpm(&header) {
                    return Err(Error::InvalidPackageFormat(
                        "expected a .rpm package for rpm installation".into(),
                    ));
                }
                return Self::install_system_package(
                    package_path,
                    system_package::LinuxPackageKind::Rpm,
                    context.is_downgrade,
                );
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
            return Self::install_system_package(
                package_path,
                system_package::LinuxPackageKind::Deb,
                context.is_downgrade,
            );
        }
        if infer::archive::is_rpm(&header) {
            return Self::install_system_package(
                package_path,
                system_package::LinuxPackageKind::Rpm,
                context.is_downgrade,
            );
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
            let decoder = MultiGzDecoder::new(File::open(package_path)?);
            Self::extract_appimage_from_tar(decoder, &staged_path, "tar.gz")?;
        } else if is_zstd_magic(header) {
            let decoder = MultiFrameZstdDecoder::new(File::open(package_path)?);
            Self::extract_appimage_from_tar(decoder, &staged_path, "tar.zst")?;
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

    fn extract_appimage_from_tar<R: Read>(
        reader: R,
        target_path: &Path,
        format: &str,
    ) -> Result<()> {
        Self::extract_appimage_from_tar_bounded(reader, target_path, format, ArchiveLimits::DEFAULT)
    }

    pub(crate) fn extract_appimage_from_tar_bounded<R: Read>(
        reader: R,
        target_path: &Path,
        format: &str,
        limits: ArchiveLimits,
    ) -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        let mut seen = 0usize;
        let mut total_bytes = 0u64;
        for entry in archive.entries()? {
            let mut entry = entry?;
            seen += 1;
            if seen > limits.max_entries {
                return Err(Error::InvalidPackageFormat(format!(
                    "{format} archive exceeds maximum entry limit"
                )));
            }
            let rel = validate_relative_archive_path(&entry.path()?)?;
            let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
            let file_cap = limits.max_single_file_bytes.min(remaining);
            let is_appimage_file = entry.header().entry_type().is_file()
                && rel
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("AppImage"));
            if is_appimage_file {
                let mut out = File::create(target_path)?;
                copy_bounded(&mut entry, &mut out, file_cap)?;
                return Ok(());
            }
            let skipped = copy_bounded(&mut entry, &mut std::io::sink(), file_cap)?;
            total_bytes = total_bytes.saturating_add(skipped);
        }
        Err(Error::InvalidPackageFormat(format!(
            "AppImage binary not found in {format} archive"
        )))
    }

    fn extract_appimage_from_zip(archive_path: &Path, target_path: &Path) -> Result<()> {
        let limits = ArchiveLimits::DEFAULT;
        let file = File::open(archive_path)?;
        let mut archive = zip::ZipArchive::new(file)?;
        if archive.len() > limits.max_entries {
            return Err(Error::InvalidPackageFormat(
                "zip archive exceeds maximum entry limit".into(),
            ));
        }
        let file_cap = limits.max_single_file_bytes.min(limits.max_total_bytes);
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            if entry.is_symlink() {
                continue;
            }
            let rel = validate_relative_archive_str(entry.name())?;
            let is_appimage_file = entry.is_file()
                && rel
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("AppImage"));
            if is_appimage_file {
                let mut out = File::create(target_path)?;
                copy_bounded(&mut entry, &mut out, file_cap)?;
                return Ok(());
            }
        }
        Err(Error::InvalidPackageFormat(
            "AppImage binary not found in zip archive".into(),
        ))
    }

    fn read_header(path: &Path) -> Result<Vec<u8>> {
        let mut file = File::open(path)?;
        let mut header = vec![0u8; 512];
        let len = file.read(&mut header)?;
        header.truncate(len);
        Ok(header)
    }
}
