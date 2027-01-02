use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::read::MultiGzDecoder;

use super::InstallContext;
use super::archive_guard::{
    ArchiveLimits, unpack_app_tar_bounded, validate_macos_zip_archive, verify_extracted_bundle_tree,
};
use super::codesign::{MacosCodeSignVerifier, MacosSigningRequirement};
use crate::zstd_stream::{MultiFrameZstdDecoder, is_zstd_magic};
use crate::{Error, Result};

/// macOS `.app` bundle installer supporting direct replacement and AppleScript elevation.
///
/// Note: In-place `.app` replacement and elevated AppleScript swaps are incompatible with the
/// macOS App Sandbox (including Mac App Store builds and sandboxed Developer ID apps). Sandboxed
/// macOS applications should rely on the App Store or inject a custom [`super::UpdateInstaller`]
/// (such as a Sparkle/XPC updater). Non-sandboxed apps should relaunch promptly after installation
/// completes because the previous `.app` bundle is removed once the atomic swap succeeds.
pub(crate) struct MacosInstaller;

impl MacosInstaller {
    pub(crate) fn install(package_path: &Path, context: &InstallContext) -> Result<()> {
        Self::validate_target_app_bundle(&context.extract_path)?;

        let mut header = [0u8; 512];
        let len = File::open(package_path)?.read(&mut header)?;
        let header = &header[..len];

        let parent_dir = context
            .extract_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty());
        let tmp_extract = match parent_dir
            .map(|dir| {
                tempfile::Builder::new()
                    .prefix(".updater_plus_updated_app_")
                    .tempdir_in(dir)
            })
            .transpose()
        {
            Ok(Some(dir)) => dir,
            Ok(None) => tempfile::Builder::new()
                .prefix("updater_plus_updated_app")
                .tempdir()?,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                tempfile::Builder::new()
                    .prefix("updater_plus_updated_app")
                    .tempdir()?
            }
            Err(error) => return Err(error.into()),
        };
        let extracted_app = if infer::archive::is_zip(header) {
            Self::extract_app_from_zip(package_path, tmp_extract.path())?
        } else if infer::archive::is_gz(header) {
            let decoder = MultiGzDecoder::new(File::open(package_path)?);
            Self::extract_app_from_tar(decoder, tmp_extract.path())?
        } else if is_zstd_magic(header) {
            let decoder = MultiFrameZstdDecoder::new(File::open(package_path)?);
            Self::extract_app_from_tar(decoder, tmp_extract.path())?
        } else {
            return Err(Error::InvalidPackageFormat(
                "macOS update package must be a .zip, .app.tar.gz, or .app.tar.zst archive".into(),
            ));
        };

        let signing_requirement =
            MacosCodeSignVerifier::verify_bundle_update(&context.extract_path, &extracted_app)?;

        let tmp_backup = match parent_dir
            .map(|dir| {
                tempfile::Builder::new()
                    .prefix(".updater_plus_backup_")
                    .tempdir_in(dir)
            })
            .transpose()
        {
            Ok(Some(dir)) => Some(dir),
            Ok(None) => Some(
                tempfile::Builder::new()
                    .prefix("updater_plus_current_app")
                    .tempdir()?,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => None,
            Err(error) => return Err(error.into()),
        };

        if let Some(tmp_backup) = tmp_backup {
            let backup_dest = tmp_backup.path().join("current.app");
            match std::fs::rename(&context.extract_path, &backup_dest) {
                Ok(()) => {
                    if let Err(error) = Self::move_or_ditto(&extracted_app, &context.extract_path) {
                        let _ = std::fs::remove_dir_all(&context.extract_path);
                        if let Err(rollback_err) =
                            std::fs::rename(&backup_dest, &context.extract_path)
                        {
                            let preserved = tmp_backup.keep();
                            tracing::error!(
                                backup = %preserved.display(),
                                error = %rollback_err,
                                "macOS rollback rename failed; preserved previous app bundle backup"
                            );
                        }
                        return Err(error);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::CrossesDevices
                    ) =>
                {
                    Self::elevate_replace(
                        &extracted_app,
                        &context.extract_path,
                        &signing_requirement,
                    )?;
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            Self::elevate_replace(&extracted_app, &context.extract_path, &signing_requirement)?;
        }

        let _ = Command::new("/usr/bin/touch")
            .arg(&context.extract_path)
            .status();
        Ok(())
    }

    pub(crate) fn validate_target_app_bundle(target_app: &Path) -> Result<()> {
        if !target_app
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        {
            return Err(Error::UnsupportedPlatform);
        }
        let meta = std::fs::symlink_metadata(target_app)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(Error::Install(format!(
                "macOS update target '{}' must be an existing .app bundle directory",
                target_app.display()
            )));
        }
        Ok(())
    }

    fn move_or_ditto(source_app: &Path, target_app: &Path) -> Result<()> {
        match std::fs::rename(source_app, target_app) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => {
                let output = Command::new("/usr/bin/ditto")
                    .arg(source_app)
                    .arg(target_app)
                    .output()?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(Error::Install(format!(
                        "ditto cross-volume copy failed: {}",
                        stderr.trim()
                    )));
                }
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    pub(crate) fn extract_app_from_tar<R: Read>(reader: R, dest: &Path) -> Result<PathBuf> {
        unpack_app_tar_bounded(reader, dest, ArchiveLimits::DEFAULT)?;
        let app_bundle = Self::locate_app_bundle(dest)?;
        verify_extracted_bundle_tree(&app_bundle)?;
        Ok(app_bundle)
    }

    pub(crate) fn extract_app_from_zip(archive_path: &Path, dest: &Path) -> Result<PathBuf> {
        validate_macos_zip_archive(archive_path, ArchiveLimits::DEFAULT)?;
        // Use macOS native `ditto` (matching Squirrel.Mac) so framework symlinks, executable bits,
        // and extended attributes required by codesign/Gatekeeper remain intact.
        let output = Command::new("/usr/bin/ditto")
            .args(["-x", "-k"])
            .arg(archive_path)
            .arg(dest)
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Install(format!(
                "ditto zip extraction failed: {}",
                stderr.trim()
            )));
        }
        let app_bundle = Self::locate_app_bundle(dest)?;
        verify_extracted_bundle_tree(&app_bundle)?;
        Ok(app_bundle)
    }

    fn locate_app_bundle(dir: &Path) -> Result<PathBuf> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let path = entry.path();
            if !file_type.is_symlink()
                && file_type.is_dir()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            {
                return Ok(path);
            }
        }
        Err(Error::InvalidPackageFormat(
            "macOS .app bundle not found inside update archive".into(),
        ))
    }

    pub(crate) fn build_elevated_replace_script(
        new_app: &Path,
        target_app: &Path,
        requirement: &MacosSigningRequirement,
    ) -> String {
        fn shell_quote_str(raw: &str) -> String {
            let escaped = raw.replace('\'', "'\\''");
            format!("'{escaped}'")
        }

        fn shell_quote(path: &Path) -> String {
            shell_quote_str(&path.to_string_lossy())
        }

        let stage_parent = target_app
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/private/tmp"));
        let stage_template = stage_parent.join(".updater-plus-stage.XXXXXX");

        let mut steps = vec![
            "umask 077".to_string(),
            format!(
                "stage=$(/usr/bin/mktemp -d {})",
                shell_quote(&stage_template)
            ),
            "/bin/chmod 700 \"$stage\"".to_string(),
            "trap '/bin/rm -rf \"$stage\"' EXIT".to_string(),
            "staged=\"$stage/new.app\"".to_string(),
            "backup=\"$stage/backup.app\"".to_string(),
            format!("/usr/bin/ditto {} \"$staged\"", shell_quote(new_app)),
        ];

        // Re-verify codesign inside the root-owned 0700 staging directory to close any TOCTOU
        // tampering window while the administrator prompt was awaiting user input.
        match requirement {
            MacosSigningRequirement::Unsigned => {}
            MacosSigningRequirement::AdHoc => {
                steps.push("/usr/bin/codesign --verify --deep --strict \"$staged\"".to_string());
            }
            MacosSigningRequirement::Designated(designated) => {
                steps.push("/usr/bin/codesign --verify --deep --strict \"$staged\"".to_string());
                steps.push(format!(
                    "/usr/bin/codesign --verify --strict -R {} \"$staged\"",
                    shell_quote_str(designated)
                ));
            }
        }

        let dst = shell_quote(target_app);
        steps.push(format!("owner=$(/usr/bin/stat -f '%u:%g' {dst})"));
        steps.push("/usr/sbin/chown -Rh \"$owner\" \"$staged\"".to_string());
        steps.push(format!("/bin/mv -f {dst} \"$backup\""));
        steps.push(format!(
            "if ! /bin/mv -f \"$staged\" {dst}; then if ! /bin/mv -f \"$backup\" {dst}; then trap - EXIT; fi; exit 1; fi"
        ));

        steps.join(" && ")
    }

    fn elevate_replace(
        new_app: &Path,
        target_app: &Path,
        requirement: &MacosSigningRequirement,
    ) -> Result<()> {
        fn escape_applescript_string(shell_cmd: &str) -> String {
            shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        }

        let shell_cmd = Self::build_elevated_replace_script(new_app, target_app, requirement);
        let script_src = format!(
            "do shell script \"{}\" with administrator privileges",
            escape_applescript_string(&shell_cmd)
        );
        let mut script =
            osakit::Script::new_from_source(osakit::Language::AppleScript, &script_src);
        script
            .compile()
            .map_err(|error| Error::Install(format!("compile AppleScript failed: {error:?}")))?;
        script.execute().map_err(|error| {
            Error::Install(format!("elevated macOS app swap failed: {error:?}"))
        })?;
        Ok(())
    }
}
