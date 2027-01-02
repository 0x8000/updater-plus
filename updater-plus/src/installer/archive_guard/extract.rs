#[cfg(all(unix, any(target_os = "macos", test)))]
use std::collections::HashSet;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
use std::fs::File;
#[cfg(all(unix, any(target_os = "macos", test)))]
use std::io::Read;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
use std::path::Path;
#[cfg(all(unix, any(target_os = "macos", test)))]
use std::path::PathBuf;

#[cfg(all(unix, any(target_os = "macos", test)))]
use super::validate_relative_archive_path;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
use super::{
    ArchiveLimits, copy_bounded, ensure_no_symlink_ancestors, validate_relative_archive_str,
};
#[cfg(all(unix, any(target_os = "macos", test)))]
use super::{MAX_SYMLINK_TARGET_BYTES, validate_link_target};
#[cfg(any(target_os = "macos", target_os = "windows", test))]
use crate::{Error, Result};

/// Pre-validates every entry of a macOS `.zip` update archive before extraction.
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) fn validate_macos_zip_archive(archive_path: &Path, limits: ArchiveLimits) -> Result<()> {
    let mut archive = zip::ZipArchive::new(File::open(archive_path)?)?;
    if archive.len() > limits.max_entries {
        return Err(Error::InvalidPackageFormat(format!(
            "zip archive contains {} entries, exceeding limit {}",
            archive.len(),
            limits.max_entries
        )));
    }

    let mut total_bytes = 0u64;
    let mut symlink_paths: HashSet<PathBuf> = HashSet::new();
    let mut occupied_paths: HashSet<PathBuf> = HashSet::new();
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx)?;
        let raw_name = entry.name().to_string();
        let is_dir_hint = raw_name.ends_with('/') || raw_name.ends_with('\\');
        let rel = validate_relative_archive_str(&raw_name)?;
        // Normalize case so validation matches default case-insensitive APFS/HFS+ semantics.
        let rel_ci: PathBuf = rel
            .iter()
            .map(|part| part.to_string_lossy().to_lowercase())
            .collect();

        if rel_ci
            .ancestors()
            .take_while(|anc| !anc.as_os_str().is_empty())
            .any(|anc| symlink_paths.contains(anc))
        {
            return Err(Error::InvalidPackageFormat(format!(
                "zip entry '{}' traverses through or overwrites earlier symlink entry",
                rel.display()
            )));
        }

        if entry.is_symlink() {
            if occupied_paths.contains(&rel_ci) {
                return Err(Error::InvalidPackageFormat(format!(
                    "zip symlink '{}' collides with earlier archive entry",
                    rel.display()
                )));
            }
            let mut target_bytes = Vec::new();
            copy_bounded(&mut entry, &mut target_bytes, MAX_SYMLINK_TARGET_BYTES)?;
            let target_str = std::str::from_utf8(&target_bytes).map_err(|_| {
                Error::InvalidPackageFormat("zip symlink target is not valid UTF-8".into())
            })?;
            validate_link_target(&rel, Path::new(target_str), false, true)?;
            symlink_paths.insert(rel_ci.clone());
            record_occupied_ancestors(&mut occupied_paths, &rel_ci);
            continue;
        }

        record_occupied_ancestors(&mut occupied_paths, &rel_ci);
        if entry.is_dir() || is_dir_hint {
            continue;
        }

        let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
        let file_cap = limits.max_single_file_bytes.min(remaining);
        let mut sink = std::io::sink();
        let read_bytes = copy_bounded(&mut entry, &mut sink, file_cap)?;
        total_bytes = total_bytes.saturating_add(read_bytes);
    }
    Ok(())
}

#[cfg(all(unix, any(target_os = "macos", test)))]
fn record_occupied_ancestors(occupied: &mut HashSet<PathBuf>, rel_ci: &Path) {
    for anc in rel_ci
        .ancestors()
        .take_while(|anc| !anc.as_os_str().is_empty())
    {
        if !occupied.insert(anc.to_path_buf()) && anc != rel_ci {
            break;
        }
    }
}

/// Extracts a `.zip` archive into `dest`, rejecting symlinks, path traversal, and bombs.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn extract_zip_no_symlinks_bounded(
    archive_path: &Path,
    dest: &Path,
    limits: ArchiveLimits,
) -> Result<()> {
    let mut archive = zip::ZipArchive::new(File::open(archive_path)?)?;
    if archive.len() > limits.max_entries {
        return Err(Error::InvalidPackageFormat(format!(
            "zip archive contains {} entries, exceeding limit {}",
            archive.len(),
            limits.max_entries
        )));
    }

    let mut total_bytes = 0u64;
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx)?;
        if entry.is_symlink() {
            return Err(Error::InvalidPackageFormat(format!(
                "symbolic links are not permitted in installer zip archive: '{}'",
                entry.name()
            )));
        }
        let raw_name = entry.name().to_string();
        let is_dir = entry.is_dir() || raw_name.ends_with('/') || raw_name.ends_with('\\');
        let rel = validate_relative_archive_str(&raw_name)?;
        ensure_no_symlink_ancestors(dest, &rel)?;
        let out_path = dest.join(&rel);

        if is_dir {
            std::fs::create_dir_all(&out_path)?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
        let file_cap = limits.max_single_file_bytes.min(remaining);
        let mut out_file = File::create(&out_path)?;
        let written = copy_bounded(&mut entry, &mut out_file, file_cap)?;
        total_bytes = total_bytes.saturating_add(written);
    }
    Ok(())
}

/// Unpacks a macOS `.app` tar stream into `dest` while enforcing path, link, and byte bounds.
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) fn unpack_app_tar_bounded<R: Read>(
    reader: R,
    dest: &Path,
    limits: ArchiveLimits,
) -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let mut archive = tar::Archive::new(reader);
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;

    for raw_entry in archive.entries()? {
        let mut entry = raw_entry?;
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(Error::InvalidPackageFormat(format!(
                "tar archive exceeds maximum allowed {} entries",
                limits.max_entries
            )));
        }

        let entry_type = entry.header().entry_type();
        let rel = validate_relative_archive_path(&entry.path()?)?;
        ensure_no_symlink_ancestors(dest, &rel)?;
        let out_path = dest.join(&rel);

        match entry_type {
            tar::EntryType::Directory => {
                std::fs::create_dir_all(&out_path)?;
                if let Ok(mode) = entry.header().mode() {
                    std::fs::set_permissions(
                        &out_path,
                        std::fs::Permissions::from_mode((mode & 0o777) | 0o700),
                    )?;
                }
            }
            tar::EntryType::Regular | tar::EntryType::GNUSparse => {
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
                let file_cap = limits.max_single_file_bytes.min(remaining);
                let mut out_file = File::create(&out_path)?;
                let written = copy_bounded(&mut entry, &mut out_file, file_cap)?;
                total_bytes = total_bytes.saturating_add(written);
                if let Ok(mode) = entry.header().mode() {
                    std::fs::set_permissions(
                        &out_path,
                        std::fs::Permissions::from_mode(mode & 0o777),
                    )?;
                }
            }
            tar::EntryType::Symlink => {
                let target = entry.link_name()?.ok_or_else(|| {
                    Error::InvalidPackageFormat("tar symlink missing link target".into())
                })?;
                validate_link_target(&rel, &target, false, true)?;
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                symlink(&target, &out_path)?;
            }
            tar::EntryType::Link => {
                let target = entry.link_name()?.ok_or_else(|| {
                    Error::InvalidPackageFormat("tar hardlink missing link target".into())
                })?;
                let target_rel = validate_relative_archive_path(&target)?;
                validate_link_target(&rel, &target_rel, true, true)?;
                ensure_no_symlink_ancestors(dest, &target_rel)?;
                let target_path = dest.join(&target_rel);
                let target_meta = std::fs::symlink_metadata(&target_path).map_err(|_| {
                    Error::InvalidPackageFormat(format!(
                        "tar hardlink '{}' references missing target '{}'",
                        rel.display(),
                        target_rel.display()
                    ))
                })?;
                if !target_meta.file_type().is_file() {
                    return Err(Error::InvalidPackageFormat(format!(
                        "tar hardlink '{}' target '{}' is not a regular file",
                        rel.display(),
                        target_rel.display()
                    )));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::hard_link(&target_path, &out_path)?;
            }
            other => {
                return Err(Error::InvalidPackageFormat(format!(
                    "unsupported tar entry type {other:?} for '{}'",
                    rel.display()
                )));
            }
        }
    }
    Ok(())
}

/// Walks an extracted `.app` directory tree and verifies that every symlink stays inside `bundle_root`.
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) fn verify_extracted_bundle_tree(bundle_root: &Path) -> Result<()> {
    let canonical_root = std::fs::canonicalize(bundle_root)?;
    let root_name = bundle_root
        .file_name()
        .ok_or_else(|| Error::InvalidPackageFormat("invalid bundle root path".into()))?;
    walk_bundle_dir(&canonical_root, &canonical_root, Path::new(root_name))
}

#[cfg(all(unix, any(target_os = "macos", test)))]
fn walk_bundle_dir(canonical_root: &Path, current_dir: &Path, rel_from_top: &Path) -> Result<()> {
    for entry in std::fs::read_dir(current_dir)? {
        let entry = entry?;
        let path = entry.path();
        let child_rel = rel_from_top.join(entry.file_name());
        let meta = std::fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target = std::fs::read_link(&path)?;
            validate_link_target(&child_rel, &link_target, false, true)?;
            if let Ok(resolved) = std::fs::canonicalize(&path)
                && (!resolved.starts_with(canonical_root) || resolved == canonical_root)
            {
                return Err(Error::InvalidPackageFormat(format!(
                    "extracted symlink '{}' resolves outside bundle root",
                    child_rel.display()
                )));
            }
        } else if ft.is_dir() {
            walk_bundle_dir(canonical_root, &path, &child_rel)?;
        } else if !ft.is_file() {
            return Err(Error::InvalidPackageFormat(format!(
                "extracted bundle contains special file '{}'",
                child_rel.display()
            )));
        }
    }
    Ok(())
}
