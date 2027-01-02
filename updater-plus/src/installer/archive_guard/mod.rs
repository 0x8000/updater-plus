use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::{Error, Result};

mod extract;

#[cfg(any(target_os = "windows", test))]
pub(crate) use extract::extract_zip_no_symlinks_bounded;
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) use extract::unpack_app_tar_bounded;
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) use extract::validate_macos_zip_archive;
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(crate) use extract::verify_extracted_bundle_tree;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(all(unix, any(target_os = "macos", test)))]
pub(super) const MAX_SYMLINK_TARGET_BYTES: u64 = 4 * 1024;

/// Resource limits enforced while inspecting or extracting update archives.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ArchiveLimits {
    pub(crate) max_entries: usize,
    pub(crate) max_total_bytes: u64,
    pub(crate) max_single_file_bytes: u64,
}

impl ArchiveLimits {
    pub(crate) const DEFAULT: Self = Self {
        max_entries: 100_000,
        max_total_bytes: 8 * 1024 * 1024 * 1024,
        max_single_file_bytes: 4 * 1024 * 1024 * 1024,
    };
}

/// Validates and normalizes an archive member path into a strict relative path.
///
/// Rejects empty paths, NUL bytes, leading `/` or `\`, Windows drive prefixes (`C:`),
/// UNC prefixes, and `..` segments across both `/` and `\` separators on all host platforms.
#[cfg(unix)]
pub(crate) fn validate_relative_archive_path(raw: &Path) -> Result<PathBuf> {
    let text = raw.to_str().ok_or_else(|| {
        Error::InvalidPackageFormat("archive entry path is not valid UTF-8".into())
    })?;
    validate_relative_archive_str(text)
}

pub(crate) fn validate_relative_archive_str(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(Error::InvalidPackageFormat(
            "archive entry path must not be empty or contain NUL".into(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(Error::InvalidPackageFormat(format!(
            "archive entry path must be relative: '{raw}'"
        )));
    }
    if has_windows_drive_prefix(raw) {
        return Err(Error::InvalidPackageFormat(format!(
            "archive entry path must not carry a Windows drive prefix: '{raw}'"
        )));
    }

    let mut clean = PathBuf::new();
    for segment in raw.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                return Err(Error::InvalidPackageFormat(format!(
                    "archive entry path escapes root via '..': '{raw}'"
                )));
            }
            part => {
                if has_windows_drive_prefix(part) {
                    return Err(Error::InvalidPackageFormat(format!(
                        "archive entry segment contains drive prefix: '{raw}'"
                    )));
                }
                clean.push(part);
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(Error::InvalidPackageFormat(format!(
            "archive entry path resolves to empty root: '{raw}'"
        )));
    }
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(Error::InvalidPackageFormat(format!(
                "archive entry path contains disallowed component: '{raw}'"
            )));
        }
    }
    Ok(clean)
}

/// Validates that a symlink or hardlink target does not escape the archive root (or top-level
/// `.app` bundle directory when `stay_within_top_dir` is `true`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn validate_link_target(
    entry_rel: &Path,
    link_target: &Path,
    is_hard_link: bool,
    stay_within_top_dir: bool,
) -> Result<()> {
    let target_str = link_target.to_str().ok_or_else(|| {
        Error::InvalidPackageFormat("archive link target is not valid UTF-8".into())
    })?;
    if target_str.is_empty() || target_str.contains('\0') {
        return Err(Error::InvalidPackageFormat(
            "archive link target must not be empty or contain NUL".into(),
        ));
    }
    if target_str.starts_with('/')
        || target_str.starts_with('\\')
        || has_windows_drive_prefix(target_str)
    {
        return Err(Error::InvalidPackageFormat(format!(
            "archive link target must be relative: '{target_str}'"
        )));
    }

    let entry_parts: Vec<&str> = entry_rel.iter().filter_map(|part| part.to_str()).collect();
    if entry_parts.is_empty() {
        return Err(Error::InvalidPackageFormat(
            "archive link entry has empty path".into(),
        ));
    }
    if stay_within_top_dir && entry_parts.len() < 2 {
        return Err(Error::InvalidPackageFormat(format!(
            "top-level bundle root '{}' must not be a link",
            entry_rel.display()
        )));
    }

    let min_depth = usize::from(stay_within_top_dir);
    let mut resolved: Vec<&str> = if is_hard_link {
        Vec::new()
    } else {
        entry_parts[..entry_parts.len() - 1].to_vec()
    };

    for segment in target_str.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                if resolved.len() <= min_depth {
                    return Err(Error::InvalidPackageFormat(format!(
                        "archive link '{}' -> '{}' escapes bundle boundary",
                        entry_rel.display(),
                        target_str
                    )));
                }
                resolved.pop();
            }
            part => {
                if has_windows_drive_prefix(part) {
                    return Err(Error::InvalidPackageFormat(format!(
                        "archive link target contains drive prefix: '{target_str}'"
                    )));
                }
                resolved.push(part);
            }
        }
    }

    if stay_within_top_dir && resolved.first().copied() != Some(entry_parts[0]) {
        return Err(Error::InvalidPackageFormat(format!(
            "archive link '{}' -> '{}' leaves top-level bundle '{}'",
            entry_rel.display(),
            target_str,
            entry_parts[0]
        )));
    }
    if stay_within_top_dir && resolved.len() <= 1 {
        return Err(Error::InvalidPackageFormat(format!(
            "archive link '{}' -> '{}' must not point to bundle root itself",
            entry_rel.display(),
            target_str
        )));
    }
    Ok(())
}

/// Copies up to `max_bytes` from `reader` into `writer`, aborting immediately if `reader` yields more.
pub(crate) fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max_bytes: u64,
) -> Result<u64> {
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let read_len = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        total = total.saturating_add(read_len as u64);
        if total > max_bytes {
            return Err(Error::InvalidPackageFormat(format!(
                "decompressed archive payload exceeds maximum allowed {max_bytes} bytes"
            )));
        }
        writer.write_all(&buf[..read_len])?;
    }
    Ok(total)
}

/// Rejects extraction if any existing path prefix under `root` is a symbolic link.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
pub(crate) fn ensure_no_symlink_ancestors(root: &Path, rel_path: &Path) -> Result<()> {
    let mut cursor = root.to_path_buf();
    for comp in rel_path.components() {
        cursor.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cursor)
            && meta.file_type().is_symlink()
        {
            return Err(Error::InvalidPackageFormat(format!(
                "archive entry '{}' traverses or overwrites existing symlink",
                rel_path.display()
            )));
        }
    }
    Ok(())
}

fn has_windows_drive_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}
