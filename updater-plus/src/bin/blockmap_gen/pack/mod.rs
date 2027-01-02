use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use tempfile::SpooledTempFile;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

mod ordering;
mod raw_zip;
mod tar_pack;

pub(crate) use ordering::{EntryOrder, EntryTier, classify_entry_tier, compare_changing_last};
use raw_zip::{RsyncableZipEntry, write_rsyncable_zip_entry};
#[cfg(test)]
pub(crate) use tar_pack::pack_directory_targz;
pub(crate) use tar_pack::{PackTarzstOptions, pack_directory_targz_ordered, pack_directory_tarzst};

const RSYNCABLE_ZIP_SPOOL_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const STREAM_COPY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryKind {
    File,
    Symlink,
    EmptyDir,
}

#[derive(Debug, Clone)]
pub(super) struct CollectedEntry {
    pub(super) rel: PathBuf,
    pub(super) full: PathBuf,
    pub(super) kind: EntryKind,
    pub(super) unix_mode: Option<u32>,
}

#[cfg(test)]
pub(crate) fn pack_directory_zip(
    root: &Path,
    output: &Path,
    rsyncable: bool,
) -> updater_plus::Result<()> {
    pack_directory_zip_ordered(root, output, rsyncable, EntryOrder::Lexicographic)
}

#[cfg(test)]
pub(crate) fn pack_directory_zip_with_spool(
    root: &Path,
    output: &Path,
    rsyncable: bool,
    spool_bytes: usize,
) -> updater_plus::Result<()> {
    pack_directory_zip_with_options(
        root,
        output,
        rsyncable,
        EntryOrder::Lexicographic,
        spool_bytes,
    )
}

pub(crate) fn pack_directory_zip_ordered(
    root: &Path,
    output: &Path,
    rsyncable: bool,
    order: EntryOrder,
) -> updater_plus::Result<()> {
    pack_directory_zip_with_options(root, output, rsyncable, order, RSYNCABLE_ZIP_SPOOL_BYTES)
}

pub(crate) fn pack_directory_zip_with_options(
    root: &Path,
    output: &Path,
    rsyncable: bool,
    order: EntryOrder,
    spool_bytes: usize,
) -> updater_plus::Result<()> {
    let entries = collect_directory_entries(root, order, Some(output))?;
    let out_dir = output_parent(output);
    let staging = tempfile::Builder::new()
        .prefix(".pack-zip-stage-")
        .tempfile_in(out_dir)?;
    let mut writer = ZipWriter::new(BufWriter::with_capacity(STREAM_COPY_BYTES, staging));
    let base_options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default());
    let mut scratch = vec![0u8; 256 * 1024];

    for entry in entries {
        let name = rel_path_utf8(&entry.rel)?.replace('\\', "/");
        let unix_mode = entry.unix_mode;
        let options = apply_unix_mode(base_options, unix_mode);

        match entry.kind {
            EntryKind::EmptyDir => {
                let dir_name = if name.ends_with('/') {
                    name
                } else {
                    format!("{name}/")
                };
                writer.add_directory(dir_name, options)?;
            }
            EntryKind::Symlink => {
                let link_target = std::fs::read_link(&entry.full)?;
                let target_str = rel_path_utf8(&link_target)?.replace('\\', "/");
                writer.add_symlink(name, target_str, options)?;
            }
            EntryKind::File if rsyncable => {
                let spooled = SpooledTempFile::new_in(spool_bytes, out_dir);
                let item = RsyncableZipEntry {
                    name: &name,
                    src_path: &entry.full,
                    unix_mode,
                };
                write_rsyncable_zip_entry(&mut writer, &item, spooled)?;
            }
            EntryKind::File => {
                writer.start_file(name, options)?;
                let mut src = File::open(&entry.full)?;
                loop {
                    let n = src.read(&mut scratch)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&scratch[..n])?;
                }
            }
        }
    }
    let mut buffered = writer.finish()?;
    buffered.flush()?;
    let staging = buffered
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    staging.persist(output).map_err(|err| err.error)?;
    Ok(())
}

pub(crate) fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) fn rel_path_utf8(path: &Path) -> updater_plus::Result<&str> {
    path.to_str().ok_or_else(|| {
        updater_plus::Error::InvalidPackageFormat(format!(
            "archive member path is not valid UTF-8: '{}'",
            path.display()
        ))
    })
}

pub(super) fn collect_directory_entries(
    root: &Path,
    order: EntryOrder,
    exclude_output: Option<&Path>,
) -> updater_plus::Result<Vec<CollectedEntry>> {
    let prefix_base = if root
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        root.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        root
    };
    let excluded_canonical = exclude_output.and_then(|out| std::fs::canonicalize(out).ok());
    let mut entries = Vec::new();
    collect_sorted_entries(
        prefix_base,
        root,
        excluded_canonical.as_deref(),
        &mut entries,
    )?;
    for entry in &entries {
        rel_path_utf8(&entry.rel)?;
    }
    entries.sort_by(|a, b| match order {
        EntryOrder::Lexicographic => a.rel.cmp(&b.rel),
        EntryOrder::ChangingLast => compare_changing_last(
            (&a.rel, a.kind == EntryKind::File, a.unix_mode),
            (&b.rel, b.kind == EntryKind::File, b.unix_mode),
        ),
    });
    Ok(entries)
}

/// Returns true for macOS Finder / AppleDouble metadata files or transient staging files.
pub(crate) fn is_macos_metadata_junk(file_name: &std::ffi::OsStr) -> bool {
    let bytes = file_name.as_encoded_bytes();
    bytes == b".DS_Store"
        || bytes.starts_with(b"._")
        || bytes.starts_with(b".pack-zip-stage-")
        || bytes.starts_with(b".pack-targz-stage-")
        || bytes.starts_with(b".pack-tarzst-stage-")
        || bytes.starts_with(b".repack-deb-stage-")
        || bytes.starts_with(b".blockmap-stage-")
}

fn collect_sorted_entries(
    prefix_base: &Path,
    current: &Path,
    excluded_canonical: Option<&Path>,
    out: &mut Vec<CollectedEntry>,
) -> std::io::Result<()> {
    let mut children: Vec<PathBuf> = std::fs::read_dir(current)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    children.sort();
    for path in children {
        if path.file_name().is_some_and(is_macos_metadata_junk) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)?;
        let file_type = meta.file_type();
        if !file_type.is_symlink()
            && let Some(excluded) = excluded_canonical
            && std::fs::canonicalize(&path)
                .ok()
                .is_some_and(|cand| cand == excluded)
        {
            continue;
        }
        let unix_mode = entry_unix_mode(&meta);
        let rel = path
            .strip_prefix(prefix_base)
            .unwrap_or(&path)
            .to_path_buf();
        if file_type.is_dir() {
            let before = out.len();
            collect_sorted_entries(prefix_base, &path, excluded_canonical, out)?;
            if out.len() == before {
                out.push(CollectedEntry {
                    rel,
                    full: path,
                    kind: EntryKind::EmptyDir,
                    unix_mode,
                });
            }
        } else if file_type.is_symlink() {
            out.push(CollectedEntry {
                rel,
                full: path,
                kind: EntryKind::Symlink,
                unix_mode,
            });
        } else if file_type.is_file() {
            out.push(CollectedEntry {
                rel,
                full: path,
                kind: EntryKind::File,
                unix_mode,
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn entry_unix_mode(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode())
}

#[cfg(not(unix))]
fn entry_unix_mode(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

fn apply_unix_mode(options: SimpleFileOptions, unix_mode: Option<u32>) -> SimpleFileOptions {
    match unix_mode {
        Some(mode) => options.unix_permissions(mode),
        None => options,
    }
}
