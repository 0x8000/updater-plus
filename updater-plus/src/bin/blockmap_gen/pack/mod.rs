use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};
use tempfile::SpooledTempFile;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

use crate::rsyncable::RsyncableGzipWriter;

mod raw_zip;

use raw_zip::{RsyncableZipEntry, write_rsyncable_zip_entry};

const RSYNCABLE_ZIP_SPOOL_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const STREAM_COPY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Symlink,
    EmptyDir,
}

#[derive(Debug, Clone)]
struct CollectedEntry {
    rel: PathBuf,
    full: PathBuf,
    kind: EntryKind,
}

pub(crate) fn pack_directory_zip(
    root: &Path,
    output: &Path,
    rsyncable: bool,
) -> updater_plus::Result<()> {
    pack_directory_zip_with_spool(root, output, rsyncable, RSYNCABLE_ZIP_SPOOL_BYTES)
}

pub(crate) fn pack_directory_zip_with_spool(
    root: &Path,
    output: &Path,
    rsyncable: bool,
    spool_bytes: usize,
) -> updater_plus::Result<()> {
    let entries = collect_directory_entries(root)?;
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
        let name = entry.rel.to_string_lossy().replace('\\', "/");
        let meta = std::fs::symlink_metadata(&entry.full)?;
        let unix_mode = entry_unix_mode(&meta);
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
                let target_str = link_target.to_string_lossy().replace('\\', "/");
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

pub(crate) fn pack_directory_targz(
    root: &Path,
    output: &Path,
    rsyncable: bool,
) -> updater_plus::Result<()> {
    let entries = collect_directory_entries(root)?;
    let out_dir = output_parent(output);
    let staging = tempfile::Builder::new()
        .prefix(".pack-targz-stage-")
        .tempfile_in(out_dir)?;
    let buffered = BufWriter::with_capacity(STREAM_COPY_BYTES, staging);
    let mut finished = if rsyncable {
        let gz = RsyncableGzipWriter::new(buffered, Compression::best())?;
        let mut tar = tar::Builder::new(gz);
        write_deterministic_tar_entries(&mut tar, &entries)?;
        let gz = tar.into_inner()?;
        gz.finish()?
    } else {
        let gz = GzBuilder::new()
            .mtime(0)
            .operating_system(3)
            .write(buffered, Compression::best());
        let mut tar = tar::Builder::new(gz);
        write_deterministic_tar_entries(&mut tar, &entries)?;
        let gz = tar.into_inner()?;
        gz.finish()?
    };
    finished.flush()?;
    let staging = finished
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    staging.persist(output).map_err(|err| err.error)?;
    Ok(())
}

fn write_deterministic_tar_entries<W: Write>(
    tar: &mut tar::Builder<W>,
    entries: &[CollectedEntry],
) -> updater_plus::Result<()> {
    #[cfg(unix)]
    let mut seen_inodes: HashMap<(u64, u64), PathBuf> = HashMap::new();
    #[cfg(not(unix))]
    let _seen: HashMap<(), PathBuf> = HashMap::new();

    for entry in entries {
        let meta = std::fs::symlink_metadata(&entry.full)?;
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("")?;
        header.set_groupname("")?;

        match entry.kind {
            EntryKind::EmptyDir => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(entry_unix_mode(&meta).unwrap_or(0o755) & 0o7777);
                header.set_size(0);
                tar.append_data(&mut header, &entry.rel, std::io::empty())?;
            }
            EntryKind::Symlink => {
                let target = std::fs::read_link(&entry.full)?;
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_mode(0o777);
                header.set_size(0);
                tar.append_link(&mut header, &entry.rel, target)?;
            }
            EntryKind::File => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let key = (meta.dev(), meta.ino());
                    if meta.nlink() > 1
                        && let Some(first_rel) = seen_inodes.get(&key)
                    {
                        header.set_entry_type(tar::EntryType::Link);
                        header.set_mode(meta.mode() & 0o7777);
                        header.set_size(0);
                        tar.append_link(&mut header, &entry.rel, first_rel)?;
                        continue;
                    }
                    if meta.nlink() > 1 {
                        seen_inodes.insert(key, entry.rel.clone());
                    }
                }
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(entry_unix_mode(&meta).unwrap_or(0o644) & 0o7777);
                header.set_size(meta.len());
                let mut src = File::open(&entry.full)?;
                tar.append_data(&mut header, &entry.rel, &mut src)?;
            }
        }
    }
    tar.finish()?;
    Ok(())
}

pub(crate) fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn collect_directory_entries(root: &Path) -> std::io::Result<Vec<CollectedEntry>> {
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
    let mut entries = Vec::new();
    collect_sorted_entries(prefix_base, root, &mut entries)?;
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(entries)
}

/// Returns true for macOS Finder / AppleDouble metadata files that break `.app` code signatures.
fn is_macos_metadata_junk(file_name: &std::ffi::OsStr) -> bool {
    let bytes = file_name.as_encoded_bytes();
    bytes == b".DS_Store" || bytes.starts_with(b"._")
}

fn collect_sorted_entries(
    prefix_base: &Path,
    current: &Path,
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
        let file_type = std::fs::symlink_metadata(&path)?.file_type();
        let rel = path
            .strip_prefix(prefix_base)
            .unwrap_or(&path)
            .to_path_buf();
        if file_type.is_dir() {
            let before = out.len();
            collect_sorted_entries(prefix_base, &path, out)?;
            if out.len() == before {
                out.push(CollectedEntry {
                    rel,
                    full: path,
                    kind: EntryKind::EmptyDir,
                });
            }
        } else if file_type.is_symlink() {
            out.push(CollectedEntry {
                rel,
                full: path,
                kind: EntryKind::Symlink,
            });
        } else if file_type.is_file() {
            out.push(CollectedEntry {
                rel,
                full: path,
                kind: EntryKind::File,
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
