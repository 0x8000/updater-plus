use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::rsyncable::{RsyncableDeflateWriter, RsyncableGzipWriter};

const ZIP64_LIMIT: u64 = u32::MAX as u64;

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
    let entries = collect_directory_entries(root)?;
    let file = File::create(output)?;
    let mut writer = ZipWriter::new(file);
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
                write_rsyncable_zip_entry(&mut writer, &name, &entry.full, unix_mode)?;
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
    writer.finish()?;
    Ok(())
}

pub(crate) fn pack_directory_targz(
    root: &Path,
    output: &Path,
    rsyncable: bool,
) -> updater_plus::Result<()> {
    let entries = collect_directory_entries(root)?;
    let out_file = File::create(output)?;
    if rsyncable {
        let gz = RsyncableGzipWriter::new(out_file, Compression::best())?;
        let mut tar = tar::Builder::new(gz);
        write_deterministic_tar_entries(&mut tar, &entries)?;
        let gz = tar.into_inner()?;
        gz.finish()?;
    } else {
        let gz = GzBuilder::new()
            .mtime(0)
            .operating_system(3)
            .write(out_file, Compression::best());
        let mut tar = tar::Builder::new(gz);
        write_deterministic_tar_entries(&mut tar, &entries)?;
        let gz = tar.into_inner()?;
        gz.finish()?;
    }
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

fn write_rsyncable_zip_entry<W: Write + std::io::Seek>(
    writer: &mut ZipWriter<W>,
    name: &str,
    src_path: &Path,
    unix_mode: Option<u32>,
) -> updater_plus::Result<()> {
    let mut encoder = RsyncableDeflateWriter::new(Vec::new(), Compression::best());
    let mut src = File::open(src_path)?;
    std::io::copy(&mut src, &mut encoder)?;
    let summary = encoder.finish()?;
    let single_zip = wrap_raw_deflate_in_single_zip(
        name,
        &summary.writer,
        summary.crc32,
        summary.uncompressed_len,
    )?;
    let mut archive = ZipArchive::new(Cursor::new(single_zip))?;
    let entry = archive.by_index(0)?;
    writer.raw_copy_file_touch(entry, DateTime::default(), unix_mode)?;
    Ok(())
}

fn wrap_raw_deflate_in_single_zip(
    name: &str,
    raw_deflate: &[u8],
    crc32: u32,
    uncomp_len: u64,
) -> updater_plus::Result<Vec<u8>> {
    let comp_len = raw_deflate.len() as u64;
    if comp_len >= ZIP64_LIMIT || uncomp_len >= ZIP64_LIMIT {
        return Err(updater_plus::Error::InvalidPackageFormat(format!(
            "rsyncable zip entry '{name}' exceeds 4 GiB limit"
        )));
    }
    let name_bytes = name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
        updater_plus::Error::InvalidPackageFormat(format!("zip entry name too long: '{name}'"))
    })?;
    let mut out = Vec::with_capacity(98 + name_bytes.len() * 2 + raw_deflate.len());
    // Local file header (UTF-8 flag 0x0800, method 8 = DEFLATE, DOS date 1980-01-01 = 0x0021).
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x0021u16.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&(comp_len as u32).to_le_bytes());
    out.extend_from_slice(&(uncomp_len as u32).to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(raw_deflate);

    let cd_offset = out.len() as u32;
    // Central directory header.
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x0021u16.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&(comp_len as u32).to_le_bytes());
    out.extend_from_slice(&(uncomp_len as u32).to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory record.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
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
