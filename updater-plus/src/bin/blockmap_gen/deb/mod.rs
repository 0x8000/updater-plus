use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use tempfile::SpooledTempFile;
use updater_plus::zstd_stream::MultiFrameZstdDecoder;

use crate::pack::{
    EntryOrder, EntryTier, classify_entry_tier, compare_changing_last, is_macos_metadata_junk,
    output_parent,
};
use crate::rsyncable::RsyncableGzipWriter;

mod ar;

use ar::{AR_MAGIC, DebDataCompression, scan_ar_member_spans, write_ar_member_header};

const DEB_SPOOL_MEMORY_BYTES: usize = 4 * 1024 * 1024;
const STREAM_BUFFER_BYTES: usize = 64 * 1024;

struct TarRecord {
    path: PathBuf,
    entry_type: tar::EntryType,
    mode: u32,
    link_target: Option<PathBuf>,
    data_offset: u64,
    data_len: u64,
}

/// Repacks a `.deb` archive with deterministic `ar` / GNU `tar` metadata and an rsyncable
/// `data.tar.gz` payload for high `.blockmap` differential reuse in bounded memory.
#[cfg(test)]
pub(crate) fn repack_deb(input: &Path, output: &Path) -> updater_plus::Result<()> {
    repack_deb_ordered(input, output, EntryOrder::Lexicographic)
}

#[cfg(test)]
pub(crate) fn repack_deb_with_spool(
    input: &Path,
    output: &Path,
    spool_bytes: usize,
) -> updater_plus::Result<()> {
    repack_deb_with_options(input, output, EntryOrder::Lexicographic, spool_bytes)
}

pub(crate) fn repack_deb_ordered(
    input: &Path,
    output: &Path,
    order: EntryOrder,
) -> updater_plus::Result<()> {
    repack_deb_with_options(input, output, order, DEB_SPOOL_MEMORY_BYTES)
}

pub(crate) fn repack_deb_with_options(
    input: &Path,
    output: &Path,
    order: EntryOrder,
    spool_bytes: usize,
) -> updater_plus::Result<()> {
    let mut in_file = File::open(input)?;
    let spans = scan_ar_member_spans(&mut in_file)?;
    let out_dir = output_parent(output);

    let staging = tempfile::Builder::new()
        .prefix(".repack-deb-stage-")
        .tempfile_in(out_dir)?;
    let mut out_writer = BufWriter::with_capacity(STREAM_BUFFER_BYTES, staging);
    out_writer.write_all(AR_MAGIC)?;

    for span in &spans {
        if let Some(compression) = span.compression {
            in_file.seek(SeekFrom::Start(span.offset))?;
            let member_reader =
                BufReader::with_capacity(STREAM_BUFFER_BYTES, (&mut in_file).take(span.size));
            let (mut repacked_data, repacked_len) =
                repack_data_tar_stream(member_reader, compression, order, out_dir, spool_bytes)?;
            write_ar_member_header(&mut out_writer, "data.tar.gz", repacked_len)?;
            std::io::copy(&mut repacked_data, &mut out_writer)?;
            if repacked_len % 2 == 1 {
                out_writer.write_all(b"\n")?;
            }
        } else {
            write_ar_member_header(&mut out_writer, &span.name, span.size)?;
            in_file.seek(SeekFrom::Start(span.offset))?;
            let mut slice = (&mut in_file).take(span.size);
            std::io::copy(&mut slice, &mut out_writer)?;
            if span.size % 2 == 1 {
                out_writer.write_all(b"\n")?;
            }
        }
    }

    out_writer.flush()?;
    let staging = out_writer
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    // Close the input handle before atomic persist so in-place repacking (`input == output`)
    // succeeds on Windows as well as Unix.
    drop(in_file);
    staging.persist(output).map_err(|err| err.error)?;
    Ok(())
}

fn repack_data_tar_stream<R: Read>(
    raw_reader: R,
    compression: DebDataCompression,
    order: EntryOrder,
    spool_dir: &Path,
    spool_bytes: usize,
) -> updater_plus::Result<(SpooledTempFile, u64)> {
    let payload_spool = SpooledTempFile::new_in(spool_bytes, spool_dir);
    let (mut records, mut payload_spool) = match compression {
        DebDataCompression::None => spool_tar_records(raw_reader, payload_spool)?,
        DebDataCompression::Gzip => {
            spool_tar_records(MultiGzDecoder::new(raw_reader), payload_spool)?
        }
        DebDataCompression::Zstd => {
            spool_tar_records(MultiFrameZstdDecoder::new(raw_reader), payload_spool)?
        }
    };

    // Place non-hardlink entries before hardlinks so single-pass `dpkg`/`tar` extractors always
    // see the target file before any link referencing it.
    records.sort_by(|a, b| {
        let a_is_link = a.entry_type.is_hard_link();
        let b_is_link = b.entry_type.is_hard_link();
        a_is_link.cmp(&b_is_link).then_with(|| match order {
            EntryOrder::Lexicographic => a.path.cmp(&b.path),
            EntryOrder::ChangingLast => compare_changing_last(
                (&a.path, a.entry_type.is_file(), Some(a.mode)),
                (&b.path, b.entry_type.is_file(), Some(b.mode)),
            ),
        })
    });

    let repacked_spool = SpooledTempFile::new_in(spool_bytes, spool_dir);
    let buffered_out = BufWriter::with_capacity(STREAM_BUFFER_BYTES, repacked_spool);
    let gz = RsyncableGzipWriter::new(buffered_out, Compression::best())?;
    let mut builder = tar::Builder::new(gz);
    let mut prev_tier: Option<EntryTier> = None;

    for record in records {
        if order == EntryOrder::ChangingLast && !record.entry_type.is_hard_link() {
            let tier =
                classify_entry_tier(&record.path, record.entry_type.is_file(), Some(record.mode));
            if let Some(prev) = prev_tier
                && tier != prev
            {
                builder.get_mut().flush_segment()?;
            }
            prev_tier = Some(tier);
        }

        let mut header = tar::Header::new_gnu();
        header.set_entry_type(record.entry_type);
        header.set_mode(record.mode & 0o7777);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("")?;
        header.set_groupname("")?;

        if let Some(target) = record.link_target {
            header.set_size(0);
            builder.append_link(&mut header, &record.path, target)?;
        } else if record.data_len == 0 {
            header.set_size(0);
            builder.append_data(&mut header, &record.path, std::io::empty())?;
        } else {
            payload_spool.seek(SeekFrom::Start(record.data_offset))?;
            let mut slice = (&mut payload_spool).take(record.data_len);
            header.set_size(record.data_len);
            builder.append_data(&mut header, &record.path, &mut slice)?;
        }
    }

    drop(payload_spool);
    let gz = builder.into_inner()?;
    let mut buffered_out = gz.finish()?;
    buffered_out.flush()?;
    let mut repacked_spool = buffered_out
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    let repacked_len = repacked_spool.stream_position()?;
    repacked_spool.seek(SeekFrom::Start(0))?;
    Ok((repacked_spool, repacked_len))
}

fn spool_tar_records<R: Read>(
    reader: R,
    payload_spool: SpooledTempFile,
) -> updater_plus::Result<(Vec<TarRecord>, SpooledTempFile)> {
    let mut archive = tar::Archive::new(reader);
    let mut spool_writer = BufWriter::with_capacity(STREAM_BUFFER_BYTES, payload_spool);
    let mut spool_offset = 0u64;
    let mut records = Vec::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode()?;
        let raw_path = entry.path()?.into_owned();
        let Some(path) = normalize_deb_tar_path(&raw_path, entry_type.is_dir())? else {
            continue;
        };
        if path.file_name().is_some_and(is_macos_metadata_junk) {
            continue;
        }
        let link_target = match entry.link_name()? {
            Some(target) if entry_type.is_hard_link() => {
                let norm = normalize_deb_tar_path(&target, false)?.ok_or_else(|| {
                    updater_plus::Error::InvalidPackageFormat(
                        "empty hardlink target in .deb".into(),
                    )
                })?;
                Some(norm)
            }
            Some(target) => Some(target.into_owned()),
            None => None,
        };
        let data_offset = spool_offset;
        let data_len = if entry_type.is_file() {
            let copied = std::io::copy(&mut entry, &mut spool_writer)?;
            spool_offset = spool_offset.checked_add(copied).ok_or_else(|| {
                updater_plus::Error::InvalidPackageFormat("tar payload offset overflow".into())
            })?;
            copied
        } else {
            0
        };
        records.push(TarRecord {
            path,
            entry_type,
            mode,
            link_target,
            data_offset,
            data_len,
        });
    }

    spool_writer.flush()?;
    let payload_spool = spool_writer
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    Ok((records, payload_spool))
}

fn normalize_deb_tar_path(raw: &Path, is_dir: bool) -> updater_plus::Result<Option<PathBuf>> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(updater_plus::Error::InvalidPackageFormat(format!(
                    "unsafe tar member path '{}' inside .deb data archive",
                    raw.display()
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        if is_dir {
            return Ok(None);
        }
        return Err(updater_plus::Error::InvalidPackageFormat(
            "non-directory tar member resolved to empty path inside .deb".into(),
        ));
    }
    Ok(Some(clean))
}
