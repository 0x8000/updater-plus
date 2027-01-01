use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use tempfile::SpooledTempFile;
use updater_plus::zstd_stream::MultiFrameZstdDecoder;

use crate::pack::{
    EntryOrder, EntryTier, classify_entry_tier, compare_changing_last, output_parent,
};
use crate::rsyncable::RsyncableGzipWriter;

#[derive(Clone, Copy)]
enum DebDataCompression {
    None,
    Gzip,
    Zstd,
}

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: usize = 60;
const AR_MAX_MEMBER_SIZE: u64 = 9_999_999_999;
const DEB_SPOOL_MEMORY_BYTES: usize = 4 * 1024 * 1024;
const STREAM_BUFFER_BYTES: usize = 64 * 1024;

struct ArMemberSpan {
    name: String,
    offset: u64,
    size: u64,
    compression: Option<DebDataCompression>,
}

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
        let path = entry.path()?.into_owned();
        let link_target = entry.link_name()?.map(|name| name.into_owned());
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

fn scan_ar_member_spans(file: &mut File) -> updater_plus::Result<Vec<ArMemberSpan>> {
    let file_len = file.metadata()?.len();
    if file_len < AR_MAGIC.len() as u64 {
        return Err(updater_plus::Error::InvalidPackageFormat(
            "input file is not a valid GNU ar / .deb archive".into(),
        ));
    }
    let mut magic = [0u8; AR_MAGIC.len()];
    file.read_exact(&mut magic)?;
    if &magic != AR_MAGIC {
        return Err(updater_plus::Error::InvalidPackageFormat(
            "input file is not a valid GNU ar / .deb archive".into(),
        ));
    }

    let mut spans = Vec::new();
    let mut has_data_tar = false;
    let mut pos = AR_MAGIC.len() as u64;
    let mut header = [0u8; AR_HEADER_LEN];

    while pos < file_len {
        if file_len - pos < AR_HEADER_LEN as u64 {
            return Err(updater_plus::Error::InvalidPackageFormat(
                "truncated GNU ar member header".into(),
            ));
        }
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut header)?;
        if &header[58..60] != b"`\n" {
            return Err(updater_plus::Error::InvalidPackageFormat(
                "invalid GNU ar member header terminator".into(),
            ));
        }
        let name_field = std::str::from_utf8(&header[0..16])
            .map_err(|_| updater_plus::Error::InvalidPackageFormat("non-UTF-8 ar name".into()))?;
        let name = name_field.trim_end().trim_end_matches('/').to_string();
        let size_field = std::str::from_utf8(&header[48..58])
            .map_err(|_| updater_plus::Error::InvalidPackageFormat("non-UTF-8 ar size".into()))?
            .trim();
        let size: u64 = size_field.parse().map_err(|_| {
            updater_plus::Error::InvalidPackageFormat(format!("invalid ar size '{size_field}'"))
        })?;

        let body_offset = pos + AR_HEADER_LEN as u64;
        let end = body_offset.checked_add(size).ok_or_else(|| {
            updater_plus::Error::InvalidPackageFormat("ar member size overflow".into())
        })?;
        if end > file_len {
            return Err(updater_plus::Error::InvalidPackageFormat(
                "truncated GNU ar member body".into(),
            ));
        }

        let compression = match name.as_str() {
            "data.tar" => Some(DebDataCompression::None),
            "data.tar.gz" => Some(DebDataCompression::Gzip),
            "data.tar.zst" => Some(DebDataCompression::Zstd),
            _ if name.starts_with("data.tar.") => {
                return Err(updater_plus::Error::InvalidPackageFormat(format!(
                    "unsupported .deb data payload '{name}'; expected data.tar, data.tar.gz, or data.tar.zst"
                )));
            }
            _ => None,
        };
        if compression.is_some() {
            has_data_tar = true;
        }

        spans.push(ArMemberSpan {
            name,
            offset: body_offset,
            size,
            compression,
        });
        pos = end.saturating_add(size & 1);
    }

    if !has_data_tar {
        return Err(updater_plus::Error::InvalidPackageFormat(
            ".deb archive does not contain a data.tar* member".into(),
        ));
    }
    Ok(spans)
}

fn write_ar_member_header<W: Write>(
    writer: &mut W,
    name: &str,
    size: u64,
) -> updater_plus::Result<()> {
    if name.len() > 16 {
        return Err(updater_plus::Error::InvalidPackageFormat(format!(
            "ar member name exceeds 16 bytes: '{name}'"
        )));
    }
    if size > AR_MAX_MEMBER_SIZE {
        return Err(updater_plus::Error::InvalidPackageFormat(format!(
            "ar member '{name}' size {size} exceeds 10-digit GNU ar header limit"
        )));
    }
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        name, 0, 0, 0, "100644", size
    );
    debug_assert_eq!(header.len(), AR_HEADER_LEN);
    writer.write_all(header.as_bytes())?;
    Ok(())
}
