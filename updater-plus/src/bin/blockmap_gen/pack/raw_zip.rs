use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use flate2::Compression;
use tempfile::SpooledTempFile;
use zip::{DateTime, ZipArchive, ZipWriter};

use super::STREAM_COPY_BYTES;
use crate::rsyncable::RsyncableDeflateWriter;

const ZIP64_LIMIT: u64 = u32::MAX as u64;
const LOCAL_HEADER_FIXED_LEN: usize = 30;

pub(super) struct RsyncableZipEntry<'a> {
    pub(super) name: &'a str,
    pub(super) src_path: &'a Path,
    pub(super) unix_mode: Option<u32>,
}

pub(super) fn write_rsyncable_zip_entry<W: Write + Seek>(
    writer: &mut ZipWriter<W>,
    item: &RsyncableZipEntry<'_>,
    mut spooled: SpooledTempFile,
) -> updater_plus::Result<()> {
    let name_bytes = item.name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
        updater_plus::Error::InvalidPackageFormat(format!(
            "zip entry name too long: '{}'",
            item.name
        ))
    })?;

    // Reserve space for the 30-byte local file header + entry name, stream raw DEFLATE bytes
    // directly after it, then seek back to patch CRC-32 and byte lengths in place.
    spooled.write_all(&[0u8; LOCAL_HEADER_FIXED_LEN])?;
    spooled.write_all(name_bytes)?;
    let payload_start = (LOCAL_HEADER_FIXED_LEN + name_bytes.len()) as u64;

    let (crc32, uncomp_len) = {
        let buffered = BufWriter::with_capacity(STREAM_COPY_BYTES, &mut spooled);
        let mut encoder = RsyncableDeflateWriter::new(buffered, Compression::best());
        let mut src = File::open(item.src_path)?;
        std::io::copy(&mut src, &mut encoder)?;
        let mut summary = encoder.finish()?;
        summary.writer.flush()?;
        (summary.crc32, summary.uncompressed_len)
    };

    let cd_offset_u64 = spooled.stream_position()?;
    let comp_len = cd_offset_u64.saturating_sub(payload_start);
    if comp_len >= ZIP64_LIMIT || uncomp_len >= ZIP64_LIMIT || cd_offset_u64 >= ZIP64_LIMIT {
        return Err(updater_plus::Error::InvalidPackageFormat(format!(
            "rsyncable zip entry '{}' exceeds 4 GiB limit",
            item.name
        )));
    }

    write_single_zip_trailer(
        &mut spooled,
        name_bytes,
        crc32,
        (comp_len as u32, uncomp_len as u32),
        cd_offset_u64 as u32,
    )?;

    spooled.seek(SeekFrom::Start(0))?;
    let local_header = build_local_file_header(crc32, comp_len as u32, uncomp_len as u32, name_len);
    spooled.write_all(&local_header)?;
    spooled.seek(SeekFrom::Start(0))?;

    let mut archive = ZipArchive::new(spooled)?;
    let entry = archive.by_index(0)?;
    writer.raw_copy_file_touch(entry, DateTime::default(), item.unix_mode)?;
    Ok(())
}

fn build_local_file_header(
    crc32: u32,
    comp_len: u32,
    uncomp_len: u32,
    name_len: u16,
) -> [u8; LOCAL_HEADER_FIXED_LEN] {
    // Local file header (UTF-8 flag 0x0800, method 8 = DEFLATE, DOS date 1980-01-01 = 0x0021).
    let mut hdr = [0u8; LOCAL_HEADER_FIXED_LEN];
    hdr[0..4].copy_from_slice(&0x0403_4b50u32.to_le_bytes());
    hdr[4..6].copy_from_slice(&20u16.to_le_bytes());
    hdr[6..8].copy_from_slice(&0x0800u16.to_le_bytes());
    hdr[8..10].copy_from_slice(&8u16.to_le_bytes());
    hdr[10..12].copy_from_slice(&0u16.to_le_bytes());
    hdr[12..14].copy_from_slice(&0x0021u16.to_le_bytes());
    hdr[14..18].copy_from_slice(&crc32.to_le_bytes());
    hdr[18..22].copy_from_slice(&comp_len.to_le_bytes());
    hdr[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
    hdr[26..28].copy_from_slice(&name_len.to_le_bytes());
    hdr[28..30].copy_from_slice(&0u16.to_le_bytes());
    hdr
}

fn write_single_zip_trailer<W: Write>(
    writer: &mut W,
    name_bytes: &[u8],
    crc32: u32,
    lengths: (u32, u32),
    cd_offset: u32,
) -> std::io::Result<()> {
    let (comp_len, uncomp_len) = lengths;
    let name_len = name_bytes.len() as u16;
    let cd_size = 46u32 + u32::from(name_len);
    let mut trailer = Vec::with_capacity(46 + name_bytes.len() + 22);

    // Central directory header.
    trailer.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    trailer.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
    trailer.extend_from_slice(&20u16.to_le_bytes());
    trailer.extend_from_slice(&0x0800u16.to_le_bytes());
    trailer.extend_from_slice(&8u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0x0021u16.to_le_bytes());
    trailer.extend_from_slice(&crc32.to_le_bytes());
    trailer.extend_from_slice(&comp_len.to_le_bytes());
    trailer.extend_from_slice(&uncomp_len.to_le_bytes());
    trailer.extend_from_slice(&name_len.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0u32.to_le_bytes());
    trailer.extend_from_slice(&0u32.to_le_bytes());
    trailer.extend_from_slice(name_bytes);

    // End of central directory record.
    trailer.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&1u16.to_le_bytes());
    trailer.extend_from_slice(&1u16.to_le_bytes());
    trailer.extend_from_slice(&cd_size.to_le_bytes());
    trailer.extend_from_slice(&cd_offset.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());

    writer.write_all(&trailer)
}
