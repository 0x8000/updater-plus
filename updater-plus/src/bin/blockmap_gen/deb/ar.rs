use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

pub(super) const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: usize = 60;
const AR_MAX_MEMBER_SIZE: u64 = 9_999_999_999;

#[derive(Clone, Copy)]
pub(super) enum DebDataCompression {
    None,
    Gzip,
    Zstd,
}

pub(super) struct ArMemberSpan {
    pub(super) name: String,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) compression: Option<DebDataCompression>,
}

pub(super) fn scan_ar_member_spans(file: &mut File) -> updater_plus::Result<Vec<ArMemberSpan>> {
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
            if has_data_tar {
                return Err(updater_plus::Error::InvalidPackageFormat(
                    ".deb archive contains multiple data.tar* members".into(),
                ));
            }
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

pub(super) fn write_ar_member_header<W: Write>(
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
