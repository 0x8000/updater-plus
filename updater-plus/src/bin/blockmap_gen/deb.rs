use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::MultiGzDecoder;

use crate::rsyncable::RsyncableGzipWriter;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: usize = 60;

struct ArMember {
    name: String,
    data: Vec<u8>,
}

struct TarRecord {
    path: PathBuf,
    entry_type: tar::EntryType,
    mode: u32,
    link_target: Option<PathBuf>,
    data: Vec<u8>,
}

/// Repacks a `.deb` archive with deterministic `ar` / GNU `tar` metadata and an rsyncable
/// `data.tar.gz` payload for high `.blockmap` differential reuse.
pub(crate) fn repack_deb(input: &Path, output: &Path) -> updater_plus::Result<()> {
    let raw = std::fs::read(input)?;
    let members = parse_ar_members(&raw)?;
    let mut out_members = Vec::with_capacity(members.len());
    let mut repacked_data = false;

    for member in members {
        if member.name == "data.tar.gz" || member.name == "data.tar" {
            let is_gzip = member.name.ends_with(".gz");
            let repacked = repack_data_tar(&member.data, is_gzip)?;
            out_members.push(ArMember {
                name: "data.tar.gz".to_string(),
                data: repacked,
            });
            repacked_data = true;
        } else if member.name.starts_with("data.tar.") {
            return Err(updater_plus::Error::InvalidPackageFormat(format!(
                "unsupported .deb data payload '{}'; expected data.tar or data.tar.gz",
                member.name
            )));
        } else {
            out_members.push(member);
        }
    }

    if !repacked_data {
        return Err(updater_plus::Error::InvalidPackageFormat(
            ".deb archive does not contain a data.tar* member".into(),
        ));
    }

    let mut out_bytes = Vec::new();
    write_ar_members(&mut out_bytes, &out_members)?;
    std::fs::write(output, &out_bytes)?;
    Ok(())
}

fn repack_data_tar(raw_payload: &[u8], is_gzip: bool) -> updater_plus::Result<Vec<u8>> {
    let mut records = if is_gzip {
        read_tar_records(MultiGzDecoder::new(Cursor::new(raw_payload)))?
    } else {
        read_tar_records(Cursor::new(raw_payload))?
    };

    // Place non-hardlink entries before hardlinks so single-pass `dpkg`/`tar` extractors always
    // see the target file before any link referencing it.
    records.sort_by(|a, b| {
        let a_is_link = a.entry_type.is_hard_link();
        let b_is_link = b.entry_type.is_hard_link();
        a_is_link.cmp(&b_is_link).then_with(|| a.path.cmp(&b.path))
    });

    let gz = RsyncableGzipWriter::new(Vec::new(), Compression::best())?;
    let mut builder = tar::Builder::new(gz);
    for record in records {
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
        } else {
            header.set_size(record.data.len() as u64);
            builder.append_data(&mut header, &record.path, Cursor::new(&record.data))?;
        }
    }
    let gz = builder.into_inner()?;
    Ok(gz.finish()?)
}

fn read_tar_records<R: Read>(reader: R) -> updater_plus::Result<Vec<TarRecord>> {
    let mut archive = tar::Archive::new(reader);
    let mut records = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode()?;
        let path = entry.path()?.into_owned();
        let link_target = entry.link_name()?.map(|name| name.into_owned());
        let mut data = Vec::new();
        if entry_type.is_file() {
            entry.read_to_end(&mut data)?;
        }
        records.push(TarRecord {
            path,
            entry_type,
            mode,
            link_target,
            data,
        });
    }
    Ok(records)
}

fn parse_ar_members(raw: &[u8]) -> updater_plus::Result<Vec<ArMember>> {
    if raw.len() < AR_MAGIC.len() || &raw[..AR_MAGIC.len()] != AR_MAGIC {
        return Err(updater_plus::Error::InvalidPackageFormat(
            "input file is not a valid GNU ar / .deb archive".into(),
        ));
    }
    let mut members = Vec::new();
    let mut pos = AR_MAGIC.len();
    while pos < raw.len() {
        if pos + AR_HEADER_LEN > raw.len() {
            return Err(updater_plus::Error::InvalidPackageFormat(
                "truncated GNU ar member header".into(),
            ));
        }
        let header = &raw[pos..pos + AR_HEADER_LEN];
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
        let size: usize = size_field.parse().map_err(|_| {
            updater_plus::Error::InvalidPackageFormat(format!("invalid ar size '{size_field}'"))
        })?;
        pos += AR_HEADER_LEN;
        let end = pos.checked_add(size).ok_or_else(|| {
            updater_plus::Error::InvalidPackageFormat("ar member size overflow".into())
        })?;
        if end > raw.len() {
            return Err(updater_plus::Error::InvalidPackageFormat(
                "truncated GNU ar member body".into(),
            ));
        }
        members.push(ArMember {
            name,
            data: raw[pos..end].to_vec(),
        });
        pos = end + (size & 1);
    }
    Ok(members)
}

fn write_ar_members<W: Write>(writer: &mut W, members: &[ArMember]) -> updater_plus::Result<()> {
    writer.write_all(AR_MAGIC)?;
    for member in members {
        if member.name.len() > 16 {
            return Err(updater_plus::Error::InvalidPackageFormat(format!(
                "ar member name exceeds 16 bytes: '{}'",
                member.name
            )));
        }
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            member.name,
            0,
            0,
            0,
            "100644",
            member.data.len()
        );
        debug_assert_eq!(header.len(), AR_HEADER_LEN);
        writer.write_all(header.as_bytes())?;
        writer.write_all(&member.data)?;
        if member.data.len() % 2 == 1 {
            writer.write_all(b"\n")?;
        }
    }
    Ok(())
}
