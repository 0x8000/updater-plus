use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};
use tempfile::SpooledTempFile;

use super::{
    CollectedEntry, EntryKind, EntryOrder, EntryTier, STREAM_COPY_BYTES, classify_entry_tier,
    collect_directory_entries, output_parent,
};
use crate::rsyncable::RsyncableGzipWriter;
use crate::zstd_rsyncable::{RsyncableZstdWriter, ZstdFrameConfig, compress_solid_zstd};

const SOLID_ZSTD_SPOOL_BYTES: usize = 4 * 1024 * 1024;

trait TierBoundaryFlush: Write {
    fn flush_tier_boundary(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<W: Write> TierBoundaryFlush for RsyncableGzipWriter<W> {
    fn flush_tier_boundary(&mut self) -> std::io::Result<()> {
        self.flush_segment()
    }
}

impl<W: Write> TierBoundaryFlush for RsyncableZstdWriter<W> {
    fn flush_tier_boundary(&mut self) -> std::io::Result<()> {
        self.flush_frame()
    }
}

impl<W: Write> TierBoundaryFlush for flate2::write::GzEncoder<W> {}
impl<W: Write> TierBoundaryFlush for BufWriter<W> {}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PackTarzstOptions {
    pub(crate) solid: bool,
    pub(crate) order: EntryOrder,
    pub(crate) frame_config: ZstdFrameConfig,
}

#[cfg(test)]
pub(crate) fn pack_directory_targz(
    root: &Path,
    output: &Path,
    rsyncable: bool,
) -> updater_plus::Result<()> {
    pack_directory_targz_ordered(root, output, rsyncable, EntryOrder::Lexicographic)
}

pub(crate) fn pack_directory_targz_ordered(
    root: &Path,
    output: &Path,
    rsyncable: bool,
    order: EntryOrder,
) -> updater_plus::Result<()> {
    let entries = collect_directory_entries(root, order, Some(output))?;
    let out_dir = output_parent(output);
    let staging = tempfile::Builder::new()
        .prefix(".pack-targz-stage-")
        .tempfile_in(out_dir)?;
    let buffered = BufWriter::with_capacity(STREAM_COPY_BYTES, staging);
    let mut finished = if rsyncable {
        let gz = RsyncableGzipWriter::new(buffered, Compression::best())?;
        let mut tar = tar::Builder::new(gz);
        write_deterministic_tar_entries(&mut tar, &entries, order)?;
        let gz = tar.into_inner()?;
        gz.finish()?
    } else {
        let gz = GzBuilder::new()
            .mtime(0)
            .operating_system(3)
            .write(buffered, Compression::best());
        let mut tar = tar::Builder::new(gz);
        write_deterministic_tar_entries(&mut tar, &entries, order)?;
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

pub(crate) fn pack_directory_tarzst(
    root: &Path,
    output: &Path,
    options: PackTarzstOptions,
) -> updater_plus::Result<()> {
    options.frame_config.validate()?;
    let entries = collect_directory_entries(root, options.order, Some(output))?;
    let out_dir = output_parent(output);
    let staging = tempfile::Builder::new()
        .prefix(".pack-tarzst-stage-")
        .tempfile_in(out_dir)?;
    let buffered = BufWriter::with_capacity(STREAM_COPY_BYTES, staging);

    let mut finished = if options.solid {
        let spooled = SpooledTempFile::new_in(SOLID_ZSTD_SPOOL_BYTES, out_dir);
        let tar_buf = BufWriter::with_capacity(STREAM_COPY_BYTES, spooled);
        let mut tar = tar::Builder::new(tar_buf);
        write_deterministic_tar_entries(&mut tar, &entries, options.order)?;
        let mut tar_buf = tar.into_inner()?;
        tar_buf.flush()?;
        let mut spooled = tar_buf
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        spooled.seek(SeekFrom::Start(0))?;
        compress_solid_zstd(spooled, buffered)?
    } else {
        let zst = RsyncableZstdWriter::new(buffered, options.frame_config)?;
        let mut tar = tar::Builder::new(zst);
        write_deterministic_tar_entries(&mut tar, &entries, options.order)?;
        let zst = tar.into_inner()?;
        zst.finish()?
    };

    finished.flush()?;
    let staging = finished
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?;
    staging.persist(output).map_err(|err| err.error)?;
    Ok(())
}

fn write_deterministic_tar_entries<W: TierBoundaryFlush>(
    tar: &mut tar::Builder<W>,
    entries: &[CollectedEntry],
    order: EntryOrder,
) -> updater_plus::Result<()> {
    #[cfg(unix)]
    let mut seen_inodes: HashMap<(u64, u64), PathBuf> = HashMap::new();
    #[cfg(not(unix))]
    let _seen: HashMap<(), PathBuf> = HashMap::new();
    let mut prev_tier: Option<EntryTier> = None;

    for entry in entries {
        if order == EntryOrder::ChangingLast {
            let tier =
                classify_entry_tier(&entry.rel, entry.kind == EntryKind::File, entry.unix_mode);
            if let Some(prev) = prev_tier
                && tier != prev
            {
                tar.get_mut().flush_tier_boundary()?;
            }
            prev_tier = Some(tier);
        }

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
                header.set_mode(entry.unix_mode.unwrap_or(0o755) & 0o7777);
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
                header.set_mode(entry.unix_mode.unwrap_or(0o644) & 0o7777);
                header.set_size(meta.len());
                let mut src = File::open(&entry.full)?;
                tar.append_data(&mut header, &entry.rel, &mut src)?;
            }
        }
    }
    tar.finish()?;
    Ok(())
}
