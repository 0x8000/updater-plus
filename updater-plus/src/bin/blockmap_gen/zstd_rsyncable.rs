use std::io::{self, Read, Seek, SeekFrom, Write};

use ruzstd::encoding::{CompressionLevel, FrameCompressor, compress};
use tempfile::SpooledTempFile;

use crate::rsyncable::{GEAR_TABLE, GEAR_WARMUP_BYTES};

pub(crate) const DEFAULT_ZSTD_MIN_FRAME_SIZE: usize = 32 * 1024;
pub(crate) const DEFAULT_ZSTD_AVG_FRAME_SIZE: usize = 64 * 1024;
pub(crate) const DEFAULT_ZSTD_MAX_FRAME_SIZE: usize = 256 * 1024;

const ZSTD_SEEKABLE_SKIPPABLE_MAGIC: u32 = 0x184D_2A5E;
const ZSTD_SEEKABLE_FOOTER_MAGIC: u32 = 0x8F92_EAB1;
const SOLID_OUT_SPOOL_BYTES: usize = 4 * 1024 * 1024;

/// Uncompressed frame-window parameters for [`RsyncableZstdWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZstdFrameConfig {
    pub(crate) min_frame_size: usize,
    pub(crate) avg_frame_size: usize,
    pub(crate) max_frame_size: usize,
}

impl Default for ZstdFrameConfig {
    fn default() -> Self {
        Self {
            min_frame_size: DEFAULT_ZSTD_MIN_FRAME_SIZE,
            avg_frame_size: DEFAULT_ZSTD_AVG_FRAME_SIZE,
            max_frame_size: DEFAULT_ZSTD_MAX_FRAME_SIZE,
        }
    }
}

impl ZstdFrameConfig {
    pub(crate) fn validate(&self) -> updater_plus::Result<()> {
        if self.min_frame_size < 1024 {
            return Err(updater_plus::Error::InvalidConfig(
                "zstd min_frame_size must be at least 1024 bytes".into(),
            ));
        }
        if self.min_frame_size > self.avg_frame_size || self.avg_frame_size > self.max_frame_size {
            return Err(updater_plus::Error::InvalidConfig(
                "zstd frame sizes must satisfy min_frame_size <= avg_frame_size <= max_frame_size"
                    .into(),
            ));
        }
        if u32::try_from(self.max_frame_size).is_err() {
            return Err(updater_plus::Error::InvalidConfig(
                "zstd max_frame_size exceeds u32 range".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SeekTableEntry {
    compressed_size: u32,
    decompressed_size: u32,
}

/// Content-defined multi-frame Zstandard writer with a trailing RFC 8878 / Zstandard Seekable
/// Format (`0x184D2A5E`) seek table.
///
/// Splits the incoming uncompressed stream at deterministic Gear rolling-hash cutpoints
/// (`[min_frame_size, max_frame_size]`, normalized around `avg_frame_size`) and encodes each
/// segment as a standalone Zstandard frame with its own XXH64 content checksum and zero
/// cross-frame dictionary state. Local edits only perturb the affected frame(s), allowing
/// FastCDC `.blockmap` chunking to resynchronize immediately on subsequent unchanged frames.
pub(crate) struct RsyncableZstdWriter<W: Write> {
    writer: W,
    config: ZstdFrameConfig,
    fast_skip_len: usize,
    mask_strict: u64,
    mask_relaxed: u64,
    pending: Vec<u8>,
    fingerprint: u64,
    frame_buf: Vec<u8>,
    seek_entries: Vec<SeekTableEntry>,
}

impl<W: Write> RsyncableZstdWriter<W> {
    pub(crate) fn new(writer: W, config: ZstdFrameConfig) -> updater_plus::Result<Self> {
        config.validate()?;
        let bits = config.avg_frame_size.ilog2().clamp(4, 30);
        let strict_bits = (bits + 1).min(31);
        let relaxed_bits = bits.saturating_sub(1).max(1);
        let mask_strict = ((1u64 << strict_bits) - 1) << (64 - strict_bits);
        let mask_relaxed = ((1u64 << relaxed_bits) - 1) << (64 - relaxed_bits);
        let fast_skip_len = config.min_frame_size.saturating_sub(GEAR_WARMUP_BYTES);

        Ok(Self {
            writer,
            config,
            fast_skip_len,
            mask_strict,
            mask_relaxed,
            pending: Vec::with_capacity(config.max_frame_size),
            fingerprint: 0,
            frame_buf: Vec::with_capacity(config.max_frame_size + 1024),
            seek_entries: Vec::new(),
        })
    }

    pub(crate) fn flush_frame(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            let mut segment = std::mem::take(&mut self.pending);
            self.fingerprint = 0;
            let res = self.emit_frame(&segment);
            segment.clear();
            self.pending = segment;
            res?;
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        if !self.pending.is_empty() || self.seek_entries.is_empty() {
            let final_segment = std::mem::take(&mut self.pending);
            self.emit_frame(&final_segment)?;
        }
        write_seek_table(&mut self.writer, &self.seek_entries)?;
        self.writer.flush()?;
        Ok(self.writer)
    }

    fn emit_frame(&mut self, input: &[u8]) -> io::Result<()> {
        self.frame_buf.clear();
        compress_frame_into(input, &mut self.frame_buf);
        let compressed_size = u32::try_from(self.frame_buf.len())
            .map_err(|_| io::Error::other("compressed zstd frame exceeds u32 range"))?;
        let decompressed_size = u32::try_from(input.len())
            .map_err(|_| io::Error::other("decompressed zstd frame exceeds u32 range"))?;
        self.writer.write_all(&self.frame_buf)?;
        self.seek_entries.push(SeekTableEntry {
            compressed_size,
            decompressed_size,
        });
        Ok(())
    }

    fn is_cutpoint(&self) -> bool {
        let len = self.pending.len();
        if len >= self.config.max_frame_size {
            return true;
        }
        if len < self.config.min_frame_size {
            return false;
        }
        let mask = if len < self.config.avg_frame_size {
            self.mask_strict
        } else {
            self.mask_relaxed
        };
        (self.fingerprint & mask) == 0
    }
}

impl<W: Write> Write for RsyncableZstdWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total_len = buf.len();
        let mut rest = buf;

        while !rest.is_empty() {
            if self.pending.len() < self.fast_skip_len {
                let skip = (self.fast_skip_len - self.pending.len()).min(rest.len());
                self.pending.extend_from_slice(&rest[..skip]);
                self.fingerprint = 0;
                rest = &rest[skip..];
                if rest.is_empty() {
                    break;
                }
            }

            let mut cut_at = None;
            for (idx, &byte) in rest.iter().enumerate() {
                self.pending.push(byte);
                self.fingerprint = (self.fingerprint << 1).wrapping_add(GEAR_TABLE[byte as usize]);
                if self.is_cutpoint() {
                    cut_at = Some(idx + 1);
                    break;
                }
            }

            let Some(consumed) = cut_at else {
                break;
            };
            rest = &rest[consumed..];
            let mut segment = std::mem::take(&mut self.pending);
            self.fingerprint = 0;
            let res = self.emit_frame(&segment);
            segment.clear();
            self.pending = segment;
            res?;
        }
        Ok(total_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

fn compress_frame_into(input: &[u8], out: &mut Vec<u8>) {
    // `ruzstd` 0.9.1's `CompressionLevel::Fastest` encoder can trip internal assertions on
    // degenerate single-symbol FSE sequence distributions (e.g. a lone `ll = 0` match) or >1 KiB
    // single-byte literal runs after a match. Deterministically fall back to an RFC 8878 raw-block
    // Zstandard frame (`CompressionLevel::Uncompressed`, still carrying frame magic + XXH64
    // checksum) if `Fastest` panics on such a segment.
    let fastest_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut candidate = Vec::with_capacity(input.len().min(64 * 1024) + 64);
        compress(input, &mut candidate, CompressionLevel::Fastest);
        candidate
    }));
    match fastest_attempt {
        Ok(compressed) => out.extend_from_slice(&compressed),
        Err(_) => {
            out.clear();
            compress(input, out, CompressionLevel::Uncompressed);
        }
    }
}

fn write_seek_table<W: Write>(writer: &mut W, entries: &[SeekTableEntry]) -> io::Result<()> {
    let num_frames = u32::try_from(entries.len())
        .map_err(|_| io::Error::other("zstd seek table frame count exceeds u32 range"))?;
    let payload_len = entries
        .len()
        .checked_mul(8)
        .and_then(|bytes| bytes.checked_add(9))
        .and_then(|bytes| u32::try_from(bytes).ok())
        .ok_or_else(|| io::Error::other("zstd seek table size exceeds u32 range"))?;

    let mut table = Vec::with_capacity(8 + payload_len as usize);
    table.extend_from_slice(&ZSTD_SEEKABLE_SKIPPABLE_MAGIC.to_le_bytes());
    table.extend_from_slice(&payload_len.to_le_bytes());
    for entry in entries {
        table.extend_from_slice(&entry.compressed_size.to_le_bytes());
        table.extend_from_slice(&entry.decompressed_size.to_le_bytes());
    }
    table.extend_from_slice(&num_frames.to_le_bytes());
    // Seek_Table_Descriptor: Checksum_Flag = 0, reserved bits = 0.
    table.push(0x00);
    table.extend_from_slice(&ZSTD_SEEKABLE_FOOTER_MAGIC.to_le_bytes());
    writer.write_all(&table)
}

/// Compresses an entire `source` reader into a single solid Zstandard frame without panicking on
/// reader/writer I/O failures or degenerate `ruzstd` FSE/literal runs.
pub(crate) fn compress_solid_zstd<R: Read + Seek, W: Write>(
    mut source: R,
    mut writer: W,
) -> io::Result<W> {
    let start_pos = source.stream_position()?;
    let fastest_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let spool = SpooledTempFile::new(SOLID_OUT_SPOOL_BYTES);
        run_frame_compressor(&mut source, spool, CompressionLevel::Fastest)
    }));

    let mut completed_spool = match fastest_attempt {
        Ok(res) => res?,
        Err(_) => {
            source.seek(SeekFrom::Start(start_pos))?;
            let spool = SpooledTempFile::new(SOLID_OUT_SPOOL_BYTES);
            run_frame_compressor(&mut source, spool, CompressionLevel::Uncompressed)?
        }
    };

    completed_spool.seek(SeekFrom::Start(0))?;
    io::copy(&mut completed_spool, &mut writer)?;
    writer.flush()?;
    Ok(writer)
}

fn run_frame_compressor<R: Read, W: Write>(
    source: R,
    writer: W,
    level: CompressionLevel,
) -> io::Result<W> {
    struct TrapReader<R> {
        inner: R,
        err: Option<io::Error>,
    }

    impl<R: Read> Read for TrapReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.err.is_some() {
                return Ok(0);
            }
            match self.inner.read(buf) {
                Ok(n) => Ok(n),
                Err(err) => {
                    self.err = Some(err);
                    Ok(0)
                }
            }
        }
    }

    struct TrapWriter<W> {
        inner: W,
        err: Option<io::Error>,
    }

    impl<W: Write> Write for TrapWriter<W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.err.is_some() {
                return Ok(buf.len());
            }
            match self.inner.write_all(buf) {
                Ok(()) => Ok(buf.len()),
                Err(err) => {
                    self.err = Some(err);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.err.is_some() {
                return Ok(());
            }
            if let Err(err) = self.inner.flush() {
                self.err = Some(err);
            }
            Ok(())
        }
    }

    let mut compressor = FrameCompressor::new(level);
    compressor.set_source(TrapReader {
        inner: source,
        err: None,
    });
    compressor.set_drain(TrapWriter {
        inner: writer,
        err: None,
    });
    compressor.compress();

    if let Some(reader) = compressor.take_source()
        && let Some(err) = reader.err
    {
        return Err(err);
    }
    let mut drain = compressor.take_drain().expect("zstd drain initialized");
    if let Some(err) = drain.err {
        return Err(err);
    }
    drain.inner.flush()?;
    Ok(drain.inner)
}
