use std::io::{self, Write};

use flate2::{Compress, Compression, Crc, FlushCompress, Status};

const MIN_WINDOW: usize = 4 * 1024;
const AVG_WINDOW: usize = 8 * 1024;
const MAX_WINDOW: usize = 32 * 1024;
pub(crate) const GEAR_WARMUP_BYTES: usize = 64;
const FAST_SKIP_LEN: usize = MIN_WINDOW - GEAR_WARMUP_BYTES;
const MASK_STRICT: u64 = ((1u64 << 14) - 1) << (64 - 14);
const MASK_RELAXED: u64 = ((1u64 << 12) - 1) << (64 - 12);

pub(crate) const GEAR_TABLE: [u64; 256] = build_gear_table();

const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state = 0x5253_594e_4341_424cu64;
    let mut index = 0;
    while index < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        table[index] = z ^ (z >> 31);
        index += 1;
    }
    table
}

/// Summary returned after finishing an [`RsyncableDeflateWriter`].
pub(crate) struct DeflateSummary<W> {
    pub(crate) writer: W,
    pub(crate) crc32: u32,
    pub(crate) uncompressed_len: u64,
}

/// Content-defined rsyncable RFC 1951 raw DEFLATE stream writer.
///
/// Resets the DEFLATE compressor on deterministic Gear rolling-hash boundaries
/// (~8 KiB average, bounded by `[4 KiB, 32 KiB]`) using byte-aligned `Sync` blocks
/// with fresh per-segment compressors so local edits only perturb ~1–2 blocks.
pub(crate) struct RsyncableDeflateWriter<W: Write> {
    writer: W,
    level: Compression,
    crc: Crc,
    uncompressed_len: u64,
    pending: Vec<u8>,
    fingerprint: u64,
    scratch: Vec<u8>,
}

impl<W: Write> RsyncableDeflateWriter<W> {
    pub(crate) fn new(writer: W, level: Compression) -> Self {
        Self {
            writer,
            level,
            crc: Crc::new(),
            uncompressed_len: 0,
            pending: Vec::with_capacity(MAX_WINDOW),
            fingerprint: 0,
            scratch: vec![0u8; MAX_WINDOW + 1024],
        }
    }

    pub(crate) fn flush_segment(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            let mut segment = std::mem::take(&mut self.pending);
            self.fingerprint = 0;
            let res = self.emit_segment(&segment, FlushCompress::Sync);
            segment.clear();
            self.pending = segment;
            res?;
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<DeflateSummary<W>> {
        let final_segment = std::mem::take(&mut self.pending);
        self.emit_segment(&final_segment, FlushCompress::Finish)?;
        self.writer.flush()?;
        Ok(DeflateSummary {
            writer: self.writer,
            crc32: self.crc.sum(),
            uncompressed_len: self.uncompressed_len,
        })
    }

    fn emit_segment(&mut self, input: &[u8], flush: FlushCompress) -> io::Result<()> {
        let mut compressor = Compress::new(self.level, false);
        let mut consumed = 0usize;
        loop {
            let before_in = compressor.total_in();
            let before_out = compressor.total_out();
            let status = compressor
                .compress(&input[consumed..], &mut self.scratch, flush)
                .map_err(|err| io::Error::other(format!("deflate compress failed: {err}")))?;
            let in_delta = (compressor.total_in() - before_in) as usize;
            let out_delta = (compressor.total_out() - before_out) as usize;
            consumed += in_delta;
            if out_delta > 0 {
                self.writer.write_all(&self.scratch[..out_delta])?;
            }
            match (flush, status) {
                (FlushCompress::Finish, Status::StreamEnd) => break,
                (FlushCompress::Sync, Status::Ok) if consumed == input.len() && out_delta == 0 => {
                    break;
                }
                (FlushCompress::Sync, Status::BufError) if consumed == input.len() => break,
                (_, Status::Ok | Status::BufError) => {
                    if in_delta == 0 && out_delta == 0 {
                        if matches!(flush, FlushCompress::Sync) && consumed == input.len() {
                            break;
                        }
                        self.scratch.resize(self.scratch.len() * 2, 0);
                    }
                }
                (_, Status::StreamEnd) => break,
            }
        }
        Ok(())
    }

    fn is_cutpoint(&self) -> bool {
        let len = self.pending.len();
        if len >= MAX_WINDOW {
            return true;
        }
        if len < MIN_WINDOW {
            return false;
        }
        let mask = if len < AVG_WINDOW {
            MASK_STRICT
        } else {
            MASK_RELAXED
        };
        (self.fingerprint & mask) == 0
    }
}

impl<W: Write> Write for RsyncableDeflateWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total_len = buf.len();
        self.crc.update(buf);
        self.uncompressed_len = self.uncompressed_len.saturating_add(total_len as u64);

        let mut rest = buf;
        while !rest.is_empty() {
            // A 1-bit left-shifting 64-bit Gear hash only depends on the trailing 64 bytes
            // modulo 2^64, so bytes prior to `MIN_WINDOW - 64` can be bulk-copied directly.
            if self.pending.len() < FAST_SKIP_LEN {
                let skip = (FAST_SKIP_LEN - self.pending.len()).min(rest.len());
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
            let res = self.emit_segment(&segment, FlushCompress::Sync);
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

/// Deterministic RFC 1952 gzip writer backed by [`RsyncableDeflateWriter`].
pub(crate) struct RsyncableGzipWriter<W: Write> {
    inner: RsyncableDeflateWriter<W>,
}

impl<W: Write> RsyncableGzipWriter<W> {
    pub(crate) fn new(mut writer: W, level: Compression) -> io::Result<Self> {
        // RFC 1952 header: ID1, ID2, CM=deflate, FLG=0, MTIME=0, XFL=2 (best), OS=3 (Unix).
        let xfl = if level.level() >= 9 { 2 } else { 0 };
        writer.write_all(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, xfl, 0x03])?;
        Ok(Self {
            inner: RsyncableDeflateWriter::new(writer, level),
        })
    }

    pub(crate) fn flush_segment(&mut self) -> io::Result<()> {
        self.inner.flush_segment()
    }

    pub(crate) fn finish(self) -> io::Result<W> {
        let summary = self.inner.finish()?;
        let mut writer = summary.writer;
        writer.write_all(&summary.crc32.to_le_bytes())?;
        writer.write_all(&(summary.uncompressed_len as u32).to_le_bytes())?;
        writer.flush()?;
        Ok(writer)
    }
}

impl<W: Write> Write for RsyncableGzipWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
