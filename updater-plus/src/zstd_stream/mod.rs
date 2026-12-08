use std::io::{self, BufRead, BufReader, Read};

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

#[cfg(test)]
mod tests;

const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Returns `true` when `header` starts with a standard RFC 8878 Zstandard frame magic or
/// skippable frame magic (`0x184D2A50..=0x184D2A5F`).
pub fn is_zstd_magic(header: &[u8]) -> bool {
    if header.len() < 4 {
        return false;
    }
    header[..4] == ZSTD_FRAME_MAGIC
        || ((header[0] & 0xF0) == 0x50 && header[1..4] == [0x2A, 0x4D, 0x18])
}

/// Pure-Rust streaming Zstandard reader supporting concatenated multi-frame streams and
/// RFC 8878 skippable frames (e.g., `zstd --rsyncable` and seekable `.tar.zst` archives).
pub struct MultiFrameZstdDecoder<R: Read> {
    source: BufReader<R>,
    decoder: FrameDecoder,
    active_frame: bool,
    frames_seen: u64,
}

impl<R: Read> MultiFrameZstdDecoder<R> {
    /// Creates a new multi-frame Zstandard decoder wrapping `reader`.
    pub fn new(reader: R) -> Self {
        Self {
            source: BufReader::new(reader),
            decoder: FrameDecoder::new(),
            active_frame: false,
            frames_seen: 0,
        }
    }

    fn start_next_frame(&mut self) -> io::Result<bool> {
        loop {
            if self.source.fill_buf()?.is_empty() {
                if self.frames_seen == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "empty zstd stream",
                    ));
                }
                return Ok(false);
            }

            match self.decoder.reset(&mut self.source) {
                Ok(()) => {
                    self.active_frame = true;
                    self.frames_seen += 1;
                    return Ok(true);
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let expected = u64::from(length);
                    let skipped =
                        io::copy(&mut self.source.by_ref().take(expected), &mut io::sink())?;
                    if skipped != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "truncated zstd skippable frame: expected {expected} bytes, got {skipped}"
                            ),
                        ));
                    }
                    self.frames_seen += 1;
                }
                Err(err) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                }
            }
        }
    }
}

impl<R: Read> Read for MultiFrameZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.active_frame && !self.start_next_frame()? {
                return Ok(0);
            }

            while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            }

            if self.decoder.can_collect() > 0 {
                return self.decoder.read(buf);
            }

            if let (Some(expected), Some(actual)) = (
                self.decoder.get_checksum_from_data(),
                self.decoder.get_calculated_checksum(),
            ) && expected != actual
            {
                self.active_frame = false;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "zstd content checksum mismatch: expected {expected:#010x}, got {actual:#010x}"
                    ),
                ));
            }
            self.active_frame = false;
        }
    }
}
