use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crown::core::CoreWrite;
use crown::hash::Hash;
use crown::hash::sha256::{new256, sum256};
use crown::hash::sha512::new512;
use flate2::Compression;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

use crate::chunker::{ChunkerConfig, FastCdc, MAX_CHUNKER_BLOCK_SIZE};
use crate::{Error, Result};

#[cfg(test)]
mod tests;

const BLOCKMAP_VERSION: &str = "2";
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const MAX_BLOCKMAP_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BLOCKMAP_BLOCKS: usize = 2_000_000;
const MAX_BLOCKMAP_BLOCK_BYTES: u32 = MAX_CHUNKER_BLOCK_SIZE as u32;
const MAX_BLOCKMAP_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const INITIAL_GZIP_CAPACITY_CAP: usize = 256 * 1024;

struct CappedReader<'a, R> {
    inner: R,
    remaining: u64,
    exceeded: &'a mut bool,
}

impl<R: Read> Read for CappedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buf)?;
        if count as u64 > self.remaining {
            *self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed blockmap exceeds maximum size limit",
            ));
        }
        self.remaining -= count as u64;
        Ok(count)
    }
}

/// Single file entry inside an Electron-compatible v2 blockmap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMapFile {
    /// Logical file name inside the package (conventionally `"file"` for whole-artifact maps).
    pub name: String,
    /// Starting byte offset of this file inside the distribution artifact.
    pub offset: u64,
    /// Base64-encoded SHA-256 digests for each sequential chunk.
    pub checksums: Vec<String>,
    /// Byte length of each sequential chunk.
    pub sizes: Vec<u32>,
}

/// Metadata produced alongside a freshly generated [`BlockMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMapArtifact {
    /// Generated Electron v2 blockmap.
    pub blockmap: BlockMap,
    /// Total artifact size in bytes.
    pub size: u64,
    /// Base64-encoded SHA-512 digest of the full artifact.
    pub sha512: String,
    /// Lowercase hex-encoded SHA-256 digest of the full artifact.
    pub sha256: String,
}

/// Electron-compatible v2 blockmap describing content-defined chunks of an update artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMap {
    /// Format version (`"2"`).
    pub version: String,
    /// Optional FastCDC chunker configuration used to produce this blockmap.
    ///
    /// Omitted when generated with [`ChunkerConfig::default`] to keep default
    /// output wire-identical to standard Electron v2 blockmaps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunker: Option<ChunkerConfig>,
    /// Chunked file entries covered by this blockmap.
    pub files: Vec<BlockMapFile>,
}

impl BlockMap {
    /// Builds a blockmap and full-file SHA-512 / SHA-256 digests in a single streaming pass over `reader`.
    pub fn generate<R: Read>(
        mut reader: R,
        file_name: impl Into<String>,
        config: ChunkerConfig,
    ) -> Result<BlockMapArtifact> {
        let chunker = FastCdc::new(config)?;
        let mut checksums = Vec::new();
        let mut sizes = Vec::new();
        let mut sha512_hasher = new512();
        let mut sha256_hasher = new256();
        let mut total_size = 0u64;
        let buffer_cap = config.max_size.saturating_mul(2);
        let mut buffer = Vec::with_capacity(buffer_cap);
        let mut read_scratch = vec![0u8; config.max_size];
        let mut eof = false;

        loop {
            while !eof && buffer.len() < config.max_size {
                let read_len = reader.read(&mut read_scratch)?;
                if read_len == 0 {
                    eof = true;
                } else {
                    let slice = &read_scratch[..read_len];
                    sha512_hasher
                        .write_all(slice)
                        .expect("sha512 write is infallible");
                    sha256_hasher
                        .write_all(slice)
                        .expect("sha256 write is infallible");
                    buffer.extend_from_slice(slice);
                    total_size = total_size.checked_add(read_len as u64).ok_or_else(|| {
                        Error::InvalidBlockMap("artifact size exceeds u64 range".into())
                    })?;
                }
            }
            if buffer.is_empty() {
                break;
            }
            let chunk_len = if eof && buffer.len() <= config.min_size {
                buffer.len()
            } else {
                chunker.next_chunk_len(&buffer)
            };
            let chunk_digest = sum256(&buffer[..chunk_len]);
            checksums.push(STANDARD.encode(chunk_digest));
            let size = u32::try_from(chunk_len)
                .map_err(|_| Error::InvalidBlockMap("chunk size exceeds u32".into()))?;
            sizes.push(size);
            buffer.drain(..chunk_len);
        }

        let blockmap = Self {
            version: BLOCKMAP_VERSION.to_string(),
            chunker: (config != ChunkerConfig::default()).then_some(config),
            files: vec![BlockMapFile {
                name: file_name.into(),
                offset: 0,
                checksums,
                sizes,
            }],
        };
        blockmap.validate()?;
        Ok(BlockMapArtifact {
            blockmap,
            size: total_size,
            sha512: STANDARD.encode(sha512_hasher.sum()),
            sha256: encode_hex(&sha256_hasher.sum()),
        })
    }

    /// Streams a file from disk to build its blockmap and SHA-512 checksum.
    pub fn generate_from_path(path: &Path, config: ChunkerConfig) -> Result<BlockMapArtifact> {
        config.validate()?;
        let file = File::open(path)?;
        let reader = BufReader::with_capacity(config.max_size, file);
        Self::generate(reader, "file", config)
    }

    /// Encodes the blockmap as gzip-compressed JSON matching Electron `.blockmap` files.
    pub fn to_gzip_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let json = serde_json::to_vec(self)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&json)?;
        Ok(encoder.finish()?)
    }

    /// Decodes a gzip-compressed or raw JSON Electron v2 blockmap.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let parsed: Self = if bytes.starts_with(&GZIP_MAGIC) {
            let mut exceeded = false;
            let mut decompressed =
                Vec::with_capacity(bytes.len().saturating_mul(4).min(INITIAL_GZIP_CAPACITY_CAP));
            let mut capped = CappedReader {
                inner: GzDecoder::new(std::io::Cursor::new(bytes)),
                remaining: MAX_BLOCKMAP_JSON_BYTES,
                exceeded: &mut exceeded,
            };
            if let Err(io_err) = capped.read_to_end(&mut decompressed) {
                if exceeded {
                    return Err(Error::InvalidBlockMap(
                        "decompressed blockmap exceeds 64 MiB limit".into(),
                    ));
                }
                return Err(Error::Json(serde_json::Error::io(io_err)));
            }
            if (capped.inner.into_inner().position() as usize) != bytes.len() {
                return Err(Error::InvalidBlockMap(
                    "trailing bytes after gzipped blockmap stream".into(),
                ));
            }
            serde_json::from_slice(&decompressed)?
        } else {
            if bytes.len() as u64 > MAX_BLOCKMAP_JSON_BYTES {
                return Err(Error::InvalidBlockMap(
                    "blockmap exceeds 64 MiB limit".into(),
                ));
            }
            serde_json::from_slice(bytes)?
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates blockmap schema invariants.
    pub fn validate(&self) -> Result<()> {
        if self.version != BLOCKMAP_VERSION {
            return Err(Error::InvalidBlockMap(format!(
                "unsupported blockmap version '{}'",
                self.version
            )));
        }
        if let Some(chunker) = self.chunker {
            chunker.validate()?;
        }
        if self.files.is_empty() {
            return Err(Error::InvalidBlockMap(
                "blockmap contains no file entries".into(),
            ));
        }
        let mut min_next_offset = 0u64;
        let mut total_blocks = 0usize;
        for file in &self.files {
            if file.offset < min_next_offset {
                return Err(Error::InvalidBlockMap(format!(
                    "blockmap file '{}' offset {} overlaps previous entry end {}",
                    file.name, file.offset, min_next_offset
                )));
            }
            if file.checksums.len() != file.sizes.len() {
                return Err(Error::InvalidBlockMap(format!(
                    "blockmap file '{}' checksum/size length mismatch",
                    file.name
                )));
            }
            total_blocks = total_blocks.saturating_add(file.sizes.len());
            if total_blocks > MAX_BLOCKMAP_BLOCKS {
                return Err(Error::InvalidBlockMap(format!(
                    "blockmap block count {total_blocks} exceeds limit {MAX_BLOCKMAP_BLOCKS}"
                )));
            }
            let mut cursor = file.offset;
            for (checksum, &size) in file.checksums.iter().zip(&file.sizes) {
                if size == 0 {
                    return Err(Error::InvalidBlockMap(format!(
                        "blockmap file '{}' contains zero-sized block",
                        file.name
                    )));
                }
                if size > MAX_BLOCKMAP_BLOCK_BYTES {
                    return Err(Error::InvalidBlockMap(format!(
                        "blockmap file '{}' block size {} exceeds {} byte limit",
                        file.name, size, MAX_BLOCKMAP_BLOCK_BYTES
                    )));
                }
                if checksum.trim().is_empty() {
                    return Err(Error::InvalidBlockMap(format!(
                        "blockmap file '{}' contains empty block checksum",
                        file.name
                    )));
                }
                cursor = cursor.checked_add(u64::from(size)).ok_or_else(|| {
                    Error::InvalidBlockMap("blockmap block offset overflow".into())
                })?;
            }
            if cursor > MAX_BLOCKMAP_ARTIFACT_BYTES {
                return Err(Error::InvalidBlockMap(format!(
                    "blockmap file '{}' end offset {} exceeds maximum artifact size",
                    file.name, cursor
                )));
            }
            min_next_offset = cursor;
        }
        Ok(())
    }

    /// Returns the FastCDC chunker configuration recorded in this blockmap, or [`ChunkerConfig::default`].
    pub fn chunker_config(&self) -> ChunkerConfig {
        self.chunker.unwrap_or_default()
    }

    /// Returns the maximum byte end offset across all mapped files.
    pub fn total_size(&self) -> u64 {
        self.files
            .iter()
            .map(|file| {
                let len = file
                    .sizes
                    .iter()
                    .fold(0u64, |acc, &s| acc.saturating_add(u64::from(s)));
                file.offset.saturating_add(len)
            })
            .max()
            .unwrap_or(0)
    }

    /// Returns the total number of blocks across all file entries.
    pub fn block_count(&self) -> usize {
        self.files
            .iter()
            .fold(0usize, |acc, file| acc.saturating_add(file.sizes.len()))
    }

    /// Verifies a chunk's bytes against an expected base64 SHA-256 checksum (full or 24-byte Electron v2 prefix).
    pub fn verify_chunk(chunk: &[u8], expected_base64: &str) -> bool {
        let Ok(expected) = STANDARD.decode(expected_base64) else {
            return false;
        };
        if expected.len() < 16 || expected.len() > 32 {
            return false;
        }
        let actual = sum256(chunk);
        actual.starts_with(&expected)
    }

    /// Streams `len` bytes from `reader` in constant memory and verifies its base64 SHA-256 checksum.
    #[cfg(feature = "engine")]
    pub(crate) fn verify_chunk_reader<R: Read>(
        reader: &mut R,
        len: u64,
        expected_base64: &str,
    ) -> Result<bool> {
        let Ok(expected) = STANDARD.decode(expected_base64) else {
            return Ok(false);
        };
        if expected.len() < 16 || expected.len() > 32 {
            return Ok(false);
        }
        let mut hasher = new256();
        let mut buf = [0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let step = (remaining.min(buf.len() as u64)) as usize;
            reader.read_exact(&mut buf[..step])?;
            hasher
                .write_all(&buf[..step])
                .expect("sha256 write is infallible");
            remaining -= step as u64;
        }
        Ok(hasher.sum().starts_with(&expected))
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
