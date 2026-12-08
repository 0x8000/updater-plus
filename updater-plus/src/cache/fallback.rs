use std::io::Write;
use std::path::Path;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::blockmap::BlockMap;
use crate::chunker::ChunkerConfig;

pub(super) const FALLBACK_BLOCKMAP_FILENAME: &str = "fallback.blockmap";
pub(super) const FALLBACK_META_FILENAME: &str = "fallback.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FallbackFingerprint {
    path: String,
    size: u64,
    modified_secs: u64,
    modified_nanos: u32,
    chunker: ChunkerConfig,
}

impl FallbackFingerprint {
    fn from_path(path: &Path, chunker: ChunkerConfig) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let duration = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Some(Self {
            path: canonical.to_string_lossy().into_owned(),
            size: meta.len(),
            modified_secs: duration.as_secs(),
            modified_nanos: duration.subsec_nanos(),
            chunker,
        })
    }
}

pub(super) fn load_persisted_fallback_blockmap(
    cache_dir: &Path,
    fallback_path: &Path,
    chunker: ChunkerConfig,
) -> Option<BlockMap> {
    let expected = FallbackFingerprint::from_path(fallback_path, chunker)?;
    let raw_meta = std::fs::read(cache_dir.join(FALLBACK_META_FILENAME)).ok()?;
    let stored: FallbackFingerprint = serde_json::from_slice(&raw_meta).ok()?;
    if stored != expected {
        return None;
    }
    let raw_map = std::fs::read(cache_dir.join(FALLBACK_BLOCKMAP_FILENAME)).ok()?;
    let blockmap = BlockMap::from_bytes(&raw_map).ok()?;
    if blockmap.total_size() != expected.size || blockmap.chunker_config() != chunker {
        return None;
    }
    Some(blockmap)
}

pub(super) fn persist_fallback_blockmap(
    cache_dir: &Path,
    fallback_path: &Path,
    chunker: ChunkerConfig,
    blockmap: &BlockMap,
) -> Result<()> {
    let Some(fingerprint) = FallbackFingerprint::from_path(fallback_path, chunker) else {
        return Ok(());
    };
    let map_bytes = blockmap.to_gzip_bytes()?;
    let meta_bytes = serde_json::to_vec_pretty(&fingerprint)?;
    std::fs::create_dir_all(cache_dir)?;

    let mut staging_map = tempfile::Builder::new()
        .prefix(".staging-fallback-map-")
        .tempfile_in(cache_dir)?;
    staging_map.write_all(&map_bytes)?;
    staging_map.as_file().sync_all()?;

    let mut staging_meta = tempfile::Builder::new()
        .prefix(".staging-fallback-meta-")
        .tempfile_in(cache_dir)?;
    staging_meta.write_all(&meta_bytes)?;
    staging_meta.as_file().sync_all()?;

    staging_map
        .persist(cache_dir.join(FALLBACK_BLOCKMAP_FILENAME))
        .map_err(|e| e.error)?;
    staging_meta
        .persist(cache_dir.join(FALLBACK_META_FILENAME))
        .map_err(|e| e.error)?;
    Ok(())
}

pub(super) fn remove_fallback_files(cache_dir: &Path) -> Result<()> {
    for filename in [FALLBACK_BLOCKMAP_FILENAME, FALLBACK_META_FILENAME] {
        let path = cache_dir.join(filename);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
    }
    Ok(())
}
