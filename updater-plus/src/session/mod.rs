use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::blockmap::BlockMap;
use crate::cache::{CachedPackageState, PackageCache};
use crate::listener::DownloadSummary;
use crate::verifier::{ArtifactVerifier, VerifyExpectation};
use crate::{Error, Result};

mod coverage;
mod diff;
mod full;
#[cfg(test)]
mod tests;

pub(crate) use coverage::RangeCoverage;
pub(crate) use diff::DiffSessionOpenParams;
pub use diff::{DiffPlanInfo, DiffSession};
pub use full::FullSession;

/// Verified package stored on disk along with transfer metrics.
#[derive(Debug, Clone)]
pub struct DownloadedPackage {
    /// Path to the verified package committed inside the updater cache.
    pub path: PathBuf,
    /// Transfer statistics and mode used for this download.
    pub summary: DownloadSummary,
}

pub(crate) fn verify_blockmap_chunks(path: &Path, blockmap: &BlockMap) -> Result<()> {
    let mut file = File::open(path)?;
    for entry in &blockmap.files {
        file.seek(SeekFrom::Start(entry.offset))?;
        for (checksum, &size) in entry.checksums.iter().zip(&entry.sizes) {
            if !BlockMap::verify_chunk_reader(&mut file, u64::from(size), checksum)? {
                return Err(Error::DifferentialTransfer(
                    "reconstructed chunk failed blockmap SHA-256 verification".into(),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_reconstructed_file(
    path: &Path,
    blockmap: &BlockMap,
    expectation: &VerifyExpectation,
) -> Result<bool> {
    ArtifactVerifier::verify_file(path, expectation)?;
    let has_full_hash = expectation
        .sha512
        .as_deref()
        .is_some_and(|digest| !digest.trim().is_empty())
        || expectation
            .sha256
            .as_deref()
            .is_some_and(|digest| !digest.trim().is_empty());
    if !has_full_hash {
        verify_blockmap_chunks(path, blockmap)?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn commit_verified_temp_file(
    cache: &PackageCache,
    version: &str,
    verification: &VerifyExpectation,
    verified_file: tempfile::TempPath,
    known_blockmap: Option<(&BlockMap, bool)>,
) -> Result<PathBuf> {
    let actual_size = std::fs::metadata(&verified_file)?.len();
    let (blockmap, sha512, sha256) = match known_blockmap {
        Some((map, chunks_already_verified))
            if map.total_size() == actual_size
                && (chunks_already_verified
                    || verify_blockmap_chunks(&verified_file, map).is_ok()) =>
        {
            (
                map.clone(),
                verification.sha512.clone(),
                verification.sha256.clone(),
            )
        }
        other => {
            if other.is_some() {
                tracing::warn!(
                    version,
                    "known blockmap disagreed with verified artifact; regenerating local blockmap"
                );
            }
            let chunker = other
                .map(|(map, _)| map.chunker_config())
                .unwrap_or_default();
            let artifact = BlockMap::generate_from_path(&verified_file, chunker)?;
            (
                artifact.blockmap,
                Some(artifact.sha512),
                Some(artifact.sha256),
            )
        }
    };
    let state = CachedPackageState {
        version: version.to_string(),
        size: actual_size,
        sha512,
        sha256,
    };
    cache.commit_temp_path(verified_file, &blockmap, &state)
}
