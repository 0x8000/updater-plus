use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::blockmap::BlockMap;
use crate::chunker::ChunkerConfig;

mod fallback;
#[cfg(test)]
mod tests;

const PACKAGE_FILENAME: &str = "current.pkg";
const BLOCKMAP_FILENAME: &str = "current.blockmap";
const STATE_FILENAME: &str = "state.json";

/// Metadata describing the locally cached base package used for differential patching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPackageState {
    /// Semantic version of the cached package.
    pub version: String,
    /// Package size in bytes.
    pub size: u64,
    /// Optional base64-encoded SHA-512 checksum.
    pub sha512: Option<String>,
    /// Optional SHA-256 checksum (lowercase hex when generated locally).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Resolved local base artifact and its corresponding blockmap.
#[derive(Debug, Clone)]
pub struct LocalBasePackage {
    /// Path to the existing artifact file on disk.
    pub package_path: PathBuf,
    /// Parsed blockmap describing `package_path`.
    pub blockmap: BlockMap,
}

/// Manages the single cached base package and `.blockmap` used across sequential updates.
#[derive(Debug, Clone)]
pub struct PackageCache {
    directory: PathBuf,
    appimage_fallback: Option<PathBuf>,
}

impl PackageCache {
    /// Creates a cache rooted at `directory`, falling back to `$APPIMAGE` when empty on Linux AppImage builds.
    pub fn new(directory: PathBuf) -> Self {
        #[cfg(target_os = "linux")]
        let fallback = std::env::var_os("APPIMAGE").map(PathBuf::from);
        #[cfg(not(target_os = "linux"))]
        let fallback = None;
        Self::with_appimage_fallback(directory, fallback)
    }

    /// Creates a cache rooted at `directory` with an explicit optional AppImage fallback path.
    pub fn with_appimage_fallback(directory: PathBuf, appimage_fallback: Option<PathBuf>) -> Self {
        Self {
            directory,
            appimage_fallback,
        }
    }

    /// Returns the cache directory path.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns true if a cached package pair or configured fallback file currently exists on disk.
    pub fn has_base(&self) -> bool {
        let has_cached = self.directory.join(PACKAGE_FILENAME).is_file()
            && self.directory.join(BLOCKMAP_FILENAME).is_file();
        let has_fallback = self
            .appimage_fallback
            .as_ref()
            .is_some_and(|path| path.is_file());
        has_cached || has_fallback
    }

    /// Resolves the best available local base package using [`ChunkerConfig::default`].
    pub fn load_base(&self) -> Option<LocalBasePackage> {
        self.load_base_with_chunker(ChunkerConfig::default())
    }

    /// Resolves the best available local base package chunked with `chunker`.
    ///
    /// When the cached blockmap was produced with different chunker parameters than `chunker`,
    /// the local package is re-chunked on demand so differential planning matches the target
    /// release's chunk boundaries.
    pub fn load_base_with_chunker(&self, chunker: ChunkerConfig) -> Option<LocalBasePackage> {
        self.load_base_for_version(None, chunker)
    }

    /// Resolves the best available local base package for an application running `current_version`.
    ///
    /// When a live fallback artifact (such as a running AppImage or Android base APK) exists on
    /// disk and the cached `current.pkg` belongs to an older version than `current_version`
    /// (for example after an out-of-band manual or store upgrade), the live fallback is preferred
    /// over the stale cache.
    pub fn load_base_for_version(
        &self,
        current_version: Option<&str>,
        chunker: ChunkerConfig,
    ) -> Option<LocalBasePackage> {
        if let Some(running) = current_version
            && self.cached_package_is_stale_for(running)
            && let Some(fallback) = self.load_running_appimage(chunker)
        {
            return Some(fallback);
        }
        if let Some(cached) = self.load_cached(chunker) {
            return Some(cached);
        }
        self.load_running_appimage(chunker)
    }

    /// Commits a verified downloaded package and its blockmap into the cache atomically.
    ///
    /// Leaves `package_file` intact on all platforms by staging a copy inside the cache directory
    /// before atomically replacing the active cached package.
    pub fn commit(
        &self,
        package_file: &Path,
        blockmap: &BlockMap,
        state: &CachedPackageState,
    ) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.directory)?;
        let staging_pkg = tempfile::Builder::new()
            .prefix(".staging-pkg-")
            .tempfile_in(&self.directory)?;
        {
            let mut src = std::fs::File::open(package_file)?;
            let mut dst = staging_pkg.as_file();
            std::io::copy(&mut src, &mut dst)?;
            dst.sync_all()?;
        }
        self.commit_temp_path(staging_pkg.into_temp_path(), blockmap, state)
    }

    pub(crate) fn commit_temp_path(
        &self,
        staging_pkg: tempfile::TempPath,
        blockmap: &BlockMap,
        state: &CachedPackageState,
    ) -> Result<PathBuf> {
        use std::io::Write;

        let blockmap_bytes = blockmap.to_gzip_bytes()?;
        let state_bytes = serde_json::to_vec_pretty(state)?;
        std::fs::create_dir_all(&self.directory)?;

        let mut staging_map = tempfile::Builder::new()
            .prefix(".staging-map-")
            .tempfile_in(&self.directory)?;
        staging_map.write_all(&blockmap_bytes)?;
        staging_map.as_file().sync_all()?;

        let mut staging_state = tempfile::Builder::new()
            .prefix(".staging-state-")
            .tempfile_in(&self.directory)?;
        staging_state.write_all(&state_bytes)?;
        staging_state.as_file().sync_all()?;

        let target_pkg = self.directory.join(PACKAGE_FILENAME);
        staging_pkg.persist(&target_pkg).map_err(|e| e.error)?;
        staging_map
            .persist(self.directory.join(BLOCKMAP_FILENAME))
            .map_err(|e| e.error)?;
        staging_state
            .persist(self.directory.join(STATE_FILENAME))
            .map_err(|e| e.error)?;

        Ok(target_pkg)
    }

    /// Seeds the cache from an existing package file on disk without removing the source file.
    pub fn seed_from_file(&self, package_path: &Path, version: &str) -> Result<LocalBasePackage> {
        self.seed_from_file_with_chunker(package_path, version, ChunkerConfig::default())
    }

    /// Seeds the cache from an existing package file using an explicit FastCDC `chunker`.
    pub fn seed_from_file_with_chunker(
        &self,
        package_path: &Path,
        version: &str,
        chunker: ChunkerConfig,
    ) -> Result<LocalBasePackage> {
        std::fs::create_dir_all(&self.directory)?;
        let artifact = BlockMap::generate_from_path(package_path, chunker)?;
        let state = CachedPackageState {
            version: version.to_string(),
            size: artifact.size,
            sha512: Some(artifact.sha512),
            sha256: Some(artifact.sha256),
        };
        let stored_path = self.commit(package_path, &artifact.blockmap, &state)?;
        Ok(LocalBasePackage {
            package_path: stored_path,
            blockmap: artifact.blockmap,
        })
    }

    /// Reads the stored state metadata if present and valid.
    pub fn state(&self) -> Option<CachedPackageState> {
        let raw = std::fs::read(self.directory.join(STATE_FILENAME)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// Removes the cached base package, blockmap, fallback fingerprint, and state metadata if present.
    pub fn clear(&self) -> Result<()> {
        self.clear_cached_package()?;
        fallback::remove_fallback_files(&self.directory)
    }

    /// Removes the duplicate `current.pkg` cache when a live fallback package (AppImage or Android
    /// base APK) is already present on disk and matches `running_version`.
    ///
    /// Returns `Ok(true)` if the redundant cached package files were removed, or `Ok(false)` when
    /// no readable fallback exists or the cached version differs from `running_version` (for
    /// example a pending update downloaded for a newer version).
    pub fn prune_redundant_package(&self, running_version: &str) -> Result<bool> {
        let has_readable_fallback = self.appimage_fallback.as_deref().is_some_and(Path::is_file);
        let cache_matches_running = self
            .state()
            .is_some_and(|state| state.version == running_version);
        if has_readable_fallback && cache_matches_running {
            self.clear_cached_package()?;
            return Ok(true);
        }
        Ok(false)
    }

    fn clear_cached_package(&self) -> Result<()> {
        for filename in [PACKAGE_FILENAME, BLOCKMAP_FILENAME, STATE_FILENAME] {
            let path = self.directory.join(filename);
            if let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(err.into());
            }
        }
        Ok(())
    }

    fn cached_package_is_stale_for(&self, running_version: &str) -> bool {
        if !self.appimage_fallback.as_deref().is_some_and(Path::is_file) {
            return false;
        }
        let Some(state) = self.state() else {
            return true;
        };
        match (
            Version::parse(&state.version),
            Version::parse(running_version),
        ) {
            (Ok(cached), Ok(running)) => cached < running,
            _ => state.version != running_version,
        }
    }

    fn load_cached(&self, chunker: ChunkerConfig) -> Option<LocalBasePackage> {
        let package_path = self.directory.join(PACKAGE_FILENAME);
        let blockmap_path = self.directory.join(BLOCKMAP_FILENAME);
        if !package_path.is_file() || !blockmap_path.is_file() {
            return None;
        }
        let raw_map = std::fs::read(&blockmap_path).ok()?;
        let blockmap = BlockMap::from_bytes(&raw_map).ok()?;
        let actual_size = std::fs::metadata(&package_path).ok()?.len();
        if actual_size != blockmap.total_size() {
            tracing::warn!(
                expected = blockmap.total_size(),
                actual = actual_size,
                "cached update package size disagrees with cached blockmap; ignoring cache"
            );
            return None;
        }
        let blockmap = if blockmap.chunker_config() == chunker {
            blockmap
        } else {
            match BlockMap::generate_from_path(&package_path, chunker) {
                Ok(artifact) => artifact.blockmap,
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "re-chunk cached package with remote chunker config failed"
                    );
                    return None;
                }
            }
        };
        Some(LocalBasePackage {
            package_path,
            blockmap,
        })
    }

    fn load_running_appimage(&self, chunker: ChunkerConfig) -> Option<LocalBasePackage> {
        let appimage_path = self.appimage_fallback.clone()?;
        if !appimage_path.is_file() {
            return None;
        }
        if let Some(blockmap) =
            fallback::load_persisted_fallback_blockmap(&self.directory, &appimage_path, chunker)
        {
            return Some(LocalBasePackage {
                package_path: appimage_path,
                blockmap,
            });
        }
        match BlockMap::generate_from_path(&appimage_path, chunker) {
            Ok(artifact) => {
                if let Err(error) = fallback::persist_fallback_blockmap(
                    &self.directory,
                    &appimage_path,
                    chunker,
                    &artifact.blockmap,
                ) {
                    tracing::warn!(
                        error = %error,
                        "persist fallback blockmap fingerprint failed"
                    );
                }
                Some(LocalBasePackage {
                    package_path: appimage_path,
                    blockmap: artifact.blockmap,
                })
            }
            Err(error) => {
                tracing::warn!(error = %error, "generate blockmap from running AppImage failed");
                None
            }
        }
    }
}
