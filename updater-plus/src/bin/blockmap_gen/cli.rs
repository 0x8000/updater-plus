use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use semver::Version;
use url::Url;

use crate::zstd_rsyncable::{
    DEFAULT_ZSTD_AVG_FRAME_SIZE, DEFAULT_ZSTD_MAX_FRAME_SIZE, DEFAULT_ZSTD_MIN_FRAME_SIZE,
};

#[derive(Parser)]
#[command(
    name = "blockmap-gen",
    version,
    about = "Generate Electron-compatible v2 blockmaps, manifests, and differential reports"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ManifestFormat {
    Tauri,
    Electron,
}

#[derive(clap::Args)]
pub(crate) struct ManifestArgs {
    #[arg(short, long)]
    pub(crate) input: PathBuf,
    #[arg(long)]
    pub(crate) version: Version,
    #[arg(long)]
    pub(crate) url: Url,
    #[arg(long, value_enum, default_value_t = ManifestFormat::Tauri)]
    pub(crate) format: ManifestFormat,
    #[arg(long, default_value = "linux-x86_64")]
    pub(crate) target: String,
    #[arg(long)]
    pub(crate) signature: Option<String>,
    #[arg(long)]
    pub(crate) notes: Option<String>,
    #[arg(short, long)]
    pub(crate) output: PathBuf,
    #[arg(long)]
    pub(crate) blockmap_output: Option<PathBuf>,
    #[arg(long, default_value_t = 16 * 1024)]
    pub(crate) min_size: usize,
    #[arg(long, default_value_t = 64 * 1024)]
    pub(crate) avg_size: usize,
    #[arg(long, default_value_t = 256 * 1024)]
    pub(crate) max_size: usize,
}

#[derive(clap::Args)]
pub(crate) struct PackTarzstArgs {
    #[arg(short, long)]
    pub(crate) dir: PathBuf,
    #[arg(short, long)]
    pub(crate) output: PathBuf,
    /// Order static resources first, metadata next, executables near the end, and signatures last.
    #[arg(long)]
    pub(crate) changing_last: bool,
    /// Disable Gear-windowed multi-frame splitting and emit a single solid zstd frame.
    #[arg(long)]
    pub(crate) solid: bool,
    /// Also generate a `.blockmap` alongside the packed `.tar.zst` archive.
    #[arg(long)]
    pub(crate) blockmap: bool,
    /// Explicit output path for the generated `.blockmap` (implies `--blockmap`).
    #[arg(long)]
    pub(crate) blockmap_output: Option<PathBuf>,
    /// Minimum uncompressed Gear frame size in bytes (multi-frame mode).
    #[arg(long, default_value_t = DEFAULT_ZSTD_MIN_FRAME_SIZE)]
    pub(crate) min_frame_size: usize,
    /// Target average uncompressed Gear frame size in bytes (multi-frame mode).
    #[arg(long, default_value_t = DEFAULT_ZSTD_AVG_FRAME_SIZE)]
    pub(crate) avg_frame_size: usize,
    /// Maximum uncompressed Gear frame size in bytes (multi-frame mode).
    #[arg(long, default_value_t = DEFAULT_ZSTD_MAX_FRAME_SIZE)]
    pub(crate) max_frame_size: usize,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Generate a gzipped Electron v2 `.blockmap` for an update artifact.
    Generate {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = 16 * 1024)]
        min_size: usize,
        #[arg(long, default_value_t = 64 * 1024)]
        avg_size: usize,
        #[arg(long, default_value_t = 256 * 1024)]
        max_size: usize,
    },
    /// Generate a `.blockmap` and a Tauri `latest.json` or Electron `latest*.yml` manifest.
    Manifest(Box<ManifestArgs>),
    /// Compare two `.blockmap` files and print differential download efficiency metrics.
    Diff {
        #[arg(long)]
        old_blockmap: PathBuf,
        #[arg(long)]
        new_blockmap: PathBuf,
        #[arg(long, default_value_t = 0)]
        max_range_gap: u64,
        /// Include every coalesced missing byte range in the JSON report for diagnostics.
        #[arg(long)]
        ranges: bool,
    },
    /// Pack a directory into a deterministic per-entry deflated ZIP for blockmap updates.
    PackZip {
        #[arg(short, long)]
        dir: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Use content-defined rsyncable DEFLATE inside file entries to localize edits.
        #[arg(long)]
        rsyncable: bool,
        /// Order static resources first, metadata next, executables near the end, and signatures last.
        #[arg(long)]
        changing_last: bool,
    },
    /// Pack a directory into a deterministic `.tar.gz` (rsyncable gzip by default).
    PackTargz {
        #[arg(short, long)]
        dir: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Disable rsyncable flush points and emit a standard solid gzip stream.
        #[arg(long)]
        solid: bool,
        /// Order static resources first, metadata next, executables near the end, and signatures last.
        #[arg(long)]
        changing_last: bool,
    },
    /// Pack a directory into a deterministic Gear-windowed multi-frame seekable `.tar.zst`.
    PackTarzst(Box<PackTarzstArgs>),
    /// Repack a `.deb` archive with deterministic metadata and rsyncable `data.tar.gz`.
    RepackDeb {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Order static resources first, metadata next, executables near the end, and signatures last.
        #[arg(long)]
        changing_last: bool,
    },
}
