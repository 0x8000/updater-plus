use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use semver::Version;
use time::OffsetDateTime;
use updater_plus::{
    BlockMap, ChunkerConfig, DownloadPlan, PlanOperation, PlanOptions, ReleaseManifest,
    ReleasePlatform, ReleasePlatforms,
};
use url::Url;

mod deb;
mod pack;
mod rsyncable;

#[cfg(test)]
mod tests;

#[derive(Parser)]
#[command(
    name = "blockmap-gen",
    version,
    about = "Generate Electron-compatible v2 blockmaps, manifests, and differential reports"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ManifestFormat {
    Tauri,
    Electron,
}

#[derive(clap::Args)]
struct ManifestArgs {
    #[arg(short, long)]
    input: PathBuf,
    #[arg(long)]
    version: Version,
    #[arg(long)]
    url: Url,
    #[arg(long, value_enum, default_value_t = ManifestFormat::Tauri)]
    format: ManifestFormat,
    #[arg(long, default_value = "linux-x86_64")]
    target: String,
    #[arg(long)]
    signature: Option<String>,
    #[arg(long)]
    notes: Option<String>,
    #[arg(short, long)]
    output: PathBuf,
    #[arg(long)]
    blockmap_output: Option<PathBuf>,
    #[arg(long, default_value_t = 16 * 1024)]
    min_size: usize,
    #[arg(long, default_value_t = 64 * 1024)]
    avg_size: usize,
    #[arg(long, default_value_t = 256 * 1024)]
    max_size: usize,
}

#[derive(Subcommand)]
enum Commands {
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
    },
    /// Repack a `.deb` archive with deterministic metadata and rsyncable `data.tar.gz`.
    RepackDeb {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = cli.run() {
        eprintln!("blockmap-gen failed: {error}");
        std::process::exit(1);
    }
}

impl Cli {
    fn run(self) -> updater_plus::Result<()> {
        match self.command {
            Commands::Generate {
                input,
                output,
                min_size,
                avg_size,
                max_size,
            } => {
                let config = ChunkerConfig {
                    min_size,
                    avg_size,
                    max_size,
                };
                let artifact = BlockMap::generate_from_path(&input, config)?;
                let encoded = artifact.blockmap.to_gzip_bytes()?;
                let out_path = output.unwrap_or_else(|| Self::default_blockmap_path(&input));
                std::fs::write(&out_path, &encoded)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "input": input,
                        "blockmap": out_path,
                        "size": artifact.size,
                        "sha512": artifact.sha512,
                        "sha256": artifact.sha256,
                        "blockmapSize": encoded.len(),
                        "blockCount": artifact.blockmap.block_count(),
                    }))?
                );
                Ok(())
            }
            Commands::Manifest(args) => Self::run_manifest(*args),
            Commands::Diff {
                old_blockmap,
                new_blockmap,
                max_range_gap,
                ranges,
            } => {
                let report =
                    Self::build_diff_report(&old_blockmap, &new_blockmap, max_range_gap, ranges)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
            Commands::PackZip {
                dir,
                output,
                rsyncable,
            } => {
                pack::pack_directory_zip(&dir, &output, rsyncable)?;
                println!("packed {}", output.display());
                Ok(())
            }
            Commands::PackTargz { dir, output, solid } => {
                pack::pack_directory_targz(&dir, &output, !solid)?;
                println!("packed {}", output.display());
                Ok(())
            }
            Commands::RepackDeb { input, output } => {
                deb::repack_deb(&input, &output)?;
                println!("repacked {}", output.display());
                Ok(())
            }
        }
    }

    fn run_manifest(args: ManifestArgs) -> updater_plus::Result<()> {
        let ManifestArgs {
            input,
            version,
            url,
            format,
            target,
            signature,
            notes,
            output,
            blockmap_output,
            min_size,
            avg_size,
            max_size,
        } = args;
        let config = ChunkerConfig {
            min_size,
            avg_size,
            max_size,
        };
        let artifact = BlockMap::generate_from_path(&input, config)?;
        let encoded = artifact.blockmap.to_gzip_bytes()?;
        let map_path = blockmap_output.unwrap_or_else(|| Self::default_blockmap_path(&input));
        std::fs::write(&map_path, &encoded)?;

        let platform = ReleasePlatform {
            url,
            signature,
            sha512: Some(artifact.sha512),
            sha256: Some(artifact.sha256),
            size: Some(artifact.size),
            blockmap_url: None,
            blockmap_size: Some(encoded.len() as u64),
        };
        let mut map = HashMap::new();
        map.insert(target.clone(), platform);
        let manifest = ReleaseManifest {
            version,
            notes,
            pub_date: Some(OffsetDateTime::now_utc()),
            platforms: ReleasePlatforms::Map(map),
            raw_json: serde_json::Value::Null,
        };
        let content = match format {
            ManifestFormat::Tauri => manifest.to_tauri_json()?,
            ManifestFormat::Electron => manifest.to_electron_yaml(&[target])?,
        };
        std::fs::write(&output, content)?;
        println!("wrote {} and {}", output.display(), map_path.display());
        Ok(())
    }

    fn build_diff_report(
        old_blockmap: &Path,
        new_blockmap: &Path,
        max_range_gap: u64,
        include_ranges: bool,
    ) -> updater_plus::Result<serde_json::Value> {
        let old_map = BlockMap::from_bytes(&std::fs::read(old_blockmap)?)?;
        let new_map = BlockMap::from_bytes(&std::fs::read(new_blockmap)?)?;
        let plan = DownloadPlan::build(&old_map, &new_map, PlanOptions { max_range_gap })?;
        let mut report = serde_json::json!({
            "totalBytes": plan.total_size,
            "reusedBytes": plan.reused_bytes,
            "downloadBytes": plan.download_bytes,
            "rangeCount": plan.range_count(),
            "savedPercent": (plan.saved_percent() * 100.0).round() / 100.0,
        });
        if include_ranges {
            let total = plan.total_size.max(1) as f64;
            let ranges: Vec<serde_json::Value> = plan
                .operations
                .iter()
                .filter_map(|op| match *op {
                    PlanOperation::Download { offset, length } => {
                        let end = offset.saturating_add(length.saturating_sub(1));
                        let pct = ((length as f64 / total) * 10_000.0).round() / 100.0;
                        Some(serde_json::json!({
                            "offset": offset,
                            "end": end,
                            "length": length,
                            "percentOfTotal": pct,
                        }))
                    }
                    PlanOperation::Copy { .. } => None,
                })
                .collect();
            report["ranges"] = serde_json::Value::Array(ranges);
        }
        Ok(report)
    }

    fn default_blockmap_path(input: &Path) -> PathBuf {
        let mut name = input.as_os_str().to_os_string();
        name.push(".blockmap");
        PathBuf::from(name)
    }
}
