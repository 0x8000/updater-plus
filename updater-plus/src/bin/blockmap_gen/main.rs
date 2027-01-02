use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Parser;
use time::OffsetDateTime;
use updater_plus::{
    BlockMap, BlockMapArtifact, ChunkerConfig, DownloadPlan, PlanOperation, PlanOptions,
    ReleaseManifest, ReleasePlatform, ReleasePlatforms,
};

mod cli;
mod deb;
mod pack;
mod rsyncable;
mod zstd_rsyncable;

#[cfg(test)]
mod tests;

pub(crate) use cli::Cli;
use cli::{Commands, ManifestArgs, ManifestFormat, PackTarzstArgs};
use pack::{EntryOrder, PackTarzstOptions, output_parent};
use zstd_rsyncable::ZstdFrameConfig;

fn main() {
    let cli = Cli::parse();
    if let Err(error) = cli.run() {
        eprintln!("blockmap-gen failed: {error}");
        std::process::exit(1);
    }
}

impl Cli {
    pub(crate) fn run(self) -> updater_plus::Result<()> {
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
                let (out_path, artifact, blockmap_len) =
                    Self::write_blockmap_file(&input, output, config)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "input": input,
                        "blockmap": out_path,
                        "size": artifact.size,
                        "sha512": artifact.sha512,
                        "sha256": artifact.sha256,
                        "blockmapSize": blockmap_len,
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
                changing_last,
            } => {
                pack::pack_directory_zip_ordered(
                    &dir,
                    &output,
                    rsyncable,
                    Self::entry_order(changing_last),
                )?;
                println!("packed {}", output.display());
                Ok(())
            }
            Commands::PackTargz {
                dir,
                output,
                solid,
                changing_last,
            } => {
                pack::pack_directory_targz_ordered(
                    &dir,
                    &output,
                    !solid,
                    Self::entry_order(changing_last),
                )?;
                println!("packed {}", output.display());
                Ok(())
            }
            Commands::PackTarzst(args) => Self::run_pack_tarzst(*args),
            Commands::RepackDeb {
                input,
                output,
                changing_last,
            } => {
                deb::repack_deb_ordered(&input, &output, Self::entry_order(changing_last))?;
                println!("repacked {}", output.display());
                Ok(())
            }
        }
    }

    fn entry_order(changing_last: bool) -> EntryOrder {
        if changing_last {
            EntryOrder::ChangingLast
        } else {
            EntryOrder::Lexicographic
        }
    }

    fn run_pack_tarzst(args: PackTarzstArgs) -> updater_plus::Result<()> {
        let PackTarzstArgs {
            dir,
            output,
            changing_last,
            solid,
            blockmap,
            blockmap_output,
            min_frame_size,
            avg_frame_size,
            max_frame_size,
        } = args;

        let options = PackTarzstOptions {
            solid,
            order: Self::entry_order(changing_last),
            frame_config: ZstdFrameConfig {
                min_frame_size,
                avg_frame_size,
                max_frame_size,
            },
        };
        pack::pack_directory_tarzst(&dir, &output, options)?;

        if blockmap || blockmap_output.is_some() {
            let (map_path, _, _) =
                Self::write_blockmap_file(&output, blockmap_output, ChunkerConfig::default())?;
            println!(
                "packed {} and wrote {}",
                output.display(),
                map_path.display()
            );
        } else {
            println!("packed {}", output.display());
        }
        Ok(())
    }

    fn write_blockmap_file(
        input: &Path,
        output: Option<PathBuf>,
        config: ChunkerConfig,
    ) -> updater_plus::Result<(PathBuf, BlockMapArtifact, usize)> {
        let artifact = BlockMap::generate_from_path(input, config)?;
        let encoded = artifact.blockmap.to_gzip_bytes()?;
        let out_path = output.unwrap_or_else(|| Self::default_blockmap_path(input));
        atomic_write_file(&out_path, &encoded)?;
        let encoded_len = encoded.len();
        Ok((out_path, artifact, encoded_len))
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
        let (map_path, artifact, blockmap_len) =
            Self::write_blockmap_file(&input, blockmap_output, config)?;

        let clean_signature = signature
            .map(|sig| sig.trim().to_string())
            .filter(|sig| !sig.is_empty());
        let platform = ReleasePlatform {
            url,
            signature: clean_signature,
            sha512: Some(artifact.sha512),
            sha256: Some(artifact.sha256),
            size: Some(artifact.size),
            blockmap_url: None,
            blockmap_size: Some(blockmap_len as u64),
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
        atomic_write_file(&output, content.as_bytes())?;
        println!("wrote {} and {}", output.display(), map_path.display());
        Ok(())
    }

    pub(crate) fn build_diff_report(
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

fn atomic_write_file(target: &Path, bytes: &[u8]) -> updater_plus::Result<()> {
    let parent = output_parent(target);
    std::fs::create_dir_all(parent)?;
    let mut staging = tempfile::Builder::new()
        .prefix(".blockmap-stage-")
        .tempfile_in(parent)?;
    staging.write_all(bytes)?;
    staging.as_file().sync_all()?;
    staging.persist(target).map_err(|err| err.error)?;
    Ok(())
}
