use clap::Parser;
use updater_plus::{BlockMap, ChunkerConfig};

use crate::Cli;

#[test]
fn manifest_command_embeds_custom_chunker_config_in_generated_blockmap() {
    let temp = tempfile::tempdir().expect("temp dir");
    let artifact_path = temp.path().join("app.tar.gz");
    let payload: Vec<u8> = (0..100_000u32).map(|i| ((i * 17) % 251) as u8).collect();
    std::fs::write(&artifact_path, &payload).expect("write artifact");

    let manifest_path = temp.path().join("latest.json");
    let blockmap_path = temp.path().join("app.tar.gz.blockmap");
    let cli = Cli::try_parse_from([
        "blockmap-gen",
        "manifest",
        "--input",
        artifact_path.to_str().expect("utf8"),
        "--version",
        "1.2.3",
        "--url",
        "https://releases.example.com/app.tar.gz",
        "--output",
        manifest_path.to_str().expect("utf8"),
        "--blockmap-output",
        blockmap_path.to_str().expect("utf8"),
        "--min-size",
        "4096",
        "--avg-size",
        "16384",
        "--max-size",
        "65536",
    ])
    .expect("parse manifest args");
    cli.run().expect("run manifest");

    let decoded =
        BlockMap::from_bytes(&std::fs::read(&blockmap_path).expect("read map")).expect("decode");
    assert_eq!(
        decoded.chunker,
        Some(ChunkerConfig {
            min_size: 4096,
            avg_size: 16384,
            max_size: 65536,
        })
    );
    assert_eq!(decoded.total_size(), payload.len() as u64);

    let manifest_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).expect("read manifest"))
            .expect("parse manifest");
    assert_eq!(manifest_json["version"], "1.2.3");
    let platforms = manifest_json["platforms"].as_object().expect("platforms");
    assert_eq!(platforms.len(), 1);
    let entry = platforms.values().next().expect("platform entry");
    assert_eq!(entry["url"], "https://releases.example.com/app.tar.gz");
    assert_eq!(entry["size"], payload.len() as u64);
    assert_eq!(
        entry["blockmap_size"],
        std::fs::metadata(&blockmap_path).expect("bm meta").len()
    );
}

#[test]
fn diff_report_omits_ranges_by_default_and_emits_exact_missing_spans_with_ranges_flag() {
    let temp = tempfile::tempdir().expect("temp dir");
    let v1: Vec<u8> = (0..300_000u32)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 4)) & 0xff) as u8)
        .collect();
    let mut v2 = v1.clone();
    for b in &mut v2[120_000..124_000] {
        *b ^= 0xFF;
    }

    let cfg = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };
    let bm1 = temp.path().join("v1.blockmap");
    let bm2 = temp.path().join("v2.blockmap");
    std::fs::write(
        &bm1,
        BlockMap::generate(v1.as_slice(), "file", cfg)
            .expect("bm1")
            .blockmap
            .to_gzip_bytes()
            .expect("gz1"),
    )
    .expect("write bm1");
    std::fs::write(
        &bm2,
        BlockMap::generate(v2.as_slice(), "file", cfg)
            .expect("bm2")
            .blockmap
            .to_gzip_bytes()
            .expect("gz2"),
    )
    .expect("write bm2");

    let compact = Cli::build_diff_report(&bm1, &bm2, 0, false).expect("compact report");
    assert!(compact.get("ranges").is_none());

    let detailed = Cli::build_diff_report(&bm1, &bm2, 0, true).expect("detailed report");
    for key in [
        "totalBytes",
        "reusedBytes",
        "downloadBytes",
        "savedPercent",
        "rangeCount",
    ] {
        assert_eq!(compact[key], detailed[key], "mismatch on summary key {key}");
    }
    let total = detailed["totalBytes"].as_u64().expect("total");
    let reused = detailed["reusedBytes"].as_u64().expect("reused");
    let dl = detailed["downloadBytes"].as_u64().expect("dl");
    assert_eq!(total, v2.len() as u64);
    assert_eq!(reused + dl, total);
    assert!(
        reused > 200_000,
        "expected >200 KiB reuse on localized 4 KiB edit, got {reused}"
    );

    let ranges = detailed["ranges"].as_array().expect("ranges array");
    assert_eq!(
        ranges.len(),
        detailed["rangeCount"].as_u64().expect("cnt") as usize
    );
    assert!(!ranges.is_empty());
    let mut sum = 0u64;
    let mut prev_end: Option<u64> = None;
    let mut covers_mutated_span = false;
    for r in ranges {
        let offset = r["offset"].as_u64().expect("offset");
        let end = r["end"].as_u64().expect("end");
        let len = r["length"].as_u64().expect("length");
        let pct = r["percentOfTotal"].as_f64().expect("pct");
        assert_eq!(end - offset + 1, len);
        if let Some(prev) = prev_end {
            assert!(
                offset > prev,
                "ranges must be strictly ordered and disjoint"
            );
        }
        prev_end = Some(end);
        let expected_pct = ((len as f64 / total as f64) * 10_000.0).round() / 100.0;
        assert!((pct - expected_pct).abs() < 1e-6);
        if offset <= 120_000 && end >= 123_999 {
            covers_mutated_span = true;
        }
        sum += len;
    }
    assert!(
        covers_mutated_span,
        "missing ranges must cover the mutated [120000..124000) window: {ranges:?}"
    );
    assert_eq!(sum, dl);

    // Identical blockmaps emit zero download bytes and an empty ranges array.
    let zero_diff = Cli::build_diff_report(&bm1, &bm1, 0, true).expect("zero diff");
    assert_eq!(zero_diff["downloadBytes"].as_u64(), Some(0));
    assert_eq!(zero_diff["rangeCount"].as_u64(), Some(0));
    assert_eq!(zero_diff["ranges"].as_array().map(Vec::len), Some(0));

    // Two disjoint edits coalesce into one range when max_range_gap bridges the gap.
    let mut v3 = v1.clone();
    v3[40_000] ^= 0xFF;
    v3[240_000] ^= 0xFF;
    let bm3 = temp.path().join("v3.blockmap");
    std::fs::write(
        &bm3,
        BlockMap::generate(v3.as_slice(), "file", cfg)
            .expect("bm3")
            .blockmap
            .to_gzip_bytes()
            .expect("gz3"),
    )
    .expect("write bm3");
    let split = Cli::build_diff_report(&bm1, &bm3, 0, true).expect("split");
    let merged = Cli::build_diff_report(&bm1, &bm3, 250_000, true).expect("merged");
    assert!(split["rangeCount"].as_u64().expect("split cnt") >= 2);
    assert_eq!(merged["rangeCount"].as_u64(), Some(1));
    assert!(
        merged["downloadBytes"].as_u64().expect("m dl")
            > split["downloadBytes"].as_u64().expect("s dl")
    );
}
