use std::fs::File;
use std::io::Read;

use super::*;

mod archive;
mod deb;
mod deb_zstd;

#[test]
fn pack_zip_preserves_app_bundle_root_permissions_and_symlinks() {
    let temp = tempfile::tempdir().expect("temp dir");
    let app_dir = temp.path().join("MyApp.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let fw_dir = app_dir.join("Contents/Frameworks/Core.framework/Versions/A");
    std::fs::create_dir_all(&macos_dir).expect("mkdir MacOS");
    std::fs::create_dir_all(&fw_dir).expect("mkdir Frameworks");

    let bin_path = macos_dir.join("MyApp");
    std::fs::write(&bin_path, b"#!/bin/sh\necho hi\n").expect("write bin");
    std::fs::write(fw_dir.join("Core"), b"dylib-bytes").expect("write fw");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        symlink(
            "Versions/A/Core",
            app_dir.join("Contents/Frameworks/Core.framework/Core"),
        )
        .expect("symlink");
    }

    let out_zip = temp.path().join("MyApp.app.zip");
    pack::pack_directory_zip(&app_dir, &out_zip, false).expect("pack zip");

    let mut archive =
        zip::ZipArchive::new(File::open(&out_zip).expect("open zip")).expect("zip archive");
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).expect("entry").name().to_string())
        .collect();
    assert!(
        names.iter().all(|n| n.starts_with("MyApp.app/")),
        "every entry in packed .app zip must keep MyApp.app/ prefix: {names:?}"
    );
    assert!(names.contains(&"MyApp.app/Contents/MacOS/MyApp".to_string()));

    let mut bin_bytes = Vec::new();
    archive
        .by_name("MyApp.app/Contents/MacOS/MyApp")
        .expect("bin entry")
        .read_to_end(&mut bin_bytes)
        .expect("read bin");
    assert_eq!(bin_bytes, b"#!/bin/sh\necho hi\n");

    let mut fw_bytes = Vec::new();
    archive
        .by_name("MyApp.app/Contents/Frameworks/Core.framework/Versions/A/Core")
        .expect("fw entry")
        .read_to_end(&mut fw_bytes)
        .expect("read fw");
    assert_eq!(fw_bytes, b"dylib-bytes");

    #[cfg(unix)]
    {
        let bin_entry = archive
            .by_name("MyApp.app/Contents/MacOS/MyApp")
            .expect("bin entry");
        assert_eq!(bin_entry.unix_mode().expect("mode") & 0o777, 0o755);
        drop(bin_entry);

        let mut link_entry = archive
            .by_name("MyApp.app/Contents/Frameworks/Core.framework/Core")
            .expect("symlink entry");
        assert!(link_entry.is_symlink(), "framework link must stay symlink");
        let mut link_target = String::new();
        link_entry.read_to_string(&mut link_target).expect("read");
        assert_eq!(link_target, "Versions/A/Core");
    }
}

#[test]
fn pack_zip_and_targz_exclude_macos_metadata_junk_but_keep_legitimate_dotfiles() {
    let temp = tempfile::tempdir().expect("temp dir");
    let app_dir = temp.path().join("MyApp.app");
    let macos_dir = app_dir.join("Contents/MacOS");
    let res_dir = app_dir.join("Contents/Resources");
    let empty_with_junk = app_dir.join("Contents/EmptyWithJunk");
    std::fs::create_dir_all(&macos_dir).expect("mkdir MacOS");
    std::fs::create_dir_all(&res_dir).expect("mkdir Resources");
    std::fs::create_dir_all(&empty_with_junk).expect("mkdir EmptyWithJunk");

    // macOS Finder & AppleDouble junk that must be excluded at every depth.
    std::fs::write(app_dir.join(".DS_Store"), b"finder-root").expect("write root DS_Store");
    std::fs::write(app_dir.join("Contents/.DS_Store"), b"finder-contents")
        .expect("write contents DS_Store");
    std::fs::write(empty_with_junk.join(".DS_Store"), b"finder-empty")
        .expect("write empty DS_Store");
    std::fs::write(macos_dir.join("._MyApp"), b"appledouble-bin").expect("write ._MyApp");
    std::fs::write(res_dir.join("._data.json"), b"appledouble-res").expect("write ._data.json");

    // Legitimate files and non-junk dotfiles that must be preserved.
    std::fs::write(macos_dir.join("MyApp"), b"binary-bytes").expect("write MyApp");
    std::fs::write(res_dir.join(".env.example"), b"FOO=bar\n").expect("write .env.example");
    std::fs::write(res_dir.join(".keep"), b"").expect("write .keep");
    std::fs::write(res_dir.join("data.json"), b"{}").expect("write data.json");

    let expected = vec![
        "MyApp.app/Contents/EmptyWithJunk".to_string(),
        "MyApp.app/Contents/MacOS/MyApp".to_string(),
        "MyApp.app/Contents/Resources/.env.example".to_string(),
        "MyApp.app/Contents/Resources/.keep".to_string(),
        "MyApp.app/Contents/Resources/data.json".to_string(),
    ];

    for rsyncable in [false, true] {
        let zip_path = temp.path().join(format!("MyApp-{rsyncable}.zip"));
        pack::pack_directory_zip(&app_dir, &zip_path, rsyncable).expect("pack zip");
        let mut archive =
            zip::ZipArchive::new(File::open(&zip_path).expect("open zip")).expect("zip archive");
        let mut names: Vec<String> = (0..archive.len())
            .map(|i| {
                archive
                    .by_index(i)
                    .expect("zip entry")
                    .name()
                    .trim_end_matches('/')
                    .to_string()
            })
            .collect();
        names.sort();
        assert_eq!(names, expected, "zip (rsyncable={rsyncable}) mismatch");
    }

    for rsyncable in [false, true] {
        let targz_path = temp.path().join(format!("MyApp-{rsyncable}.tar.gz"));
        pack::pack_directory_targz(&app_dir, &targz_path, rsyncable).expect("pack targz");
        let decoder = flate2::read::GzDecoder::new(File::open(&targz_path).expect("open targz"));
        let mut archive = tar::Archive::new(decoder);
        let mut names: Vec<String> = archive
            .entries()
            .expect("tar entries")
            .map(|entry| {
                entry
                    .expect("tar entry")
                    .path()
                    .expect("tar path")
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_string()
            })
            .collect();
        names.sort();
        assert_eq!(names, expected, "targz (rsyncable={rsyncable}) mismatch");
    }
}

#[test]
fn pack_zip_strips_plain_dir_prefix_is_deterministic_and_errors_on_missing_dir() {
    let temp = tempfile::tempdir().expect("temp dir");
    let plain_dir = temp.path().join("payload");
    std::fs::create_dir_all(plain_dir.join("sub")).expect("mkdir");
    std::fs::write(plain_dir.join("b.txt"), b"beta").expect("write b");
    std::fs::write(plain_dir.join("sub/a.txt"), b"alpha").expect("write a");

    let zip1 = temp.path().join("one.zip");
    let zip2 = temp.path().join("two.zip");
    pack::pack_directory_zip(&plain_dir, &zip1, false).expect("pack 1");
    pack::pack_directory_zip(&plain_dir, &zip2, false).expect("pack 2");
    assert_eq!(
        std::fs::read(&zip1).expect("read zip 1"),
        std::fs::read(&zip2).expect("read zip 2")
    );

    let mut archive =
        zip::ZipArchive::new(File::open(&zip1).expect("open zip")).expect("zip archive");
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).expect("entry").name().to_string())
        .collect();
    assert_eq!(names, vec!["b.txt", "sub/a.txt"]);
    let mut b_bytes = Vec::new();
    archive
        .by_name("b.txt")
        .expect("b.txt")
        .read_to_end(&mut b_bytes)
        .expect("read b");
    assert_eq!(b_bytes, b"beta");
    let mut a_bytes = Vec::new();
    archive
        .by_name("sub/a.txt")
        .expect("sub/a.txt")
        .read_to_end(&mut a_bytes)
        .expect("read a");
    assert_eq!(a_bytes, b"alpha");

    let missing = temp.path().join("does-not-exist");
    let err_zip = temp.path().join("err.zip");
    let err = pack::pack_directory_zip(&missing, &err_zip, false)
        .expect_err("missing source directory fails");
    assert!(
        matches!(
            err,
            updater_plus::Error::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
        ),
        "expected NotFound I/O error, got {err:?}"
    );
    assert!(!err_zip.exists(), "failed pack must not leave output file");
}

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
