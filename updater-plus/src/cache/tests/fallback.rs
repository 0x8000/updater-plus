use crate::blockmap::{BlockMap, BlockMapFile};
use crate::cache::PackageCache;
use crate::chunker::ChunkerConfig;

#[test]
fn persists_fallback_blockmap_and_invalidates_on_file_or_chunker_change() {
    let dir = tempfile::tempdir().expect("temp dir");
    let appimage = dir.path().join("MyApp.AppImage");
    let payload: Vec<u8> = (0..120_000u32)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 2)) & 0xff) as u8)
        .collect();
    std::fs::write(&appimage, &payload).expect("write appimage");

    let cache_dir = dir.path().join("cache");
    let cache = PackageCache::with_appimage_fallback(cache_dir.clone(), Some(appimage.clone()));

    let first = cache.load_base().expect("initial fallback load");
    assert_eq!(first.package_path, appimage);
    let fallback_map_path = cache_dir.join("fallback.blockmap");
    let fallback_meta_path = cache_dir.join("fallback.json");
    assert!(fallback_map_path.is_file());
    assert!(fallback_meta_path.is_file());

    // Replace fallback.blockmap with a distinct valid blockmap of identical total size to prove
    // subsequent loads hit the persisted fingerprint without re-hashing the binary.
    let sentinel = BlockMap {
        version: "2".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "sentinel".into(),
            offset: 0,
            checksums: vec!["ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=".into()],
            sizes: vec![payload.len() as u32],
        }],
    };
    std::fs::write(
        &fallback_map_path,
        sentinel.to_gzip_bytes().expect("encode sentinel"),
    )
    .expect("write sentinel");

    let cached_hit = cache.load_base().expect("fingerprint cache hit");
    assert_eq!(cached_hit.blockmap, sentinel);

    // Changing chunker parameters invalidates the persisted fingerprint and recomputes exact map.
    let custom = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };
    let expected_custom = BlockMap::generate(payload.as_slice(), "file", custom)
        .expect("expected custom")
        .blockmap;
    let recomputed_custom = cache
        .load_base_with_chunker(custom)
        .expect("recompute for custom chunker");
    assert_eq!(recomputed_custom.blockmap, expected_custom);

    // Same-size content + distinct mtime invalidates fingerprint without relying on size checks.
    let orig_mtime = std::fs::metadata(&appimage)
        .expect("meta")
        .modified()
        .expect("mtime");
    let mut same_size_edit = payload.clone();
    same_size_edit[0] ^= 0xFF;
    std::fs::write(&appimage, &same_size_edit).expect("rewrite same size");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&appimage)
        .expect("open for mtime")
        .set_modified(orig_mtime - std::time::Duration::from_secs(60))
        .expect("set distinct mtime");
    let expected_same_size = BlockMap::generate(same_size_edit.as_slice(), "file", custom)
        .expect("expected same size")
        .blockmap;
    let after_same_size = cache
        .load_base_with_chunker(custom)
        .expect("recompute after same-size mtime edit");
    assert_eq!(after_same_size.blockmap, expected_same_size);

    // Size-changing edit invalidates and recomputes exact blockmap.
    let mut updated = same_size_edit;
    updated.extend_from_slice(&[0xABu8; 4096]);
    std::fs::write(&appimage, &updated).expect("rewrite appimage");
    let expected_updated = BlockMap::generate(updated.as_slice(), "file", custom)
        .expect("expected updated")
        .blockmap;
    let after_edit = cache
        .load_base_with_chunker(custom)
        .expect("recompute after edit");
    assert_eq!(after_edit.blockmap, expected_updated);

    // Corrupting fallback.json or fallback.blockmap recovers and repairs files on disk.
    std::fs::write(&fallback_meta_path, b"{corrupt").expect("corrupt meta");
    let recovered_meta = cache
        .load_base_with_chunker(custom)
        .expect("recover after corrupt meta");
    assert_eq!(recovered_meta.blockmap, expected_updated);
    let repaired_meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&fallback_meta_path).expect("read repaired meta"))
            .expect("fallback.json must be repaired on disk");
    assert_eq!(repaired_meta["size"], updated.len() as u64);

    std::fs::write(&fallback_map_path, b"not-a-blockmap").expect("corrupt blockmap");
    let recovered_map = cache
        .load_base_with_chunker(custom)
        .expect("recover after corrupt blockmap");
    assert_eq!(recovered_map.blockmap, expected_updated);

    // clear() removes fallback fingerprint files too.
    cache.clear().expect("clear cache");
    assert!(!fallback_map_path.exists());
    assert!(!fallback_meta_path.exists());
}

#[test]
fn load_base_for_version_prefers_live_fallback_over_stale_cached_package() {
    let dir = tempfile::tempdir().expect("temp dir");
    let live_v2 = dir.path().join("MyApp.AppImage");
    let v2_bytes = vec![0x22u8; 80_000];
    std::fs::write(&live_v2, &v2_bytes).expect("write v2");

    let stale_v1 = dir.path().join("v1.AppImage");
    let v1_bytes = vec![0x11u8; 72_000];
    std::fs::write(&stale_v1, &v1_bytes).expect("write v1");

    let cache_dir = dir.path().join("cache");
    let cache = PackageCache::with_appimage_fallback(cache_dir.clone(), Some(live_v2.clone()));
    cache
        .seed_from_file(&stale_v1, "1.0.0")
        .expect("seed stale v1");

    // Running 2.0.0 after out-of-band upgrade: stale 1.0.0 cache must yield to live 2.0.0 fallback.
    let base_v2 = cache
        .load_base_for_version(Some("2.0.0"), ChunkerConfig::default())
        .expect("load for 2.0.0");
    assert_eq!(base_v2.package_path, live_v2);
    assert_eq!(base_v2.blockmap.total_size(), v2_bytes.len() as u64);

    // Running 1.0.0 == cached 1.0.0: exact semver match keeps cached package.
    let exact_semver = cache
        .load_base_for_version(Some("1.0.0"), ChunkerConfig::default())
        .expect("exact semver match");
    assert_eq!(exact_semver.package_path, cache_dir.join("current.pkg"));

    // Running 0.9.0 with a newer 1.0.0 pending download cached: keep the newer cached package.
    let base_v09 = cache
        .load_base_for_version(Some("0.9.0"), ChunkerConfig::default())
        .expect("load for 0.9.0");
    assert_eq!(base_v09.package_path, cache_dir.join("current.pkg"));
    assert_eq!(base_v09.blockmap.total_size(), v1_bytes.len() as u64);

    // Non-semver version mismatch yields to live fallback; exact non-semver match keeps cache.
    let non_semver_mismatch = cache
        .load_base_for_version(Some("nightly-2026"), ChunkerConfig::default())
        .expect("non-semver mismatch");
    assert_eq!(non_semver_mismatch.package_path, live_v2);

    let nightly_cache = PackageCache::with_appimage_fallback(
        dir.path().join("nightly-cache"),
        Some(live_v2.clone()),
    );
    nightly_cache
        .seed_from_file(&stale_v1, "nightly-2026")
        .expect("seed nightly");
    let exact_non_semver = nightly_cache
        .load_base_for_version(Some("nightly-2026"), ChunkerConfig::default())
        .expect("exact non-semver match");
    assert_eq!(
        exact_non_semver.package_path,
        dir.path().join("nightly-cache/current.pkg")
    );

    // Corrupt/missing state.json yields to live fallback when version is provided.
    std::fs::remove_file(cache_dir.join("state.json")).expect("remove state");
    let missing_state = cache
        .load_base_for_version(Some("1.0.0"), ChunkerConfig::default())
        .expect("missing state yields to fallback");
    assert_eq!(missing_state.package_path, live_v2);

    // Without a readable fallback (None or missing path), stale cached package is retained.
    for (name, fallback_opt) in [
        ("no-fb", None),
        ("missing-fb", Some(dir.path().join("missing.AppImage"))),
    ] {
        let fb_dir = dir.path().join(name);
        let cache_without_fb = PackageCache::with_appimage_fallback(fb_dir.clone(), fallback_opt);
        cache_without_fb
            .seed_from_file(&stale_v1, "1.0.0")
            .expect("seed");
        let retained = cache_without_fb
            .load_base_for_version(Some("2.0.0"), ChunkerConfig::default())
            .expect("retain cache without readable fallback");
        assert_eq!(retained.package_path, fb_dir.join("current.pkg"));
    }
}

#[test]
fn prune_redundant_package_removes_duplicate_cache_only_when_version_matches_live_fallback() {
    let dir = tempfile::tempdir().expect("temp dir");
    let appimage = dir.path().join("MyApp.AppImage");
    std::fs::write(&appimage, vec![0x55u8; 64_000]).expect("write appimage");

    let cache_dir = dir.path().join("cache");
    let cache = PackageCache::with_appimage_fallback(cache_dir.clone(), Some(appimage.clone()));
    cache.load_base().expect("populate fallback fingerprint");
    assert!(cache_dir.join("fallback.blockmap").is_file());

    let downloaded = dir.path().join("v2.AppImage");
    std::fs::write(&downloaded, vec![0x66u8; 68_000]).expect("write v2");
    cache.seed_from_file(&downloaded, "2.0.0").expect("seed v2");

    // Pending update (running 1.0.0, cached 2.0.0): must NOT prune.
    assert!(!cache.prune_redundant_package("1.0.0").expect("prune 1.0.0"));
    assert!(cache_dir.join("current.pkg").is_file());

    // Missing, nonexistent, or directory fallback: must NOT prune even when version matches.
    let missing_fb = dir.path().join("missing.AppImage");
    let dir_fb = dir.path().join("not-a-file.AppImage");
    std::fs::create_dir(&dir_fb).expect("mkdir");
    for bad_fb in [None, Some(missing_fb), Some(dir_fb)] {
        let guarded = PackageCache::with_appimage_fallback(cache_dir.clone(), bad_fb);
        assert!(!guarded.prune_redundant_package("2.0.0").expect("bad fb"));
        assert!(cache_dir.join("current.pkg").is_file());
    }

    // Running 2.0.0 with readable fallback: prunes current.pkg/blockmap/state, keeps fallback map.
    assert!(cache.prune_redundant_package("2.0.0").expect("prune 2.0.0"));
    assert!(!cache_dir.join("current.pkg").exists());
    assert!(!cache_dir.join("current.blockmap").exists());
    assert!(!cache_dir.join("state.json").exists());
    assert!(cache_dir.join("fallback.blockmap").is_file());
    assert!(cache_dir.join("fallback.json").is_file());
    assert_eq!(
        cache
            .load_base()
            .expect("fallback still works")
            .package_path,
        appimage
    );

    // Second prune is an idempotent no-op.
    assert!(
        !cache
            .prune_redundant_package("2.0.0")
            .expect("idempotent prune")
    );

    // Corrupt state.json does not prune current.pkg.
    cache.seed_from_file(&downloaded, "2.0.0").expect("re-seed");
    std::fs::write(cache_dir.join("state.json"), b"{corrupt").expect("corrupt state");
    assert!(!cache.prune_redundant_package("2.0.0").expect("corrupt"));
    assert!(cache_dir.join("current.pkg").is_file());
}
