use super::{CachedPackageState, PackageCache};
use crate::Error;
use crate::blockmap::{BlockMap, BlockMapFile};
use crate::chunker::ChunkerConfig;

#[test]
fn commits_overwrites_and_preserves_source_when_seeding() {
    let dir = tempfile::tempdir().expect("temp dir");
    let cache = PackageCache::with_appimage_fallback(dir.path().to_path_buf(), None);
    assert!(cache.load_base().is_none());

    let src_v1 = dir.path().join("v1.pkg");
    let v1_payload = vec![0x42u8; 64 * 1024];
    std::fs::write(&src_v1, &v1_payload).expect("write v1");
    cache.seed_from_file(&src_v1, "0.1.0").expect("seed v1");
    assert!(
        src_v1.is_file(),
        "seed_from_file must not delete caller source file"
    );

    let src_v2 = dir.path().join("v2.pkg");
    let v2_payload = vec![0x99u8; 70 * 1024];
    std::fs::write(&src_v2, &v2_payload).expect("write v2");
    cache.seed_from_file(&src_v2, "0.2.0").expect("seed v2");

    let base = cache.load_base().expect("loaded v2");
    assert_eq!(std::fs::read(&base.package_path).expect("read"), v2_payload);
    assert_eq!(base.blockmap.total_size(), v2_payload.len() as u64);
    let state = cache.state().expect("state");
    assert_eq!(state.version, "0.2.0");
    assert_eq!(state.size, v2_payload.len() as u64);
    assert_eq!(
        state.sha512.as_deref(),
        Some(crate::verifier::ArtifactVerifier::sha512_bytes(&v2_payload).as_str())
    );
    assert_eq!(
        state.sha256.as_deref(),
        Some(crate::verifier::ArtifactVerifier::sha256_bytes(&v2_payload).as_str())
    );
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries
            .iter()
            .all(|name| !name.starts_with(".staging-") && !name.starts_with(".seed-")),
        "unexpected leftover temp files: {entries:?}"
    );
}

#[test]
fn leaves_previous_cache_intact_when_commit_blockmap_is_invalid() {
    let dir = tempfile::tempdir().expect("temp dir");
    let cache = PackageCache::with_appimage_fallback(dir.path().to_path_buf(), None);

    let src_v1 = dir.path().join("v1.pkg");
    let v1_payload = vec![0x11u8; 48 * 1024];
    std::fs::write(&src_v1, &v1_payload).expect("write v1");
    cache.seed_from_file(&src_v1, "0.1.0").expect("seed v1");

    let src_v2 = dir.path().join("v2.pkg");
    std::fs::write(&src_v2, vec![0x22u8; 48 * 1024]).expect("write v2");
    let bad_map = BlockMap {
        version: "99".into(),
        chunker: None,
        files: vec![BlockMapFile {
            name: "file".into(),
            offset: 0,
            checksums: vec![],
            sizes: vec![],
        }],
    };
    let bad_state = CachedPackageState {
        version: "0.2.0".into(),
        size: 48 * 1024,
        sha512: None,
        sha256: None,
    };
    assert!(matches!(
        cache.commit(&src_v2, &bad_map, &bad_state),
        Err(Error::InvalidBlockMap(_))
    ));

    let base = cache.load_base().expect("v1 cache must remain valid");
    assert_eq!(std::fs::read(&base.package_path).expect("read"), v1_payload);
    assert_eq!(cache.state().expect("state").version, "0.1.0");
}

#[test]
fn falls_back_to_configured_appimage_when_cache_is_empty() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing_cache = PackageCache::with_appimage_fallback(
        dir.path().join("empty"),
        Some(dir.path().join("missing.AppImage")),
    );
    assert!(missing_cache.load_base().is_none());

    let appimage_path = dir.path().join("MyApp.AppImage");
    let payload = vec![0x55u8; 80 * 1024];
    std::fs::write(&appimage_path, &payload).expect("write appimage");

    let cache_dir = dir.path().join("cache");
    let cache =
        PackageCache::with_appimage_fallback(cache_dir.clone(), Some(appimage_path.clone()));
    let base = cache.load_base().expect("appimage fallback");
    assert_eq!(base.package_path, appimage_path);
    assert_eq!(base.blockmap.total_size(), payload.len() as u64);

    // Seeded cache takes precedence over the older running AppImage.
    let cached_src = dir.path().join("v2.AppImage");
    let cached_payload = vec![0x77u8; 96 * 1024];
    std::fs::write(&cached_src, &cached_payload).expect("write v2");
    cache.seed_from_file(&cached_src, "0.2.0").expect("seed v2");
    let preferred = cache.load_base().expect("cached base preferred");
    assert_eq!(preferred.package_path, cache_dir.join("current.pkg"));
    assert_eq!(preferred.blockmap.total_size(), cached_payload.len() as u64);

    // Corrupting the cached package falls back cleanly to the running AppImage.
    std::fs::write(cache_dir.join("current.pkg"), b"truncated").expect("corrupt cached pkg");
    let recovered = cache
        .load_base()
        .expect("fallback to appimage on corrupt cache");
    assert_eq!(recovered.package_path, appimage_path);
}

#[test]
fn ignores_cache_when_package_size_or_blockmap_is_corrupted() {
    let dir = tempfile::tempdir().expect("temp dir");
    let cache = PackageCache::with_appimage_fallback(dir.path().to_path_buf(), None);

    let src = dir.path().join("v1.pkg");
    std::fs::write(&src, vec![7u8; 40_000]).expect("write");
    let artifact = BlockMap::generate(
        vec![7u8; 40_000].as_slice(),
        "file",
        ChunkerConfig::default(),
    )
    .expect("blockmap");
    let state = CachedPackageState {
        version: "0.1.0".into(),
        size: artifact.size,
        sha512: Some(artifact.sha512),
        sha256: Some(artifact.sha256),
    };
    cache
        .commit(&src, &artifact.blockmap, &state)
        .expect("commit");

    std::fs::write(dir.path().join("current.pkg"), b"truncated").expect("corrupt pkg");
    assert!(cache.load_base().is_none());

    std::fs::write(dir.path().join("current.pkg"), vec![7u8; 40_000]).expect("restore pkg");
    assert!(
        cache.load_base().is_some(),
        "restored package must make cache valid before corrupting blockmap"
    );
    std::fs::write(dir.path().join("current.blockmap"), b"not-valid-blockmap")
        .expect("corrupt map");
    assert!(cache.load_base().is_none());

    std::fs::write(dir.path().join("state.json"), b"{invalid json").expect("corrupt state");
    assert!(cache.state().is_none());
}

#[test]
fn clears_cached_artifacts_and_falls_back_to_running_base() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fallback_pkg = dir.path().join("base.apk");
    let fallback_payload = vec![0x33u8; 40_000];
    std::fs::write(&fallback_pkg, &fallback_payload).expect("write base");

    let cache_dir = dir.path().join("cache");
    let cache = PackageCache::with_appimage_fallback(cache_dir.clone(), Some(fallback_pkg.clone()));
    cache
        .clear()
        .expect("clearing empty cache must be idempotent");

    let cached_src = dir.path().join("downloaded.apk");
    std::fs::write(&cached_src, vec![0x44u8; 48_000]).expect("write downloaded");
    cache
        .seed_from_file(&cached_src, "1.2.0")
        .expect("seed cache");
    assert!(cache_dir.join("current.pkg").is_file());
    assert!(cache_dir.join("current.blockmap").is_file());
    assert!(cache_dir.join("state.json").is_file());

    cache.clear().expect("clear cached package");
    assert!(!cache_dir.join("current.pkg").exists());
    assert!(!cache_dir.join("current.blockmap").exists());
    assert!(!cache_dir.join("state.json").exists());
    assert!(cache.state().is_none());

    let base = cache
        .load_base()
        .expect("must fall back to running base after clear");
    assert_eq!(base.package_path, fallback_pkg);
}

#[test]
fn deserializes_legacy_state_json_without_sha256_field() {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(
        dir.path().join("state.json"),
        r#"{"version":"0.4.0","size":1024,"sha512":"legacyHash=="}"#,
    )
    .expect("write legacy state");

    let cache = PackageCache::with_appimage_fallback(dir.path().to_path_buf(), None);
    let state = cache.state().expect("legacy state must parse");
    assert_eq!(state.version, "0.4.0");
    assert_eq!(state.size, 1024);
    assert_eq!(state.sha512.as_deref(), Some("legacyHash=="));
    assert_eq!(state.sha256, None);
}

#[test]
fn rechunks_cached_and_fallback_packages_when_requested_chunker_differs() {
    let dir = tempfile::tempdir().expect("temp dir");
    let payload: Vec<u8> = (0..180_000u32)
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 3)) & 0xff) as u8)
        .collect();
    let custom = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };

    let fallback_pkg = dir.path().join("MyApp.AppImage");
    std::fs::write(&fallback_pkg, &payload).expect("write fallback");
    let cache =
        PackageCache::with_appimage_fallback(dir.path().join("cache"), Some(fallback_pkg.clone()));
    assert!(cache.has_base());

    let fallback_custom = cache
        .load_base_with_chunker(custom)
        .expect("load fallback with custom chunker");
    assert_eq!(fallback_custom.package_path, fallback_pkg);
    assert_eq!(fallback_custom.blockmap.chunker_config(), custom);
    let expected = BlockMap::generate(payload.as_slice(), "file", custom).expect("expected");
    assert_eq!(fallback_custom.blockmap, expected.blockmap);

    // Seed with default chunker, then request custom chunker: cache must re-chunk seamlessly.
    cache
        .seed_from_file(&fallback_pkg, "1.0.0")
        .expect("seed default");
    let rechunked = cache
        .load_base_with_chunker(custom)
        .expect("rechunk cached package");
    assert_eq!(rechunked.package_path, dir.path().join("cache/current.pkg"));
    assert_eq!(rechunked.blockmap, expected.blockmap);

    let invalid_chunker = ChunkerConfig {
        min_size: 512,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };

    // `has_base()` negative and partial-cache boundaries.
    let empty_cache = PackageCache::with_appimage_fallback(
        dir.path().join("empty"),
        Some(dir.path().join("missing.AppImage")),
    );
    assert!(!empty_cache.has_base());
    std::fs::create_dir_all(dir.path().join("empty")).expect("mkdir");
    std::fs::write(dir.path().join("empty/current.pkg"), b"orphan").expect("orphan pkg");
    assert!(
        !empty_cache.has_base(),
        "orphan current.pkg without current.blockmap must not report has_base()"
    );

    // Invalid chunker returns None cleanly for both cached and fallback packages.
    assert!(cache.load_base_with_chunker(invalid_chunker).is_none());

    // `seed_from_file_with_chunker` persists custom chunker on disk and rejects invalid configs
    // without clobbering the existing cache.
    let no_fallback_cache =
        PackageCache::with_appimage_fallback(dir.path().join("custom-cache"), None);
    assert!(!no_fallback_cache.has_base());
    no_fallback_cache
        .seed_from_file_with_chunker(&fallback_pkg, "2.0.0", custom)
        .expect("seed with custom chunker");
    assert!(no_fallback_cache.has_base());
    let persisted = BlockMap::from_bytes(
        &std::fs::read(dir.path().join("custom-cache/current.blockmap")).expect("read map"),
    )
    .expect("decode map");
    assert_eq!(persisted, expected.blockmap);
    assert!(matches!(
        no_fallback_cache.seed_from_file_with_chunker(&fallback_pkg, "3.0.0", invalid_chunker),
        Err(Error::InvalidBlockMap(ref msg)) if msg.contains("min_size")
    ));
    assert_eq!(
        no_fallback_cache.state().expect("preserved state").version,
        "2.0.0"
    );

    // Corrupted cached package size must still fall back when requesting a custom chunker.
    std::fs::write(dir.path().join("cache/current.pkg"), b"truncated").expect("corrupt cached");
    let recovered = cache
        .load_base_with_chunker(custom)
        .expect("fallback on corrupt cache with custom chunker");
    assert_eq!(recovered.package_path, fallback_pkg);
    assert_eq!(recovered.blockmap, expected.blockmap);
}

mod fallback;
