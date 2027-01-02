use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "http")]
use tauri::Resource;
#[cfg(feature = "http")]
use updater_plus::{ArtifactId, Config, ReleaseManifest, ResolvedRelease, Update, UpdaterBuilder};
use updater_plus::{Error, PackageCache};

use super::commands::CommandError;
#[cfg(feature = "http")]
use super::commands::DownloadOptions;
#[cfg(feature = "http")]
use super::commands::state::UpdateResource;
use super::commands::state::{
    DownloadedPackageResource, parse_proxy_url, stage_isolated_package, validate_target_override,
    validate_timeout_ms,
};
use super::{cleanup_android_redundant_cache, cleanup_stale_pending_installs};

#[cfg(feature = "http")]
fn parse_version(ver: &str) -> ReleaseManifest {
    let base = url::Url::parse("http://localhost/").expect("localhost url");
    let body = format!(r#"{{"version":"{ver}","url":"http://localhost/pkg"}}"#);
    ReleaseManifest::parse(&body, &base).expect("parse manifest")
}

#[cfg(feature = "http")]
fn build_test_update(temp: &tempfile::TempDir) -> Update {
    let cache = PackageCache::with_appimage_fallback(temp.path().join("cache"), None);
    let current = parse_version("1.0.0").version;
    let next = parse_version("2.0.0").version;
    let cfg = Config {
        endpoints: vec![url::Url::parse("http://localhost/latest.json").expect("endpoint")],
        ..Config::default()
    };
    let updater = UpdaterBuilder::new("test-app".into(), current, temp.path().join("app"), cache)
        .config(cfg)
        .build()
        .expect("build updater");

    updater
        .prepare_release(ResolvedRelease {
            version: next,
            notes: Some("release notes".into()),
            pub_date: None,
            artifact: ArtifactId::new("http://localhost/app.pkg"),
            blockmap: None,
            sha512: Some("validHash==".into()),
            sha256: None,
            signature: None,
            size: Some(1024),
            raw_json: serde_json::json!({"version": "2.0.0"}),
        })
        .expect("prepare release")
        .expect("update available")
}

#[test]
fn android_cleanup_removes_stale_pending_apk_and_only_clears_matching_installed_version() {
    let dir = tempfile::tempdir().expect("temp dir");
    let base_apk = dir.path().join("base.apk");
    std::fs::write(&base_apk, vec![0x11u8; 32 * 1024]).expect("write base apk");

    let cache_dir = dir.path().join("cache");
    let cache = PackageCache::with_appimage_fallback(cache_dir.clone(), Some(base_apk.clone()));
    let downloaded = dir.path().join("v2.apk");
    std::fs::write(&downloaded, vec![0x22u8; 36 * 1024]).expect("write downloaded");
    cache
        .seed_from_file(&downloaded, "2.0.0")
        .expect("seed cache");

    let fresh_dir = dir.path().join("fresh");
    let fresh_cache = PackageCache::with_appimage_fallback(fresh_dir.clone(), None);
    cleanup_android_redundant_cache(&fresh_cache, Some(&base_apk), "1.0.0");
    assert!(!fresh_dir.exists());
    assert!(base_apk.is_file());

    let legacy_pending = cache_dir.join("pending-update.apk");
    let legacy_tmp_a = cache_dir.join("pending-update-1234.apk.tmp");
    let legacy_tmp_b = cache_dir.join("pending-update-5678.apk.tmp");
    let stale_install_dir = cache_dir.join(".pending-install-dir-abc");
    let stale_install_file = cache_dir.join(".pending-install-xyz");
    let decoy_prefix_only = cache_dir.join("pending-update-1234.apk");
    let decoy_suffix_only = cache_dir.join("other-1234.apk.tmp");
    std::fs::create_dir_all(&stale_install_dir).expect("mkdir stale");
    std::fs::write(stale_install_dir.join("update.pkg"), b"stale").expect("write stale");
    for (path, body) in [
        (&legacy_pending, b"legacy".as_slice()),
        (&legacy_tmp_a, b"tmp-a"),
        (&legacy_tmp_b, b"tmp-b"),
        (&stale_install_file, b"old-file"),
        (&decoy_prefix_only, b"keep-1"),
        (&decoy_suffix_only, b"keep-2"),
    ] {
        std::fs::write(path, body).expect("write fixture");
    }

    cleanup_android_redundant_cache(&cache, Some(&base_apk), "1.0.0");
    assert!(!legacy_pending.exists());
    assert!(!legacy_tmp_a.exists());
    assert!(!legacy_tmp_b.exists());
    assert!(!stale_install_dir.exists());
    assert!(!stale_install_file.exists());
    assert!(decoy_prefix_only.is_file());
    assert!(decoy_suffix_only.is_file());
    assert!(cache_dir.join("current.pkg").is_file());
    assert!(cache_dir.join("current.blockmap").is_file());
    assert!(cache_dir.join("state.json").is_file());

    let missing_apk = dir.path().join("missing.apk");
    let dir_apk = dir.path().join("not-a-file.apk");
    std::fs::create_dir(&dir_apk).expect("mkdir");
    for bad_base in [None, Some(missing_apk.as_path()), Some(dir_apk.as_path())] {
        cleanup_android_redundant_cache(&cache, bad_base, "2.0.0");
        assert!(cache_dir.join("current.pkg").is_file());
        assert!(cache_dir.join("current.blockmap").is_file());
        assert!(cache_dir.join("state.json").is_file());
    }

    cleanup_android_redundant_cache(&cache, Some(&base_apk), "2.0.0");
    assert!(!cache_dir.join("current.pkg").exists());
    assert!(!cache_dir.join("current.blockmap").exists());
    assert!(!cache_dir.join("state.json").exists());
    assert!(decoy_prefix_only.is_file());
    assert!(decoy_suffix_only.is_file());
    assert!(cache.state().is_none());

    cleanup_stale_pending_installs(&cache_dir);
    assert!(decoy_prefix_only.is_file());
    let fallback = cache
        .load_base()
        .expect("must fall back to installed base apk");
    assert_eq!(fallback.package_path, base_apk);
}

#[cfg(feature = "http")]
#[tokio::test]
async fn update_resource_close_cancels_inflight_work_and_rejects_subsequent_operations() {
    let temp = tempfile::tempdir().expect("temp dir");
    let update = build_test_update(&temp);
    let resource = Arc::new(UpdateResource::new(update));
    assert!(resource.ensure_active().is_ok());

    let close_handle = Arc::clone(&resource);
    let task_resource = Arc::clone(&resource);
    let inflight = tokio::spawn(async move {
        task_resource
            .run_cancellable(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok::<_, Error>(42usize)
            })
            .await
    });

    tokio::task::yield_now().await;
    close_handle.close();

    let err = inflight
        .await
        .expect("join")
        .expect_err("must cancel inflight future");
    assert!(matches!(
        err,
        Error::DifferentialTransfer(ref msg) if msg.contains("cancelled")
    ));
    assert!(resource.is_cancelled());
    assert!(resource.ensure_active().is_err());

    let post_err = resource
        .run_cancellable(async { Ok::<_, Error>(1usize) })
        .await
        .expect_err("already-closed resource must fail immediately");
    assert!(matches!(
        post_err,
        Error::DifferentialTransfer(ref msg) if msg.contains("cancelled")
    ));
}

#[test]
fn stages_isolated_package_enforces_single_flight_install_and_validates_command_options() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source = temp.path().join("current.deb");
    std::fs::write(&source, b"deb-payload").expect("write source");

    let (stage_dir, staged_path) = stage_isolated_package(&source).expect("stage");
    assert_eq!(
        staged_path.extension().and_then(|e| e.to_str()),
        Some("deb")
    );
    assert_eq!(std::fs::read(&staged_path).expect("read"), b"deb-payload");
    let stage_dir_path = stage_dir.path().to_path_buf();

    let pkg_res = Arc::new(DownloadedPackageResource::new(
        stage_dir,
        staged_path,
        Some(false),
    ));

    let guard_one = pkg_res.begin_install().expect("first install lock");
    let dup_err = match pkg_res.begin_install() {
        Ok(_) => panic!("concurrent install must fail"),
        Err(err) => err,
    };
    assert!(matches!(
        dup_err,
        Error::Install(ref msg) if msg.contains("already in progress")
    ));
    drop(guard_one);

    let mut guard_retry = pkg_res.begin_install().expect("retry install lock");
    guard_retry.mark_succeeded();
    drop(guard_retry);
    assert!(pkg_res.begin_install().is_err());

    drop(pkg_res);
    assert!(!stage_dir_path.exists());
    assert_eq!(
        std::fs::read(&source).expect("source preserved"),
        b"deb-payload"
    );

    assert!(validate_timeout_ms(0).is_err());
    assert_eq!(
        validate_timeout_ms(250).expect("timeout"),
        Duration::from_millis(250)
    );
    assert!(parse_proxy_url("data:text/plain,bad").is_err());
    assert!(parse_proxy_url("ws://localhost:9000").is_err());
    assert_eq!(
        parse_proxy_url("http://localhost:8080")
            .expect("http proxy")
            .as_str(),
        "http://localhost:8080/"
    );
    assert!(validate_target_override("   ").is_err());
    assert_eq!(
        validate_target_override(" linux-x86_64 ").expect("target"),
        "linux-x86_64"
    );

    #[cfg(feature = "http")]
    {
        let update = build_test_update(&temp);
        assert!(
            DownloadOptions {
                headers: None,
                timeout: Some(0),
                restart_after_install: None,
            }
            .apply_to(update.clone())
            .is_err()
        );
        assert!(
            DownloadOptions {
                headers: Some(vec![("bad header".into(), "val".into())]),
                timeout: Some(1000),
                restart_after_install: Some(false),
            }
            .apply_to(update)
            .is_err()
        );
    }

    let cmd_err = CommandError::from(Error::InvalidConfig("bad cfg".into()));
    assert_eq!(
        serde_json::to_value(&cmd_err).expect("serialize error"),
        serde_json::Value::String("updater configuration invalid: bad cfg".into())
    );
}
