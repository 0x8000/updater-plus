use semver::Version;

use super::super::UpdaterBuilder;
use super::{RecordingListener, ReleaseServerState, spawn_release_server, synthetic_bytes};
use crate::Error;
use crate::blockmap::BlockMap;
use crate::cache::PackageCache;
use crate::chunker::ChunkerConfig;
use crate::listener::{DownloadEvent, DownloadMode, DummyListener};

#[tokio::test]
async fn checks_and_downloads_sha256_only_manifest_and_rejects_blank_or_mismatched_sha256() {
    let state = ReleaseServerState::default();
    let base_url = spawn_release_server(state.clone()).await;

    let v1_bytes = synthetic_bytes(0x55aa_1234, 600_000);
    let mut v2_bytes = v1_bytes.clone();
    v2_bytes[200_000..204_096].fill(0x3c);
    let v2_art =
        BlockMap::generate(v2_bytes.as_slice(), "file", ChunkerConfig::default()).expect("v2 map");

    let blank_manifest = serde_json::json!({
        "version": "0.2.0",
        "platforms": {
            "linux-x86_64": {
                "url": base_url.join("myapp-0.2.0.AppImage").expect("url"),
                "sha256": "   ",
                "size": v2_art.size,
            }
        }
    });
    let wrong_manifest = serde_json::json!({
        "version": "0.2.0",
        "platforms": {
            "linux-x86_64": {
                "url": base_url.join("myapp-0.2.0.AppImage").expect("url"),
                "sha256": "0".repeat(64),
                "size": v2_art.size,
            }
        }
    });
    let valid_manifest = serde_json::json!({
        "version": "0.2.0",
        "notes": "SHA-256 only release",
        "platforms": {
            "linux-x86_64": {
                "url": base_url.join("myapp-0.2.0.AppImage").expect("url"),
                "sha256": format!("sha256:{}", v2_art.sha256),
                "size": v2_art.size,
            }
        }
    });
    {
        let mut files = state.files.lock().expect("lock");
        files.insert(
            "blank.json".into(),
            serde_json::to_vec(&blank_manifest).expect("json"),
        );
        files.insert(
            "wrong.json".into(),
            serde_json::to_vec(&wrong_manifest).expect("json"),
        );
        files.insert(
            "latest.json".into(),
            serde_json::to_vec(&valid_manifest).expect("json"),
        );
        files.insert("myapp-0.2.0.AppImage".into(), v2_bytes.clone());
        files.insert(
            "myapp-0.2.0.AppImage.blockmap".into(),
            v2_art.blockmap.to_gzip_bytes().expect("gz"),
        );
    }

    let temp = tempfile::tempdir().expect("temp dir");
    let cache = PackageCache::with_appimage_fallback(temp.path().join("cache"), None);
    let v1_path = temp.path().join("v1.AppImage");
    std::fs::write(&v1_path, &v1_bytes).expect("write v1");
    cache.seed_from_file(&v1_path, "0.1.0").expect("seed v1");

    // Whitespace-only sha256 without sha512 or pubkey fails closed on check().
    let blank_updater = UpdaterBuilder::new(
        "myapp".into(),
        Version::new(0, 1, 0),
        temp.path().join("myapp.AppImage"),
        cache.clone(),
    )
    .target("linux-x86_64")
    .endpoints(vec![base_url.join("blank.json").expect("url")])
    .build()
    .expect("blank updater");
    assert!(matches!(
        blank_updater.check().await,
        Err(Error::InvalidManifest(ref msg)) if msg.contains("sha256")
    ));

    // Mismatched sha256 fails download() with ChecksumMismatch while preserving 0.1.0 cache.
    let wrong_updater = UpdaterBuilder::new(
        "myapp".into(),
        Version::new(0, 1, 0),
        temp.path().join("myapp.AppImage"),
        cache.clone(),
    )
    .target("linux-x86_64")
    .endpoints(vec![base_url.join("wrong.json").expect("url")])
    .build()
    .expect("wrong updater");
    let wrong_update = wrong_updater.check().await.expect("check").expect("update");
    assert!(matches!(
        wrong_update.download(&DummyListener).await,
        Err(Error::ChecksumMismatch { .. })
    ));
    assert_eq!(cache.state().expect("state").version, "0.1.0");
    assert_eq!(
        std::fs::read(temp.path().join("cache/current.pkg")).expect("read v1"),
        v1_bytes
    );

    // Valid sha256-only manifest downloads differentially, emits lifecycle events, and updates cache.
    let updater = UpdaterBuilder::new(
        "myapp".into(),
        Version::new(0, 1, 0),
        temp.path().join("myapp.AppImage"),
        cache.clone(),
    )
    .target("linux-x86_64")
    .endpoints(vec![base_url.join("latest.json").expect("url")])
    .build()
    .expect("updater");

    let update = updater.check().await.expect("check").expect("update");
    assert_eq!(update.version, "0.2.0");
    assert_eq!(update.sha512, None);
    assert_eq!(
        update.sha256.as_deref(),
        Some(format!("sha256:{}", v2_art.sha256).as_str())
    );

    let listener = RecordingListener::default();
    let downloaded = update.download(&listener).await.expect("download v2");
    assert_eq!(downloaded.summary.mode, DownloadMode::Differential);
    assert_eq!(std::fs::read(&downloaded.path).expect("read v2"), v2_bytes);
    {
        let events = listener.events.lock().expect("lock");
        assert!(matches!(
            events.first(),
            Some(DownloadEvent::Started {
                differential: true,
                reused_bytes,
                ..
            }) if *reused_bytes == downloaded.summary.reused_bytes
        ));
        assert!(matches!(
            events.last(),
            Some(DownloadEvent::Finished { summary }) if summary == &downloaded.summary
        ));
    }
    let cached = cache.state().expect("cached state");
    assert_eq!(cached.version, "0.2.0");
    assert_eq!(cached.sha512, None);
    assert_eq!(
        cached.sha256.as_deref(),
        Some(format!("sha256:{}", v2_art.sha256).as_str())
    );
}
