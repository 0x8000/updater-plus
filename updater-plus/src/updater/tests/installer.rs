use std::path::Path;
use std::sync::{Arc, Mutex};

use semver::Version;

use super::super::UpdaterBuilder;
use super::{RecordingListener, ReleaseServerState, spawn_release_server};
use crate::blockmap::BlockMap;
use crate::cache::PackageCache;
use crate::chunker::ChunkerConfig;
use crate::installer::{InstallContext, UpdateInstaller};

type InstalledRecords = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

#[cfg(feature = "native-installer")]
#[tokio::test]
async fn downloads_and_hands_off_verified_apk_to_android_installer() {
    use std::io::Write;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use crate::installer::{AndroidApkLauncher, PlatformInstaller};

    let state = ReleaseServerState::default();
    let base_url = spawn_release_server(state.clone()).await;

    let mut apk_buf = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut apk_buf);
        writer
            .start_file("AndroidManifest.xml", SimpleFileOptions::default())
            .expect("start entry");
        writer.write_all(b"apk-v2-payload").expect("write entry");
        writer.finish().expect("finish");
    }
    let apk_bytes = apk_buf.into_inner();
    let apk_art =
        BlockMap::generate(apk_bytes.as_slice(), "file", ChunkerConfig::default()).expect("map");

    let manifest = serde_json::json!({
        "version": "0.2.0",
        "notes": "Android APK update",
        "pub_date": "2026-11-24T02:00:00Z",
        "platforms": {
            "android-universal": {
                "url": base_url.join("fastnet_0.2.0_universal.apk").expect("url"),
                "sha512": apk_art.sha512,
                "size": apk_art.size,
            }
        }
    });
    {
        let mut files = state.files.lock().expect("lock");
        files.insert(
            "latest.json".into(),
            serde_json::to_vec(&manifest).expect("json"),
        );
        files.insert("fastnet_0.2.0_universal.apk".into(), apk_bytes.clone());
        files.insert(
            "fastnet_0.2.0_universal.apk.blockmap".into(),
            apk_art.blockmap.to_gzip_bytes().expect("gz"),
        );
    }

    let temp = tempfile::tempdir().expect("temp dir");
    let cache = PackageCache::with_appimage_fallback(temp.path().join("cache"), None);
    let launched_path = Arc::new(Mutex::new(None));
    let launched_clone = Arc::clone(&launched_path);
    let launcher = AndroidApkLauncher::new(move |path| {
        *launched_clone.lock().expect("lock") = Some(path.to_path_buf());
        Ok(())
    });

    let updater = UpdaterBuilder::new(
        "fastnet".into(),
        Version::new(0, 1, 0),
        temp.path().join("cache"),
        cache,
    )
    .target("android-universal")
    .endpoints(vec![base_url.join("latest.json").expect("url")])
    .installer(Arc::new(PlatformInstaller::android(launcher)))
    .build()
    .expect("updater");

    let update = updater.check().await.expect("check").expect("update");
    assert_eq!(update.version, "0.2.0");
    let listener = RecordingListener::default();
    let summary = update
        .download_and_install(&listener)
        .await
        .expect("download and install apk");
    assert_eq!(summary.total_bytes, apk_bytes.len() as u64);
    let installed_path = launched_path
        .lock()
        .expect("lock")
        .clone()
        .expect("android launcher called");
    assert_eq!(std::fs::read(&installed_path).expect("read"), apk_bytes);
}

#[tokio::test]
async fn custom_update_installer_overrides_default_platform_backend() {
    #[derive(Debug)]
    struct RecordingInstaller {
        installed: InstalledRecords,
    }

    impl UpdateInstaller for RecordingInstaller {
        fn install(&self, package_path: &Path, context: &InstallContext) -> crate::Result<()> {
            let bytes = std::fs::read(package_path)?;
            self.installed
                .lock()
                .expect("lock")
                .push((context.version.clone(), bytes));
            Ok(())
        }
    }

    let state = ReleaseServerState::default();
    let base_url = spawn_release_server(state.clone()).await;

    let bundle_bytes = b"hotfix-lua-or-web-bundle-v2".to_vec();
    let art =
        BlockMap::generate(bundle_bytes.as_slice(), "file", ChunkerConfig::default()).expect("map");
    let manifest = serde_json::json!({
        "version": "0.2.0",
        "platforms": {
            "lua-bundle": {
                "url": base_url.join("bundle-0.2.0.zip").expect("url"),
                "sha512": art.sha512,
                "size": art.size,
            }
        }
    });
    {
        let mut files = state.files.lock().expect("lock");
        files.insert(
            "latest.json".into(),
            serde_json::to_vec(&manifest).expect("json"),
        );
        files.insert("bundle-0.2.0.zip".into(), bundle_bytes.clone());
        files.insert(
            "bundle-0.2.0.zip.blockmap".into(),
            art.blockmap.to_gzip_bytes().expect("gz"),
        );
    }

    let temp = tempfile::tempdir().expect("temp dir");
    let cache = PackageCache::with_appimage_fallback(temp.path().join("cache"), None);
    let installed = Arc::new(Mutex::new(Vec::new()));
    let custom = Arc::new(RecordingInstaller {
        installed: Arc::clone(&installed),
    });

    let updater = UpdaterBuilder::new(
        "scripts".into(),
        Version::new(0, 1, 0),
        temp.path().join("scripts"),
        cache,
    )
    .target("lua-bundle")
    .endpoints(vec![base_url.join("latest.json").expect("url")])
    .installer(custom)
    .build()
    .expect("updater");

    let update = updater.check().await.expect("check").expect("update");
    let listener = RecordingListener::default();
    update
        .download_and_install(&listener)
        .await
        .expect("download and install via custom installer");

    assert_eq!(
        installed.lock().expect("lock").as_slice(),
        &[("0.2.0".to_string(), bundle_bytes)]
    );
}

#[tokio::test]
async fn install_file_propagates_is_downgrade_only_when_target_is_older_than_current() {
    #[derive(Debug)]
    struct FlagRecorder {
        records: Arc<Mutex<Vec<(String, bool)>>>,
    }

    impl UpdateInstaller for FlagRecorder {
        fn install(&self, _package_path: &Path, context: &InstallContext) -> crate::Result<()> {
            self.records
                .lock()
                .expect("lock")
                .push((context.version.clone(), context.is_downgrade));
            Ok(())
        }
    }

    let state = ReleaseServerState::default();
    let base_url = spawn_release_server(state.clone()).await;
    let payload = b"rpm-payload-bytes".to_vec();
    let art = BlockMap::generate(payload.as_slice(), "file", ChunkerConfig::default()).expect("bm");

    for (manifest_name, version) in [("v1.json", "1.5.0"), ("v3.json", "3.0.0")] {
        let asset_name = format!("app-{version}.rpm");
        let manifest = serde_json::json!({
            "version": version,
            "platforms": {
                "linux-x86_64-rpm": {
                    "url": base_url.join(&asset_name).expect("url"),
                    "sha512": art.sha512,
                    "size": art.size,
                }
            }
        });
        let mut files = state.files.lock().expect("lock");
        files.insert(
            manifest_name.into(),
            serde_json::to_vec(&manifest).expect("json"),
        );
        files.insert(asset_name, payload.clone());
    }

    let temp = tempfile::tempdir().expect("temp dir");
    let records = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::new(FlagRecorder {
        records: Arc::clone(&records),
    });
    let allow_down_cfg = crate::Config {
        allow_downgrades: true,
        ..crate::Config::default()
    };

    // 2.0.0 -> 1.5.0 with allow_downgrades(true) must set is_downgrade = true.
    let downgrade_updater = UpdaterBuilder::new(
        "app".into(),
        Version::new(2, 0, 0),
        temp.path().join("app"),
        PackageCache::with_appimage_fallback(temp.path().join("cache-down"), None),
    )
    .config(allow_down_cfg.clone())
    .target("linux-x86_64-rpm")
    .endpoints(vec![base_url.join("v1.json").expect("url")])
    .installer(recorder.clone())
    .build()
    .expect("downgrade updater");
    let downgrade = downgrade_updater
        .check()
        .await
        .expect("check")
        .expect("downgrade update");
    downgrade
        .download_and_install(&RecordingListener::default())
        .await
        .expect("install downgrade");

    // 2.0.0 -> 3.0.0 with allow_downgrades(true) must keep is_downgrade = false.
    let upgrade_updater = UpdaterBuilder::new(
        "app".into(),
        Version::new(2, 0, 0),
        temp.path().join("app"),
        PackageCache::with_appimage_fallback(temp.path().join("cache-up"), None),
    )
    .config(allow_down_cfg)
    .target("linux-x86_64-rpm")
    .endpoints(vec![base_url.join("v3.json").expect("url")])
    .installer(recorder)
    .build()
    .expect("upgrade updater");
    let upgrade = upgrade_updater
        .check()
        .await
        .expect("check")
        .expect("upgrade update");
    upgrade
        .download_and_install(&RecordingListener::default())
        .await
        .expect("install upgrade");

    let dummy_pkg = temp.path().join("dummy.rpm");
    std::fs::write(&dummy_pkg, b"rpm").expect("write dummy");

    // allow_downgrades = false must force is_downgrade = false even when target < current.
    let mut disallowed = downgrade.clone();
    disallowed.config.allow_downgrades = false;
    disallowed.install_file(&dummy_pkg).expect("disallowed");

    // Equal version, prerelease downgrade (2.0.0 -> 2.0.0-rc.1), and unparseable version.
    let mut equal = downgrade.clone();
    equal.version = "2.0.0".into();
    equal.install_file(&dummy_pkg).expect("equal");

    let mut pre_down = downgrade.clone();
    pre_down.version = "2.0.0-rc.1".into();
    pre_down.install_file(&dummy_pkg).expect("prerelease down");

    let mut invalid = downgrade.clone();
    invalid.version = "not-semver".into();
    invalid.install_file(&dummy_pkg).expect("invalid version");

    assert_eq!(
        records.lock().expect("lock").as_slice(),
        &[
            ("1.5.0".to_string(), true),
            ("3.0.0".to_string(), false),
            ("1.5.0".to_string(), false),
            ("2.0.0".to_string(), false),
            ("2.0.0-rc.1".to_string(), true),
            ("not-semver".to_string(), false),
        ]
    );
}
