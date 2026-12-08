use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::http::HeaderMap;

use super::super::{DifferentialDownloader, ProviderDownloadRequest, TransferOptions};
use super::{MockServerState, ServerRangeMode, build_v1_and_v2, make_request, spawn_server};
use crate::blockmap::BlockMap;
use crate::cache::PackageCache;
use crate::chunker::ChunkerConfig;
use crate::listener::{DownloadMode, DummyListener};
use crate::provider::http::{HttpDownloader, StaticHttpProvider};
use crate::provider::{ArtifactId, TransferOverrides};

#[tokio::test]
async fn skips_fallback_scan_on_404_blockmap_and_prefers_newer_fallback_over_stale_cache() {
    let (v2_live, v3_remote) = build_v1_and_v2();
    let v3_artifact =
        BlockMap::generate(v3_remote.as_slice(), "file", ChunkerConfig::default()).expect("v3 map");

    // 1. Remote 404 on .blockmap fetches .blockmap once, falls back cleanly, and never scans or
    // persists fallback.blockmap / fallback.json for the local fallback file.
    let state_404 =
        MockServerState::new(v3_remote.clone(), None, ServerRangeMode::MultipartAndSingle);
    let url_404 = spawn_server(state_404.clone()).await;
    let temp_404 = tempfile::tempdir().expect("temp 404");
    let live_path_404 = temp_404.path().join("MyApp.AppImage");
    std::fs::write(&live_path_404, &v2_live).expect("write fallback");
    let cache_404 =
        PackageCache::with_appimage_fallback(temp_404.path().join("cache"), Some(live_path_404));
    let dl_404 =
        DifferentialDownloader::http(HeaderMap::new(), cache_404, TransferOptions::default())
            .expect("dl 404");
    let req_404 = make_request(
        &url_404,
        v3_remote.len() as u64,
        Some(v3_artifact.sha512.clone()),
    );
    let res_404 = dl_404
        .download(&req_404, &DummyListener)
        .await
        .expect("404 fallback");
    assert_eq!(res_404.summary.mode, DownloadMode::Full);
    assert_eq!(state_404.blockmap_requests.load(Ordering::SeqCst), 1);
    assert!(
        res_404
            .summary
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("404")),
        "expected 404 fallback reason, got {:?}",
        res_404.summary.fallback_reason
    );
    assert_eq!(std::fs::read(&res_404.path).expect("read"), v3_remote);
    assert!(!temp_404.path().join("cache/fallback.blockmap").exists());
    assert!(!temp_404.path().join("cache/fallback.json").exists());

    // 2. Stale 1.0.0 cache (disjoint bytes) + live 2.0.0 fallback (similar to 3.0.0):
    // passing current_version = Some("2.0.0") must use the live fallback and save wire bytes.
    let state_v3 = MockServerState::new(
        v3_remote.clone(),
        Some(v3_artifact.blockmap.to_gzip_bytes().expect("gz")),
        ServerRangeMode::MultipartAndSingle,
    );
    let url_v3 = spawn_server(state_v3.clone()).await;
    let temp_stale = tempfile::tempdir().expect("temp stale");
    let live_v2_path = temp_stale.path().join("MyApp.AppImage");
    std::fs::write(&live_v2_path, &v2_live).expect("write live v2");
    let stale_v1_path = temp_stale.path().join("stale_v1.AppImage");
    let disjoint_v1: Vec<u8> = (0..v2_live.len() as u32)
        .map(|i| ((i.wrapping_mul(131) ^ 0x5A) & 0xff) as u8)
        .collect();
    std::fs::write(&stale_v1_path, &disjoint_v1).expect("write stale v1");

    let cache_stale =
        PackageCache::with_appimage_fallback(temp_stale.path().join("cache"), Some(live_v2_path));
    cache_stale
        .seed_from_file(&stale_v1_path, "1.0.0")
        .expect("seed stale v1");
    let http_dl = HttpDownloader::builder().build().expect("http dl");
    let provider = StaticHttpProvider::new(http_dl, vec![url_v3.clone()]).expect("provider");
    let downloader = DifferentialDownloader::with_provider(Arc::new(provider), cache_stale.clone());
    let mut provider_req = ProviderDownloadRequest {
        current_version: Some("2.0.0".into()),
        version: "3.0.0".into(),
        artifact: ArtifactId::new(url_v3.join("app.pkg").expect("art").as_str()),
        blockmap: Some(ArtifactId::new(
            url_v3.join("app.pkg.blockmap").expect("bm").as_str(),
        )),
        expected_size: Some(v3_remote.len() as u64),
        verification: make_request(&url_v3, v3_remote.len() as u64, Some(v3_artifact.sha512))
            .verification,
        differential: true,
        full_download_threshold: 0.85,
        max_range_gap: None,
        overrides: TransferOverrides::default(),
    };
    provider_req.verification.announced_version = "3.0.0".into();
    let res = downloader
        .download_with_provider(&provider_req, &DummyListener)
        .await
        .expect("differential using live fallback");
    assert_eq!(res.summary.mode, DownloadMode::Differential);
    let sent = state_v3.bytes_sent.load(Ordering::SeqCst);
    assert!(
        sent < v3_remote.len() / 4,
        "expected <25% wire bytes, sent {sent}"
    );
    assert_eq!(std::fs::read(&res.path).expect("read"), v3_remote);
    assert!(temp_stale.path().join("cache/fallback.blockmap").is_file());
    assert!(temp_stale.path().join("cache/fallback.json").is_file());
    assert_eq!(cache_stale.state().expect("updated state").version, "3.0.0");
}
