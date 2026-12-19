use std::sync::atomic::Ordering;

use axum::http::HeaderMap;

use super::super::{DifferentialDownloader, TransferOptions};
use super::{
    MockServerState, ServerRangeMode, build_v1_and_v2, make_request, seeded_cache, spawn_server,
};
use crate::Error;
use crate::blockmap::BlockMap;
use crate::cache::PackageCache;
use crate::chunker::ChunkerConfig;
use crate::listener::{DownloadMode, DummyListener};

#[tokio::test]
async fn estimate_matches_differential_download_without_fetching_artifact_bytes() {
    let (v1, v2) = build_v1_and_v2();
    let v2_artifact =
        BlockMap::generate(v2.as_slice(), "file", ChunkerConfig::default()).expect("v2 map");
    let state = MockServerState::new(
        v2.clone(),
        Some(v2_artifact.blockmap.to_gzip_bytes().expect("gz")),
        ServerRangeMode::MultipartAndSingle,
    );
    let base_url = spawn_server(state.clone()).await;

    let temp = tempfile::tempdir().expect("temp dir");
    let cache = seeded_cache(&temp, &v1);
    let downloader =
        DifferentialDownloader::http(HeaderMap::new(), cache, TransferOptions::default())
            .expect("downloader");
    let request = make_request(&base_url, v2.len() as u64, Some(v2_artifact.sha512));

    let estimate = downloader.estimate(&request).await.expect("estimate");
    assert_eq!(estimate.mode, DownloadMode::Differential);
    assert_eq!(estimate.total_bytes, Some(v2.len() as u64));
    assert!(
        estimate
            .download_bytes
            .is_some_and(|n| n > 0 && n < (v2.len() as u64) / 3)
    );
    assert!(estimate.saved_percent > 75.0);
    assert!(estimate.range_count >= 1);
    assert!(estimate.fallback_reason.is_none());
    assert_eq!(state.blockmap_requests.load(Ordering::SeqCst), 1);
    assert_eq!(state.requests.load(Ordering::SeqCst), 0);
    assert_eq!(state.bytes_sent.load(Ordering::SeqCst), 0);

    let actual = downloader
        .download(&request, &DummyListener)
        .await
        .expect("actual download");
    assert_eq!(estimate.mode, actual.summary.mode);
    assert_eq!(estimate.total_bytes, Some(actual.summary.total_bytes));
    assert_eq!(
        estimate.download_bytes,
        Some(actual.summary.downloaded_bytes)
    );
    assert_eq!(estimate.reused_bytes, actual.summary.reused_bytes);
}

#[tokio::test]
async fn estimate_reports_full_fallback_without_base_or_when_disabled() {
    let (_v1, v2) = build_v1_and_v2();
    let v2_artifact =
        BlockMap::generate(v2.as_slice(), "file", ChunkerConfig::default()).expect("v2 map");
    let state = MockServerState::new(
        v2.clone(),
        Some(v2_artifact.blockmap.to_gzip_bytes().expect("gz")),
        ServerRangeMode::MultipartAndSingle,
    );
    let base_url = spawn_server(state.clone()).await;

    let empty_temp = tempfile::tempdir().expect("temp dir");
    let empty_cache = PackageCache::with_appimage_fallback(empty_temp.path().to_path_buf(), None);
    let downloader =
        DifferentialDownloader::http(HeaderMap::new(), empty_cache, TransferOptions::default())
            .expect("downloader");

    let mut request = make_request(&base_url, v2.len() as u64, Some(v2_artifact.sha512));
    let no_base = downloader
        .estimate(&request)
        .await
        .expect("no base estimate");
    assert_eq!(no_base.mode, DownloadMode::Full);
    assert_eq!(no_base.total_bytes, Some(v2.len() as u64));
    assert_eq!(no_base.download_bytes, Some(v2.len() as u64));
    assert_eq!(no_base.reused_bytes, 0);
    assert_eq!(no_base.range_count, 0);
    assert!(
        no_base
            .fallback_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("base"))
    );
    assert_eq!(state.blockmap_requests.load(Ordering::SeqCst), 0);
    assert_eq!(state.requests.load(Ordering::SeqCst), 0);

    request.expected_size = None;
    let unknown_size = downloader
        .estimate(&request)
        .await
        .expect("unknown size estimate");
    assert_eq!(unknown_size.mode, DownloadMode::Full);
    assert_eq!(unknown_size.total_bytes, None);
    assert_eq!(unknown_size.download_bytes, None);

    request.expected_size = Some(v2.len() as u64);
    request.differential = false;
    let disabled = downloader
        .estimate(&request)
        .await
        .expect("disabled estimate");
    assert_eq!(disabled.mode, DownloadMode::Full);
    assert_eq!(disabled.download_bytes, Some(v2.len() as u64));
    assert_eq!(
        disabled.fallback_reason.as_deref(),
        Some("differential updates disabled")
    );
    assert_eq!(state.blockmap_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn estimate_falls_back_on_threshold_or_missing_blockmap_and_propagates_unauthorized() {
    let (v1, v2) = build_v1_and_v2();
    let v2_artifact =
        BlockMap::generate(v2.as_slice(), "file", ChunkerConfig::default()).expect("v2 map");

    // Threshold exceeded: still learns exact total_size from remote blockmap even when expected_size is None.
    let threshold_state = MockServerState::new(
        v2.clone(),
        Some(v2_artifact.blockmap.to_gzip_bytes().expect("gz")),
        ServerRangeMode::MultipartAndSingle,
    );
    let threshold_url = spawn_server(threshold_state.clone()).await;
    let temp = tempfile::tempdir().expect("temp dir");
    let cache = seeded_cache(&temp, &v1);
    let downloader =
        DifferentialDownloader::http(HeaderMap::new(), cache, TransferOptions::default())
            .expect("downloader");
    let mut request = make_request(
        &threshold_url,
        v2.len() as u64,
        Some(v2_artifact.sha512.clone()),
    );
    request.expected_size = None;
    request.full_download_threshold = 0.001;

    let over_threshold = downloader
        .estimate(&request)
        .await
        .expect("threshold fallback");
    assert_eq!(over_threshold.mode, DownloadMode::Full);
    assert_eq!(over_threshold.total_bytes, Some(v2.len() as u64));
    assert_eq!(over_threshold.download_bytes, Some(v2.len() as u64));
    assert!(
        over_threshold
            .fallback_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("delta requires"))
    );
    assert_eq!(threshold_state.requests.load(Ordering::SeqCst), 0);

    // 403 on blockmap degrades gracefully to full download estimate.
    let forbidden_state = MockServerState::new(
        v2.clone(),
        Some(v2_artifact.blockmap.to_gzip_bytes().expect("gz")),
        ServerRangeMode::BlockmapForbidden,
    );
    let forbidden_url = spawn_server(forbidden_state).await;
    let temp2 = tempfile::tempdir().expect("temp dir");
    let cache2 = seeded_cache(&temp2, &v1);
    let dl2 = DifferentialDownloader::http(HeaderMap::new(), cache2, TransferOptions::default())
        .expect("downloader");
    let req2 = make_request(
        &forbidden_url,
        v2.len() as u64,
        Some(v2_artifact.sha512.clone()),
    );
    let forbidden_est = dl2.estimate(&req2).await.expect("403 blockmap fallback");
    assert_eq!(forbidden_est.mode, DownloadMode::Full);
    assert_eq!(forbidden_est.download_bytes, Some(v2.len() as u64));

    // 401 Unauthorized on blockmap fails closed instead of silently reporting full fallback.
    let unauth_state = MockServerState::new(
        v2.clone(),
        Some(v2_artifact.blockmap.to_gzip_bytes().expect("gz")),
        ServerRangeMode::BlockmapUnauthorized,
    );
    let unauth_url = spawn_server(unauth_state).await;
    let temp3 = tempfile::tempdir().expect("temp dir");
    let cache3 = seeded_cache(&temp3, &v1);
    let dl3 = DifferentialDownloader::http(HeaderMap::new(), cache3, TransferOptions::default())
        .expect("downloader");
    let req3 = make_request(&unauth_url, v2.len() as u64, Some(v2_artifact.sha512));
    let err = dl3.estimate(&req3).await.expect_err("401 must propagate");
    assert!(
        matches!(err, Error::HttpStatus { status: 401, .. }),
        "unexpected err: {err:?}"
    );
}
