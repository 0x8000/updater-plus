use std::sync::atomic::Ordering;

use axum::http::HeaderMap;

use super::super::{DifferentialDownloader, TransferOptions};
use super::{
    MockServerState, ServerRangeMode, build_v1_and_v2, make_request, seeded_cache, spawn_server,
};
use crate::blockmap::BlockMap;
use crate::chunker::ChunkerConfig;
use crate::listener::{DownloadMode, DummyListener};

#[tokio::test]
async fn retries_transient_single_and_multi_range_errors_without_retrying_non_retryable_status() {
    let (v1, v2) = build_v1_and_v2();
    let v2_artifact =
        BlockMap::generate(v2.as_slice(), "file", ChunkerConfig::default()).expect("v2 map");
    let gz_map = v2_artifact.blockmap.to_gzip_bytes().expect("gz");

    // 1. Single-range mode: 2nd range request fails once with 503, retries in place, and preserves DiffSession.
    let single_state = MockServerState::new(
        v2.clone(),
        Some(gz_map.clone()),
        ServerRangeMode::TransientRange503OnSecond,
    );
    let single_url = spawn_server(single_state.clone()).await;
    let temp1 = tempfile::tempdir().expect("temp dir");
    let dl1 = DifferentialDownloader::http(
        HeaderMap::new(),
        seeded_cache(&temp1, &v1),
        TransferOptions {
            use_multiple_range_request: Some(false),
            max_concurrent_ranges: 1,
            ..TransferOptions::default()
        },
    )
    .expect("downloader");
    let req1 = make_request(
        &single_url,
        v2.len() as u64,
        Some(v2_artifact.sha512.clone()),
    );
    let res1 = dl1
        .download(&req1, &DummyListener)
        .await
        .expect("transient 503 on second single-range request must recover");
    assert_eq!(res1.summary.mode, DownloadMode::Differential);
    assert!(res1.summary.fallback_reason.is_none());
    assert!(res1.summary.reused_bytes > 0);
    assert!(single_state.bytes_sent.load(Ordering::SeqCst) < v2.len() / 2);
    assert_eq!(std::fs::read(&res1.path).expect("read"), v2);
    {
        let received = single_state.received_ranges.lock().expect("lock");
        assert!(received.len() >= 3, "unexpected requests: {received:?}");
        assert!(received[0].as_deref().is_some_and(|h| !h.contains(',')));
        assert!(received[1].as_deref().is_some_and(|h| !h.contains(',')));
        assert_ne!(received[0], received[1]);
        assert_eq!(received[1], received[2]);
    }

    // 2. Multi-range mode: transient 503 on first multipart batch retries and completes differentially.
    let multi_state = MockServerState::new(
        v2.clone(),
        Some(gz_map.clone()),
        ServerRangeMode::TransientRange503OnFirst,
    );
    let multi_url = spawn_server(multi_state.clone()).await;
    let temp_multi = tempfile::tempdir().expect("temp dir");
    let dl_multi = DifferentialDownloader::http(
        HeaderMap::new(),
        seeded_cache(&temp_multi, &v1),
        TransferOptions {
            use_multiple_range_request: Some(true),
            ..TransferOptions::default()
        },
    )
    .expect("downloader");
    let req_multi = make_request(
        &multi_url,
        v2.len() as u64,
        Some(v2_artifact.sha512.clone()),
    );
    let res_multi = dl_multi
        .download(&req_multi, &DummyListener)
        .await
        .expect("transient 503 on multipart batch must recover");
    assert_eq!(res_multi.summary.mode, DownloadMode::Differential);
    assert!(res_multi.summary.fallback_reason.is_none());
    assert_eq!(std::fs::read(&res_multi.path).expect("read"), v2);
    {
        let received = multi_state.received_ranges.lock().expect("lock");
        assert_eq!(
            received.len(),
            2,
            "expected 1 failed batch + 1 retry: {received:?}"
        );
        assert!(received[0].as_deref().is_some_and(|h| h.contains(',')));
        assert_eq!(received[0], received[1]);
    }

    // 3. Persistent 503 exhausts retries (1 initial + 3 retries = 4 identical range attempts) then falls back.
    let persistent_state = MockServerState::new(
        v2.clone(),
        Some(gz_map.clone()),
        ServerRangeMode::PersistentRange503,
    );
    let persistent_url = spawn_server(persistent_state.clone()).await;
    let temp2 = tempfile::tempdir().expect("temp dir");
    let dl2 = DifferentialDownloader::http(
        HeaderMap::new(),
        seeded_cache(&temp2, &v1),
        TransferOptions {
            use_multiple_range_request: Some(false),
            max_concurrent_ranges: 1,
            ..TransferOptions::default()
        },
    )
    .expect("downloader");
    let req2 = make_request(
        &persistent_url,
        v2.len() as u64,
        Some(v2_artifact.sha512.clone()),
    );
    let res2 = dl2
        .download(&req2, &DummyListener)
        .await
        .expect("exhausted range retries must fall back to full download");
    assert_eq!(res2.summary.mode, DownloadMode::Full);
    assert!(
        res2.summary
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("503")),
        "unexpected fallback reason: {:?}",
        res2.summary.fallback_reason
    );
    {
        let received = persistent_state.received_ranges.lock().expect("lock");
        assert_eq!(
            received.len(),
            5,
            "expected 1 initial + 3 retries + 1 un-ranged full fallback: {received:?}"
        );
        assert!(received[0].as_deref().is_some_and(|h| !h.contains(',')));
        assert!(received[..4].iter().all(|hdr| hdr == &received[0]));
        assert!(received[4].is_none());
    }
    assert_eq!(std::fs::read(&res2.path).expect("read"), v2);

    // 4. Non-retryable HTTP 500 on range must fall back immediately without retrying 3 times.
    let err500_state = MockServerState::new(
        v2.clone(),
        Some(gz_map),
        ServerRangeMode::RangeError500FullOk,
    );
    let err500_url = spawn_server(err500_state.clone()).await;
    let temp3 = tempfile::tempdir().expect("temp dir");
    let dl3 = DifferentialDownloader::http(
        HeaderMap::new(),
        seeded_cache(&temp3, &v1),
        TransferOptions {
            use_multiple_range_request: Some(false),
            max_concurrent_ranges: 1,
            ..TransferOptions::default()
        },
    )
    .expect("downloader");
    let req3 = make_request(&err500_url, v2.len() as u64, Some(v2_artifact.sha512));
    let res3 = dl3
        .download(&req3, &DummyListener)
        .await
        .expect("non-retryable 500 on range falls back to full download");
    assert_eq!(res3.summary.mode, DownloadMode::Full);
    {
        let received = err500_state.received_ranges.lock().expect("lock");
        assert_eq!(
            received.len(),
            2,
            "non-retryable 500 must NOT retry: expected 1 range + 1 full fallback, got {received:?}"
        );
        assert!(received[0].is_some());
        assert!(received[1].is_none());
    }
    assert_eq!(std::fs::read(&res3.path).expect("read"), v2);
}
