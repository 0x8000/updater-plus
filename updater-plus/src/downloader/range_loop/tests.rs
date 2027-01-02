use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use url::Url;

use super::{
    MAX_MULTIPART_BATCH_BYTES, MAX_SINGLE_RANGE_BYTES, split_multipart_batches,
    split_oversized_ranges, verify_parts_cover_requested,
};
use crate::blockmap::BlockMap;
use crate::cache::PackageCache;
use crate::chunker::ChunkerConfig;
use crate::downloader::{DifferentialDownloader, ProviderDownloadRequest};
use crate::listener::{DownloadMode, DummyListener};
use crate::planner::{ByteRange, DownloadPlan, PlanOptions};
use crate::provider::{
    ArtifactId, BoxFuture, ByteStream, DownloadSession, RangeCapability, RangeFetchResult,
    RangePart, ResolveContext, ResolvedRelease, TransferCapabilities, TransferOverrides,
    TransferStats, UpdateProvider,
};
use crate::updater::TargetResolver;
use crate::verifier::VerifyExpectation;
use crate::{Error, Result};

#[test]
fn splits_oversized_ranges_and_multipart_batches_within_memory_budgets() {
    let small = ByteRange::new(100, 299).expect("small");
    let huge = ByteRange::new(1_000, 1_000 + MAX_SINGLE_RANGE_BYTES * 2 + 123).expect("huge");
    let split = split_oversized_ranges(&[small, huge], MAX_SINGLE_RANGE_BYTES);
    assert_eq!(split.len(), 4);
    assert_eq!(split[0], small);
    assert_eq!(split[1].len(), MAX_SINGLE_RANGE_BYTES);
    assert_eq!(split[2].len(), MAX_SINGLE_RANGE_BYTES);
    assert_eq!(split[3].len(), 124);
    assert_eq!(split[1].end + 1, split[2].start);
    assert_eq!(split[2].end + 1, split[3].start);
    assert_eq!(split[3].end, huge.end);

    let three_3mib = [
        ByteRange::from_offset_len(0, 3 * 1024 * 1024).expect("r1"),
        ByteRange::from_offset_len(4_000_000, 3 * 1024 * 1024).expect("r2"),
        ByteRange::from_offset_len(8_000_000, 3 * 1024 * 1024).expect("r3"),
    ];
    let batches = split_multipart_batches(&three_3mib, 128, MAX_MULTIPART_BATCH_BYTES);
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].len(), 2);
    assert_eq!(batches[1].len(), 1);
}

#[test]
fn verify_parts_cover_requested_rejects_omitted_or_mismatched_range_parts() {
    let req = [
        ByteRange::new(0, 3).expect("r0"),
        ByteRange::new(10, 13).expect("r1"),
    ];
    verify_parts_cover_requested(
        &req,
        &[
            RangePart {
                start: 0,
                end: 3,
                data: Bytes::from_static(b"abcd"),
            },
            RangePart {
                start: 10,
                end: 13,
                data: Bytes::from_static(b"efgh"),
            },
        ],
    )
    .expect("complete parts must pass");

    // Partial coverage (second range omitted) must fail immediately.
    let omitted = verify_parts_cover_requested(
        &req,
        &[RangePart {
            start: 0,
            end: 3,
            data: Bytes::from_static(b"abcd"),
        }],
    )
    .expect_err("missing second range must fail");
    assert!(matches!(
        omitted,
        Error::DifferentialTransfer(ref msg) if msg.contains("omitted 4")
    ));

    // Data length disagreeing with `start..=end` span must fail.
    let len_mismatch = verify_parts_cover_requested(
        &[ByteRange::new(0, 3).expect("r0")],
        &[RangePart {
            start: 0,
            end: 3,
            data: Bytes::from_static(b"short"),
        }],
    )
    .expect_err("mismatched data length must fail");
    assert!(matches!(
        len_mismatch,
        Error::DifferentialTransfer(ref msg) if msg.contains("disagrees")
    ));
}

#[tokio::test]
async fn custom_provider_returning_incomplete_range_parts_falls_back_cleanly_to_full_stream() {
    #[derive(Debug)]
    struct TruncatedRangeProvider {
        v2: Vec<u8>,
        blockmap: Vec<u8>,
        full_calls: Arc<AtomicUsize>,
    }

    struct TruncatedSession {
        v2: Vec<u8>,
        full_calls: Arc<AtomicUsize>,
    }

    impl DownloadSession for TruncatedSession {
        fn capabilities(&self) -> TransferCapabilities {
            TransferCapabilities {
                range: RangeCapability::MultiRange {
                    max_ranges_per_call: 16,
                    max_concurrency: 2,
                },
                suggested_max_range_gap: 0,
            }
        }

        fn fetch_full(&self) -> BoxFuture<'static, Result<ByteStream>> {
            self.full_calls.fetch_add(1, Ordering::SeqCst);
            let bytes = Bytes::from(self.v2.clone());
            let len = bytes.len() as u64;
            Box::pin(async move {
                Ok(ByteStream {
                    content_length: Some(len),
                    stream: Box::pin(futures_util::stream::once(async move { Ok(bytes) })),
                })
            })
        }

        fn fetch_ranges(
            &self,
            ranges: Vec<ByteRange>,
        ) -> BoxFuture<'static, Result<RangeFetchResult>> {
            // Deliberately drop the second requested range to simulate a buggy/truncated transport.
            let first = ranges[0];
            let slice = Bytes::copy_from_slice(&self.v2[first.start as usize..=first.end as usize]);
            Box::pin(async move {
                Ok(RangeFetchResult::Parts(vec![RangePart {
                    start: first.start,
                    end: first.end,
                    data: slice,
                }]))
            })
        }

        fn stats(&self) -> TransferStats {
            TransferStats { requests: 2 }
        }
    }

    impl UpdateProvider for TruncatedRangeProvider {
        fn resolve_release<'a>(
            &'a self,
            _ctx: &'a ResolveContext,
        ) -> BoxFuture<'a, Result<Option<ResolvedRelease>>> {
            Box::pin(async { Ok(None) })
        }

        fn fetch_blockmap<'a>(
            &'a self,
            _id: &'a ArtifactId,
            _max_bytes: usize,
            _overrides: &'a TransferOverrides,
        ) -> BoxFuture<'a, Result<Bytes>> {
            let bytes = Bytes::from(self.blockmap.clone());
            Box::pin(async move { Ok(bytes) })
        }

        fn open_session<'a>(
            &'a self,
            _id: &'a ArtifactId,
            _overrides: &'a TransferOverrides,
        ) -> BoxFuture<'a, Result<Box<dyn DownloadSession>>> {
            let session = TruncatedSession {
                v2: self.v2.clone(),
                full_calls: Arc::clone(&self.full_calls),
            };
            Box::pin(async move { Ok(Box::new(session) as Box<dyn DownloadSession>) })
        }
    }

    let mut lcg = 0xCAFE_1234u64;
    let v1: Vec<u8> = (0..320_000)
        .map(|_| {
            lcg = lcg.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (lcg >> 56) as u8
        })
        .collect();
    let mut v2 = v1.clone();
    v2[40_000..41_024].fill(0xAA);
    v2[220_000..221_024].fill(0xBB);
    let v2_art = BlockMap::generate(v2.as_slice(), "file", ChunkerConfig::default()).expect("map");

    let temp = tempfile::tempdir().expect("temp dir");
    let v1_path = temp.path().join("v1.pkg");
    std::fs::write(&v1_path, &v1).expect("write v1");
    let cache = PackageCache::with_appimage_fallback(temp.path().join("cache"), None);
    cache.seed_from_file(&v1_path, "0.1.0").expect("seed");

    let full_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(TruncatedRangeProvider {
        v2: v2.clone(),
        blockmap: v2_art.blockmap.to_gzip_bytes().expect("gz"),
        full_calls: Arc::clone(&full_calls),
    });
    let downloader = DifferentialDownloader::with_provider(provider, cache);
    let req = ProviderDownloadRequest {
        current_version: Some("0.1.0".into()),
        version: "0.2.0".into(),
        artifact: ArtifactId::new("pkg:v2"),
        blockmap: Some(ArtifactId::new("pkg:v2.blockmap")),
        expected_size: Some(v2.len() as u64),
        verification: VerifyExpectation {
            sha512: Some(v2_art.sha512),
            announced_version: "0.2.0".into(),
            ..Default::default()
        },
        differential: true,
        full_download_threshold: 0.85,
        max_range_gap: None,
        overrides: TransferOverrides::default(),
    };

    let res = downloader
        .download_with_provider(&req, &DummyListener)
        .await
        .expect("must fall back cleanly to full download");
    assert_eq!(res.summary.mode, DownloadMode::Full);
    assert_eq!(full_calls.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(&res.path).expect("read"), v2);
}

#[test]
fn target_resolver_and_plan_nan_and_http_scheme_guards_hold() {
    // Outermost `.app` resolution handles standard binaries, nested MacOS helpers, and Helper.app.
    assert_eq!(
        TargetResolver::resolve_macos_app_bundle(Path::new(
            "/Applications/FastNet.app/Contents/MacOS/FastNet"
        )),
        Some(Path::new("/Applications/FastNet.app").to_path_buf())
    );
    assert_eq!(
        TargetResolver::resolve_macos_app_bundle(Path::new(
            "/Applications/FastNet.app/Contents/MacOS/helpers/updater"
        )),
        Some(Path::new("/Applications/FastNet.app").to_path_buf())
    );
    assert_eq!(
        TargetResolver::resolve_macos_app_bundle(Path::new(
            "/Applications/FastNet.app/Contents/Frameworks/FastNet Helper.app/Contents/MacOS/FastNet Helper"
        )),
        Some(Path::new("/Applications/FastNet.app").to_path_buf())
    );
    assert_eq!(
        TargetResolver::resolve_macos_app_bundle(Path::new("/usr/local/bin/fastnet")),
        None
    );

    // Endpoint template escapes slashes, query, and fragment characters in target overrides.
    let endpoint = Url::parse("http://localhost/releases/{{target}}/latest.json").expect("url");
    let escaped = TargetResolver::expand_endpoint_with_parts(
        &endpoint,
        "linux/../../admin?x=1#f",
        "x86_64",
        "deb",
        "1.0.0",
    )
    .expect("expand");
    assert_eq!(
        escaped.path(),
        "/releases/linux%2F..%2F..%2Fadmin%3Fx=1%23f/latest.json"
    );
    assert_eq!(escaped.query(), None);
    assert!(
        TargetResolver::expand_endpoint_with_parts(&endpoint, "..", "x86_64", "", "1.0.0").is_err()
    );

    // NaN threshold fails closed to full download.
    let map = BlockMap::generate(b"abcdef".as_slice(), "file", ChunkerConfig::default())
        .expect("map")
        .blockmap;
    let plan = DownloadPlan::build(&map, &map, PlanOptions::default()).expect("plan");
    assert!(plan.should_fallback_to_full(f64::NAN));

    #[cfg(feature = "http")]
    {
        use crate::provider::http::redirect::ensure_http_scheme;
        assert!(ensure_http_scheme(&Url::parse("http://localhost/a").unwrap(), false).is_ok());
        assert!(ensure_http_scheme(&Url::parse("data:text/plain,hi").unwrap(), false).is_err());
        assert!(ensure_http_scheme(&Url::parse("data:text/plain,hi").unwrap(), true).is_err());
    }
}
