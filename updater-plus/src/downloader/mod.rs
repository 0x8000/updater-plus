use std::sync::Arc;

use futures_util::StreamExt;
#[cfg(feature = "http")]
use http::HeaderMap;
#[cfg(feature = "http")]
use url::Url;

use crate::blockmap::BlockMap;
use crate::cache::PackageCache;
use crate::listener::{DownloadEstimate, DownloadEvent, DownloadListener};
#[cfg(feature = "http")]
use crate::provider::{ArtifactId, TransferOverrides};
use crate::provider::{ByteStream, DownloadSession, UpdateProvider};
use crate::session::{DownloadedPackage, FullSession};
use crate::verifier::VerifyPolicy;
use crate::{Error, Result};

mod plan;
mod range_loop;
mod request;
#[cfg(all(test, feature = "http"))]
mod tests;
mod transfer;

use plan::{
    DifferentialContext, PlanResolution, ResolvedDifferentialPlan, prepare_differential,
    resolve_differential_plan,
};
use range_loop::{FallbackDetail, RangeLoopOutcome, fetch_ranges_into_session};
#[cfg(feature = "http")]
pub use request::DownloadRequest;
pub use request::ProviderDownloadRequest;
pub use transfer::TransferOptions;

/// Transport-agnostic blockmap differential downloader with transparent full-download fallback.
pub struct DifferentialDownloader {
    provider: Arc<dyn UpdateProvider>,
    cache: PackageCache,
}

impl DifferentialDownloader {
    /// Constructs a downloader backed by any [`UpdateProvider`] (HTTP, gRPC, MQTT, custom) and `cache`.
    pub fn with_provider(provider: Arc<dyn UpdateProvider>, cache: PackageCache) -> Self {
        Self { provider, cache }
    }

    /// Constructs an HTTP downloader backed by `headers`, `cache`, and `options`.
    #[cfg(feature = "http")]
    pub fn http(headers: HeaderMap, cache: PackageCache, options: TransferOptions) -> Result<Self> {
        let downloader = crate::provider::http::HttpDownloader::builder()
            .default_headers(headers)
            .transfer_options(options)
            .build()?;
        let placeholder = Url::parse("http://localhost/")?;
        let provider =
            crate::provider::http::StaticHttpProvider::new(downloader, vec![placeholder])?;
        Ok(Self::with_provider(Arc::new(provider), cache))
    }

    /// Constructs an HTTP downloader backed by `headers`, `cache`, and `options`.
    ///
    /// Prefer [`Self::http`] or [`Self::with_provider`]; the `_client` parameter is ignored because
    /// [`crate::HttpDownloader`] owns its `reqwest::Client` to enforce manual redirect handling.
    #[cfg(feature = "http")]
    #[deprecated(
        since = "0.5.0",
        note = "use DifferentialDownloader::http or DifferentialDownloader::with_provider; the reqwest::Client argument is ignored"
    )]
    pub fn new(
        _client: reqwest::Client,
        headers: HeaderMap,
        cache: PackageCache,
        options: TransferOptions,
    ) -> Self {
        Self::http(headers, cache, options).expect("valid default HttpDownloader")
    }

    /// Downloads, reconstructs, verifies, and caches a package using the configured [`UpdateProvider`].
    ///
    /// Fails closed before issuing any network transfer if `request.verification` does not supply
    /// a valid SHA-512 checksum or minisign public key + signature pair.
    pub async fn download_with_provider<L: DownloadListener>(
        &self,
        request: &ProviderDownloadRequest,
        listener: &L,
    ) -> Result<DownloadedPackage> {
        VerifyPolicy::from_expectation(&request.verification)?;
        let cache_dir = self.cache.directory().to_path_buf();
        tokio::task::spawn_blocking(move || std::fs::create_dir_all(cache_dir))
            .await
            .map_err(|err| Error::Io(std::io::Error::other(err.to_string())))??;

        let session = self
            .provider
            .open_session(&request.artifact, &request.overrides)
            .await?;

        let (fallback_reason, remote_blockmap) = if request.differential {
            match prepare_differential(
                self.provider.as_ref(),
                &self.cache,
                request,
                session.as_ref(),
            )
            .await?
            {
                PlanResolution::Ready(ctx) => {
                    let remote_blockmap = Some(ctx.blockmap.clone());
                    match self
                        .execute_differential(session.as_ref(), *ctx, listener)
                        .await?
                    {
                        DifferentialOutcome::Completed(package) => return Ok(package),
                        DifferentialOutcome::Fallback(fallback) => {
                            tracing::info!(
                                reason = %fallback.reason,
                                "falling back to full package download"
                            );
                            let reason = Some(fallback.reason);
                            let trusted_blockmap = if fallback.invalidate_blockmap {
                                None
                            } else {
                                remote_blockmap
                            };
                            if let Some(byte_stream) = fallback.full_stream {
                                return self
                                    .finish_full_stream(
                                        request,
                                        FullStreamContext {
                                            byte_stream,
                                            remote_blockmap: trusted_blockmap,
                                            request_count: session.stats().requests.max(1),
                                            fallback_reason: reason,
                                        },
                                        listener,
                                    )
                                    .await;
                            }
                            (reason, trusted_blockmap)
                        }
                    }
                }
                PlanResolution::Fallback { reason, blockmap } => {
                    tracing::info!(reason = %reason, "skipping differential download");
                    (Some(reason), blockmap)
                }
            }
        } else {
            (Some("differential updates disabled".into()), None)
        };

        let byte_stream = session.fetch_full().await?;
        self.finish_full_stream(
            request,
            FullStreamContext {
                byte_stream,
                remote_blockmap,
                request_count: session.stats().requests.max(1),
                fallback_reason,
            },
            listener,
        )
        .await
    }

    /// Estimates download bytes before transferring any package data.
    ///
    /// Fetches at most the remote `.blockmap` metadata and compares it against the local base
    /// package without staging files on disk or downloading package bytes.
    pub async fn estimate_with_provider(
        &self,
        request: &ProviderDownloadRequest,
    ) -> Result<DownloadEstimate> {
        if !request.differential {
            return Ok(DownloadEstimate::full(
                request.expected_size,
                Some("differential updates disabled".into()),
            ));
        }

        let session = self
            .provider
            .open_session(&request.artifact, &request.overrides)
            .await?;

        match resolve_differential_plan(
            self.provider.as_ref(),
            &self.cache,
            request,
            session.as_ref(),
        )
        .await?
        {
            ResolvedDifferentialPlan::Differential { plan, .. } => {
                Ok(DownloadEstimate::from_plan(&plan))
            }
            ResolvedDifferentialPlan::Fallback { reason, blockmap } => {
                let total_bytes = blockmap
                    .as_ref()
                    .map(BlockMap::total_size)
                    .or(request.expected_size);
                Ok(DownloadEstimate::full(total_bytes, Some(reason)))
            }
        }
    }

    /// Convenience method estimating transfer bytes for an HTTP [`DownloadRequest`].
    #[cfg(feature = "http")]
    pub async fn estimate(&self, request: &DownloadRequest) -> Result<DownloadEstimate> {
        let provider_req = Self::provider_request_from_http(request);
        self.estimate_with_provider(&provider_req).await
    }

    /// Convenience method accepting an HTTP [`DownloadRequest`].
    #[cfg(feature = "http")]
    pub async fn download<L: DownloadListener>(
        &self,
        request: &DownloadRequest,
        listener: &L,
    ) -> Result<DownloadedPackage> {
        let provider_req = Self::provider_request_from_http(request);
        self.download_with_provider(&provider_req, listener).await
    }

    #[cfg(feature = "http")]
    fn provider_request_from_http(request: &DownloadRequest) -> ProviderDownloadRequest {
        ProviderDownloadRequest {
            current_version: None,
            version: request.version.clone(),
            artifact: ArtifactId::new(request.artifact_url.as_str()),
            blockmap: Some(ArtifactId::new(request.blockmap_url.as_str())),
            expected_size: request.expected_size,
            verification: request.verification.clone(),
            differential: request.differential,
            full_download_threshold: request.full_download_threshold,
            max_range_gap: None,
            overrides: TransferOverrides::default(),
        }
    }

    async fn execute_differential<L: DownloadListener>(
        &self,
        session: &dyn DownloadSession,
        ctx: DifferentialContext,
        listener: &L,
    ) -> Result<DifferentialOutcome> {
        listener.on_event(DownloadEvent::Started {
            content_length: Some(ctx.expected_download),
            total_size: Some(ctx.total_size),
            differential: true,
            reused_bytes: ctx.reused_bytes,
        });

        let diff_session = match fetch_ranges_into_session(
            session,
            &ctx.missing_ranges,
            ctx.diff_session,
            listener,
        )
        .await?
        {
            RangeLoopOutcome::Completed(session) => *session,
            RangeLoopOutcome::Fallback(detail) => {
                return Ok(DifferentialOutcome::Fallback(detail));
            }
        };

        let requests = session.stats().requests;
        let finished =
            tokio::task::spawn_blocking(move || diff_session.finish_with_stats(requests)).await;

        match finished {
            Ok(Ok(package)) => {
                listener.on_event(DownloadEvent::Finished {
                    summary: package.summary.clone(),
                });
                Ok(DifferentialOutcome::Completed(package))
            }
            Ok(Err(error)) => Ok(DifferentialOutcome::Fallback(
                FallbackDetail::invalidating_blockmap(format!(
                    "reconstructed package verification failed: {error}"
                )),
            )),
            Err(error) => Ok(DifferentialOutcome::Fallback(
                FallbackDetail::invalidating_blockmap(format!(
                    "differential verify task failed: {error}"
                )),
            )),
        }
    }

    async fn finish_full_stream<L: DownloadListener>(
        &self,
        request: &ProviderDownloadRequest,
        mut ctx: FullStreamContext,
        listener: &L,
    ) -> Result<DownloadedPackage> {
        let content_length = ctx.byte_stream.content_length.or(request.expected_size);
        listener.on_event(DownloadEvent::Started {
            content_length,
            total_size: content_length,
            differential: false,
            reused_bytes: 0,
        });

        let cache = self.cache.clone();
        let version = request.version.clone();
        let verification = request.verification.clone();
        let mut full_session = tokio::task::spawn_blocking(move || {
            FullSession::open_with_expectation(cache, version, verification)
        })
        .await
        .map_err(|err| Error::Io(std::io::Error::other(err.to_string())))??;

        while let Some(chunk) = ctx.byte_stream.stream.next().await {
            let chunk = chunk?;
            let chunk_len = chunk.len();
            full_session = tokio::task::spawn_blocking(move || -> Result<FullSession> {
                full_session.write_chunk(&chunk)?;
                Ok(full_session)
            })
            .await
            .map_err(|err| Error::Io(std::io::Error::other(err.to_string())))??;
            listener.on_event(DownloadEvent::Progress {
                chunk_length: chunk_len,
            });
        }

        let package = tokio::task::spawn_blocking(move || {
            full_session.finish_with_stats(
                ctx.remote_blockmap.as_ref(),
                ctx.request_count,
                ctx.fallback_reason,
            )
        })
        .await
        .map_err(|err| Error::Io(std::io::Error::other(err.to_string())))??;

        listener.on_event(DownloadEvent::Finished {
            summary: package.summary.clone(),
        });
        Ok(package)
    }
}

struct FullStreamContext {
    byte_stream: ByteStream,
    remote_blockmap: Option<BlockMap>,
    request_count: usize,
    fallback_reason: Option<String>,
}

enum DifferentialOutcome {
    Completed(DownloadedPackage),
    Fallback(FallbackDetail),
}
