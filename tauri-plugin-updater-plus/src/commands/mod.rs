#[cfg(feature = "http")]
use std::str::FromStr;
use std::sync::Arc;

#[cfg(feature = "http")]
use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::{Manager, ResourceId, Runtime, Webview};
use thiserror::Error;
use updater_plus::{
    DownloadEstimate, DownloadEvent, DownloadListener, DownloadSummary, Error, Update,
};

use crate::UpdaterPlusExt;

pub(crate) mod state;

use state::{
    DownloadedPackageResource, UpdateResource, parse_proxy_url, stage_isolated_package,
    validate_target_override, validate_timeout_ms,
};

#[derive(Debug, Error)]
pub(crate) enum CommandError {
    #[error(transparent)]
    Updater(#[from] Error),
    #[error("updater Tauri runtime error: {0}")]
    Tauri(#[from] tauri::Error),
}

impl Serialize for CommandError {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

type CommandResult<T> = std::result::Result<T, CommandError>;

/// Optional parameters passed to the `check` command.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckOptions {
    /// Additional request metadata/headers sent with manifest requests.
    pub headers: Option<Vec<(String, String)>>,
    /// Request timeout in milliseconds.
    pub timeout: Option<u64>,
    /// Optional HTTP proxy URL.
    pub proxy: Option<String>,
    /// Optional target override (e.g. `linux-x86_64`).
    pub target: Option<String>,
}

/// Optional parameters passed to `download` and `download_and_install`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadOptions {
    /// Additional request metadata/headers sent with blockmap and range requests.
    pub headers: Option<Vec<(String, String)>>,
    /// Request timeout in milliseconds.
    pub timeout: Option<u64>,
    /// Whether Windows installers should relaunch the app after completion.
    pub restart_after_install: Option<bool>,
}

/// Optional parameters passed to `install`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallOptions {
    /// Whether Windows installers should relaunch the app after completion.
    pub restart_after_install: Option<bool>,
}

/// Metadata returned to the frontend when an update is available.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateMetadata {
    rid: ResourceId,
    current_version: String,
    version: String,
    date: Option<String>,
    body: Option<String>,
    size: Option<u64>,
    raw_json: serde_json::Value,
}

/// Resource handle and transfer metrics returned by `download`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DownloadResult {
    rid: ResourceId,
    summary: DownloadSummary,
}

struct ChannelListener {
    channel: Channel<DownloadEvent>,
    resource: Arc<UpdateResource>,
}

impl DownloadListener for ChannelListener {
    fn on_event(&self, event: DownloadEvent) {
        if self.channel.send(event).is_ok() {
            return;
        }
        self.resource.cancel();
    }
}

#[tauri::command]
pub(crate) async fn check<R: Runtime>(
    webview: Webview<R>,
    options: Option<CheckOptions>,
) -> CommandResult<Option<UpdateMetadata>> {
    let mut builder = webview.updater_plus_builder()?;
    if let Some(opts) = options {
        if let Some(headers) = opts.headers {
            for (key, value) in headers {
                #[cfg(feature = "http")]
                {
                    builder = builder.header(&key, &value)?;
                }
                #[cfg(not(feature = "http"))]
                {
                    builder = builder.metadata(key, value);
                }
            }
        }
        if let Some(timeout_ms) = opts.timeout {
            builder = builder.timeout(validate_timeout_ms(timeout_ms)?);
        }
        if let Some(proxy) = opts.proxy {
            builder = builder.proxy(parse_proxy_url(&proxy)?);
        }
        if let Some(target) = opts.target {
            builder = builder.target(validate_target_override(&target)?);
        }
    }

    let updater = builder.build()?;
    let Some(update) = updater.check().await? else {
        return Ok(None);
    };

    let metadata = UpdateMetadata {
        current_version: update.current_version.clone(),
        version: update.version.clone(),
        date: update.date.clone(),
        body: update.body.clone(),
        size: update.size,
        raw_json: update.raw_json.clone(),
        rid: webview.resources_table().add(UpdateResource::new(update)),
    };
    Ok(Some(metadata))
}

impl DownloadOptions {
    pub(crate) fn apply_to(
        self,
        mut update: Update,
    ) -> updater_plus::Result<(Update, Option<bool>)> {
        if let Some(headers) = self.headers {
            for (key, value) in headers {
                #[cfg(feature = "http")]
                {
                    let name = HeaderName::from_str(&key).map_err(|error| {
                        Error::InvalidHeader(format!("invalid header name '{key}': {error}"))
                    })?;
                    let val = HeaderValue::from_str(&value).map_err(|error| {
                        Error::InvalidHeader(format!("invalid header value for '{key}': {error}"))
                    })?;
                    let val_str = val.to_str().map_err(|error| {
                        Error::InvalidHeader(format!(
                            "header value for '{key}' is not UTF-8: {error}"
                        ))
                    })?;
                    update = update.with_metadata_entry(name.as_str(), val_str);
                }
                #[cfg(not(feature = "http"))]
                {
                    update = update.with_metadata_entry(key, value);
                }
            }
        }
        if let Some(timeout_ms) = self.timeout {
            update = update.with_timeout(validate_timeout_ms(timeout_ms)?);
        }
        if let Some(restart) = self.restart_after_install {
            update = update.restart_after_install(restart);
        }
        Ok((update, self.restart_after_install))
    }
}

#[tauri::command]
pub(crate) async fn estimate<R: Runtime>(
    webview: Webview<R>,
    rid: ResourceId,
    options: Option<DownloadOptions>,
) -> CommandResult<DownloadEstimate> {
    let resource = webview.resources_table().get::<UpdateResource>(rid)?;
    resource.ensure_active()?;
    let base = resource.update().clone();
    let (update, _) = match options {
        Some(opts) => opts.apply_to(base)?,
        None => (base, None),
    };
    Ok(resource.run_cancellable(update.estimate()).await?)
}

#[tauri::command]
pub(crate) async fn download<R: Runtime>(
    webview: Webview<R>,
    rid: ResourceId,
    on_event: Channel<DownloadEvent>,
    options: Option<DownloadOptions>,
) -> CommandResult<DownloadResult> {
    let resource = webview.resources_table().get::<UpdateResource>(rid)?;
    resource.ensure_active()?;
    let base = resource.update().clone();
    let (update, restart_override) = match options {
        Some(opts) => opts.apply_to(base)?,
        None => (base, None),
    };
    let listener = ChannelListener {
        channel: on_event,
        resource: Arc::clone(&resource),
    };
    let downloaded = resource.run_cancellable(update.download(&listener)).await?;
    resource.ensure_active()?;

    let downloaded_path = downloaded.path;
    let (stage_dir, staged_path) =
        tokio::task::spawn_blocking(move || stage_isolated_package(&downloaded_path))
            .await
            .map_err(|err| Error::Io(std::io::Error::other(err.to_string())))??;
    resource.ensure_active()?;

    let pkg_rid = webview
        .resources_table()
        .add(DownloadedPackageResource::new(
            stage_dir,
            staged_path,
            restart_override,
        ));
    Ok(DownloadResult {
        rid: pkg_rid,
        summary: downloaded.summary,
    })
}

#[tauri::command]
pub(crate) async fn install<R: Runtime>(
    webview: Webview<R>,
    update_rid: ResourceId,
    package_rid: ResourceId,
    options: Option<InstallOptions>,
) -> CommandResult<()> {
    let update_resource = webview
        .resources_table()
        .get::<UpdateResource>(update_rid)?;
    update_resource.ensure_active()?;
    let mut update = update_resource.update().clone();

    let package = webview
        .resources_table()
        .get::<DownloadedPackageResource>(package_rid)?;
    let mut install_guard = package.begin_install()?;

    let restart_choice = options
        .and_then(|o| o.restart_after_install)
        .or(package.restart_after_install);
    if let Some(restart) = restart_choice {
        update = update.restart_after_install(restart);
    }
    let package_path = package.staged_path.clone();
    let keep_package = Arc::clone(&package);
    tokio::task::spawn_blocking(move || {
        let _keep_alive = keep_package;
        update.install_file(&package_path)
    })
    .await
    .map_err(|err| Error::Io(std::io::Error::other(err.to_string())))??;

    install_guard.mark_succeeded();
    let _ = webview.resources_table().close(package_rid);
    Ok(())
}

#[tauri::command]
pub(crate) async fn download_and_install<R: Runtime>(
    webview: Webview<R>,
    rid: ResourceId,
    on_event: Channel<DownloadEvent>,
    options: Option<DownloadOptions>,
) -> CommandResult<DownloadSummary> {
    let resource = webview.resources_table().get::<UpdateResource>(rid)?;
    resource.ensure_active()?;
    let base = resource.update().clone();
    let (update, _) = match options {
        Some(opts) => opts.apply_to(base)?,
        None => (base, None),
    };
    let listener = ChannelListener {
        channel: on_event,
        resource: Arc::clone(&resource),
    };
    Ok(resource
        .run_cancellable(update.download_and_install(&listener))
        .await?)
}
