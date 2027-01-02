use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tauri::Resource;
use tokio::sync::Notify;
use updater_plus::{Error, Update};
use url::Url;

pub(crate) struct UpdateResource {
    update: Update,
    cancelled: AtomicBool,
    cancel_notify: Notify,
}

impl UpdateResource {
    pub(crate) fn new(update: Update) -> Self {
        Self {
            update,
            cancelled: AtomicBool::new(false),
            cancel_notify: Notify::new(),
        }
    }

    pub(crate) fn update(&self) -> &Update {
        &self.update
    }

    pub(crate) fn cancel(&self) {
        if self.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        self.cancel_notify.notify_waiters();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) fn ensure_active(&self) -> updater_plus::Result<()> {
        if self.is_cancelled() {
            return Err(cancelled_error());
        }
        Ok(())
    }

    pub(crate) async fn run_cancellable<T, F>(&self, fut: F) -> updater_plus::Result<T>
    where
        F: Future<Output = updater_plus::Result<T>>,
    {
        let notified = self.cancel_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return Err(cancelled_error());
        }
        tokio::select! {
            biased;
            () = &mut notified => Err(cancelled_error()),
            result = fut => result,
        }
    }
}

impl Resource for UpdateResource {
    fn close(self: Arc<Self>) {
        self.cancel();
    }
}

pub(crate) struct DownloadedPackageResource {
    _stage_dir: tempfile::TempDir,
    pub(crate) staged_path: PathBuf,
    pub(crate) restart_after_install: Option<bool>,
    installing: AtomicBool,
}

impl DownloadedPackageResource {
    pub(crate) fn new(
        stage_dir: tempfile::TempDir,
        staged_path: PathBuf,
        restart_after_install: Option<bool>,
    ) -> Self {
        Self {
            _stage_dir: stage_dir,
            staged_path,
            restart_after_install,
            installing: AtomicBool::new(false),
        }
    }

    pub(crate) fn begin_install(self: &Arc<Self>) -> updater_plus::Result<InstallGuard> {
        if self
            .installing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Install(
                "update installation is already in progress".into(),
            ));
        }
        Ok(InstallGuard {
            resource: Arc::clone(self),
            committed: false,
        })
    }
}

impl Resource for DownloadedPackageResource {}

pub(crate) struct InstallGuard {
    resource: Arc<DownloadedPackageResource>,
    committed: bool,
}

impl InstallGuard {
    pub(crate) fn mark_succeeded(&mut self) {
        self.committed = true;
    }
}

impl Drop for InstallGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.resource.installing.store(false, Ordering::Release);
    }
}

pub(crate) fn stage_isolated_package(
    source_path: &Path,
) -> updater_plus::Result<(tempfile::TempDir, PathBuf)> {
    let parent = source_path.parent().ok_or_else(|| {
        Error::Install("cannot determine parent directory of downloaded package".into())
    })?;
    let stage_dir = tempfile::Builder::new()
        .prefix(".pending-install-dir-")
        .tempdir_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(stage_dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let ext = source_path
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty())
        .unwrap_or("pkg");
    let staged_path = stage_dir.path().join(format!("update.{ext}"));
    if std::fs::hard_link(source_path, &staged_path).is_err() {
        std::fs::copy(source_path, &staged_path)?;
    }
    Ok((stage_dir, staged_path))
}

pub(crate) fn validate_timeout_ms(timeout_ms: u64) -> updater_plus::Result<Duration> {
    if timeout_ms == 0 {
        return Err(Error::InvalidConfig(
            "updater timeout must be greater than 0 milliseconds".into(),
        ));
    }
    Ok(Duration::from_millis(timeout_ms))
}

pub(crate) fn parse_proxy_url(raw: &str) -> updater_plus::Result<Url> {
    let parsed = Url::parse(raw.trim())?;
    if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
        return Err(Error::InvalidConfig(format!(
            "unsupported updater proxy scheme '{}'",
            parsed.scheme()
        )));
    }
    Ok(parsed)
}

pub(crate) fn validate_target_override(raw: &str) -> updater_plus::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidConfig(
            "updater target override must not be empty".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn cancelled_error() -> Error {
    Error::DifferentialTransfer("update operation cancelled".into())
}
