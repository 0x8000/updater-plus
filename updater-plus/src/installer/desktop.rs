use std::path::Path;

use super::{InstallContext, UpdateInstaller};
use crate::Result;

/// OS-native desktop installer dispatching to Linux (AppImage/deb/rpm), macOS (`.app`), or Windows (`.exe`/`.msi`).
///
/// # Platform notes
///
/// - **macOS**: In-place `.app` bundle replacement and elevated AppleScript swaps are incompatible
///   with the macOS App Sandbox (including Mac App Store builds and sandboxed Developer ID apps).
///   Sandboxed macOS applications should rely on the App Store or inject a custom
///   [`UpdateInstaller`] (such as a Sparkle/XPC updater). Non-sandboxed macOS apps should relaunch
///   promptly after installation completes.
#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopInstaller;

impl DesktopInstaller {
    /// Creates a desktop OS installer handle.
    pub fn new() -> Self {
        Self
    }
}

impl UpdateInstaller for DesktopInstaller {
    fn install(&self, package_path: &Path, context: &InstallContext) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            super::linux::LinuxInstaller::install(package_path, context)
        }
        #[cfg(target_os = "macos")]
        {
            super::macos::MacosInstaller::install(package_path, context)
        }
        #[cfg(target_os = "windows")]
        {
            super::windows::WindowsInstaller::install(package_path, context)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            super::UnsupportedInstaller.install(package_path, context)
        }
    }
}
