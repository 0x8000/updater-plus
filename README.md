# updater-plus

[![updater-plus crates.io](https://img.shields.io/crates/v/updater-plus.svg?label=updater-plus)](https://crates.io/crates/updater-plus)
[![tauri-plugin-updater-plus crates.io](https://img.shields.io/crates/v/tauri-plugin-updater-plus.svg?label=tauri-plugin-updater-plus)](https://crates.io/crates/tauri-plugin-updater-plus)
[![docs.rs](https://docs.rs/updater-plus/badge.svg)](https://docs.rs/updater-plus)

Framework-agnostic Electron-style blockmap differential update engine, pluggable installer framework, `blockmap-gen` CLI, and Tauri v3 plugin.

## Workspace Crates

| Crate | Purpose | Docs |
| ----- | ------- | ---- |
| [`updater-plus`](updater-plus) | Core FastCDC blockmap differential download, verification, caching, pluggable `UpdateProvider` & `UpdateInstaller` traits, optional OS-native installers (`DesktopInstaller`, `AndroidInstaller`, `PlatformInstaller`), and `blockmap-gen` CLI | [`updater-plus/README.md`](updater-plus/README.md) |
| [`tauri-plugin-updater-plus`](tauri-plugin-updater-plus) | Tauri v3 plugin wrapper with IPC commands, permissions, Android native bridge, and TypeScript guest bindings | [`tauri-plugin-updater-plus/README.md`](tauri-plugin-updater-plus/README.md) |

## Features (`updater-plus`)

_This workspace requires a Rust version of at least **1.95**._

- `default = ["http", "native-installer"]`: HTTP/GitHub/S3 providers plus OS-native installers (`DesktopInstaller`, `AndroidInstaller`, `PlatformInstaller`).
- `engine`: transport-agnostic differential core (`FastCdc`, `BlockMap`, `DownloadPlan`, `DifferentialDownloader`, `PackageCache`, `ArtifactVerifier`, `UpdateProvider`, `UpdateInstaller`, `Updater`) with zero Tauri or OS installer dependencies.
- `http`: built-in HTTP, GitHub Releases, and S3 providers on top of `engine`.
- `native-installer`: OS-native `DesktopInstaller` (Linux AppImage/deb/rpm, macOS `.app`, Windows NSIS/MSI), `AndroidInstaller`, and `PlatformInstaller` facade.
- `cli`: builds the `blockmap-gen` CLI binary.

## Quick Start

### Differential Engine Only (Web Bundles, Lua Scripts, Custom Apps)

Depend on `updater-plus` without native OS installers or Tauri:

```toml
[dependencies]
updater-plus = { version = "0.5", default-features = false, features = ["http"] }
```

Implement `UpdateInstaller` to apply downloaded and verified packages however your host runtime requires (e.g., versioned directory extraction, web asset reload, or Lua script hot-swap):

```rust
use std::path::{Path, PathBuf};
use std::sync::Arc;

use semver::Version;
use updater_plus::{
    DummyListener, InstallContext, PackageCache, Result, UpdateInstaller, UpdaterBuilder,
};
use url::Url;

#[derive(Debug)]
struct CustomBundleInstaller;

impl UpdateInstaller for CustomBundleInstaller {
    fn install(&self, package_path: &Path, ctx: &InstallContext) -> Result<()> {
        // Deploy verified archive at `package_path` for `ctx.version`
        let _ = (package_path, ctx);
        Ok(())
    }
}

async fn run_update(cache_dir: PathBuf, endpoint: Url) -> Result<()> {
    let updater = UpdaterBuilder::new(
        "my-bundle".into(),
        Version::new(0, 1, 0),
        cache_dir.join("active"),
        PackageCache::new(cache_dir),
    )
    .target("web-bundle")
    .endpoints(vec![endpoint])
    .installer(Arc::new(CustomBundleInstaller))
    .build()?;

    if let Some(update) = updater.check().await? {
        update.download_and_install(&DummyListener).await?;
    }
    Ok(())
}
```

### OS-Native App Updates

With default features (`http` + `native-installer`), `UpdaterBuilder` uses `PlatformInstaller::current()` automatically (delegating to `DesktopInstaller` on Linux/macOS/Windows, `AndroidInstaller` when configured with an `AndroidApkLauncher` on Android, and `UnsupportedInstaller` on unsupported targets).

> **macOS note:** The built-in macOS `.app` installer performs in-place bundle replacement (with optional AppleScript elevation) and is **not compatible with the macOS App Sandbox** (Mac App Store or sandboxed Developer ID builds). Sandboxed macOS apps should distribute via the App Store or supply a custom `UpdateInstaller` (e.g. a Sparkle/XPC-based updater). Non-sandboxed macOS apps should relaunch promptly once installation completes.

For **Tauri v3** applications, see [`tauri-plugin-updater-plus/README.md`](tauri-plugin-updater-plus/README.md).

## Generating Release Artifacts (`blockmap-gen`)

To publish differential updates, generate a `.blockmap` and manifest alongside your release files using `blockmap-gen`.

Download prebuilt binaries from [GitHub Releases](https://github.com/0x8000/updater-plus/releases), or install via Cargo:

```sh
cargo install updater-plus --no-default-features --features cli
```

```sh
# Generate a .blockmap and Tauri/Electron release manifest
blockmap-gen manifest \
  --input MyApp-0.2.0.AppImage \
  --version 0.2.0 \
  --url https://example.com/MyApp-0.2.0.AppImage \
  --format tauri \
  --target linux-x86_64 \
  --output latest.json

# Generate only a .blockmap file
blockmap-gen generate --input MyApp.AppImage

# Pack a directory (macOS .app bundle, web dist/, or Lua scripts) into a differential-friendly ZIP
blockmap-gen pack-zip --dir MyApp.app --output MyApp.app.zip
```

Upload the release artifact, `<artifact>.blockmap`, and manifest (`latest.json` or `latest*.yml`) together to your static server, GitHub Releases, or object store (S3 / R2 / OSS / GCS).

## Maximizing Differential Update Efficiency

`updater-plus` uses a FastCDC blockmap model: artifacts are split into content-defined chunks, compared by chunk-level SHA-256 checksums, and reconstructed by fetching only changed byte ranges over HTTP Range requests. This design enables stateless static hosting and direct updates from any previous version, and it means reuse rates depend on keeping unchanged content byte-identical across releases.

### Choose Per-Entry or Block-Compressed Packaging

Archive format determines how far a small edit cascades through the output bytes:

| Format | Typical Reuse | Behavior |
| --- | --- | --- |
| **AppImage (SquashFS)** / **APK** | High | Compresses per block or per entry, confining edits to affected blocks or entries |
| **Deterministic ZIP (`blockmap-gen pack-zip`)** | High | Sorts paths lexicographically, zeros timestamps, and deflates each entry independently |
| **NSIS (default `/SOLID lzma`)** / **`.tar.gz`** / **`.tar.xz`** / **Solid 7z** | Very low (~0%) | Compresses all files as one continuous stream, cascading any early edit through all trailing bytes |

- **Directory bundles** (macOS `.app`, web assets, portable directories): pack with `blockmap-gen pack-zip` so traversal order and file timestamps stay deterministic across builds.
- **Windows installers**: when using NSIS, disable `/SOLID` to switch to per-file compression; alternatively, ship NSIS for initial installs and deliver in-app updates as deterministic ZIPs paired with a custom `UpdateInstaller`.

### Separate Frequently Recompiled Binaries from Stable Assets

- **Externalize large static assets**: keep frontend bundles, fonts, media, AI models, and rule/data files (such as `geoip.dat`) outside the main executable to avoid bundling large unchanged assets with `rust-embed` or `include_bytes!`.
- **Distribute stable native libraries separately**: keep large, rarely changing C/C++ dependencies (graphics/WebView runtimes, SQLite, FFmpeg, ONNX Runtime, etc.) as standalone `.dll`, `.so`, or `.dylib` files.
- **Account for monolithic native binaries**: statically linked native executables (Rust, Go, C++) shift function addresses and relative jump offsets on every recompile, invalidating chunk hashes inside the binary itself. Separating stable assets and dynamic libraries preserves high reuse outside the recompiled executable, and ELF/LLD layout anchoring (below) recovers substantial reuse inside the monolithic binary too.

### Stabilize Monolithic Rust / ELF Binaries with LLD Layout Anchoring

When a Rust application ships as a single large ELF shared library or executable (such as a Tauri Android `cdylib` `.so`), most of its bytes belong to stable third-party dependencies while most edits land in the top-level app crate. Freezing dependency virtual addresses and linker scan order ahead of the volatile app crate keeps unchanged dependency chunks byte-identical across releases without introducing LTO link-time overhead.

- **Anchor sections in a custom LLD linker script (`-Wl,-T,<script>`)**:
  - Reserve a small aligned prefix after `.rela.dyn` so stable dependency `.rodata`, `.gcc_except_table`, and `.eh_frame` begin at fixed addresses ahead of `.eh_frame_hdr`.
  - Anchor the executable `PT_LOAD` (`RX`) segment with `MAX(ALIGN(...), <anchor>)`, placing `.plt`, the Rust allocator shim (`__rust_alloc`, `__rust_dealloc`, `__rust_realloc`, `__rust_alloc_zeroed`, `__rust_no_alloc_shim_is_unstable_v2`), and all dependency `.text` ahead of the app crate's CGUs (`EXCLUDE_FILE(*<app_crate>*-cgu.*)`). Keeping the allocator shim at the front of `.text` prevents allocation calls across every dependency from changing branch targets on each rebuild.
  - Move the app crate's `.rodata` (including any embedded frontend assets) into a separate read-only `PT_LOAD` segment **after** `.text`, so constant or asset edits never shift code addresses.
  - Anchor the `RELRO` `PT_LOAD` segment with `.dynamic`, `.got`, and `.got.plt` pinned at the front ahead of `.data.rel.ro`, padded to `CONSTANT(MAXPAGESIZE)` (`-Wl,-z,max-page-size=16384` for Android 15+ 16 KiB page alignment), followed by a dedicated writable `PT_LOAD` for `.data` and `.bss`.
- **Scan dependency `.rlib`s ahead of app CGUs via a Clang `--ld-path` wrapper**:
  - `rustc` passes the root crate's `-cgu.*.rcgu.o` objects before dependency `.rlib` archives. Because LLD assigns `.plt` entries, `.got` slots, and `--icf=all` canonical owners in input scan order, letting app CGUs appear first reshuffles dependency jump and GOT offsets even under a fixed linker script.
  - Wire a small `--ld-path` wrapper in `build.rs` (scoped to release `cdylib` builds via `cargo:rustc-cdylib-link-arg`) that moves the root crate's `-cgu.*.rcgu.o` files behind dependency `.rlib` archives (wrapping `.rlib`s in `--whole-archive` / `--no-whole-archive` together with `--gc-sections`) before invoking NDK `ld.lld`.
- **Pair with complementary release flags**:
  - Set `[profile.release.package."*"] codegen-units = 1` so dependency crates emit deterministic single-CGU objects with minimal internal duplication while the app crate keeps fast parallel incremental builds.
  - On Android (`minSdk >= 23`), add `-Wl,--pack-dyn-relocs=android` and `-Wl,--icf=all`; with dependencies scanned first, ICF folds duplicate generics onto stable dependency sections while shrinking baseline `.so` size.

In practice, on a ~50 MiB Rust/Tauri Android APK (`lib*.so` stored uncompressed), applying this LLD layout and input ordering raised FastCDC reuse on a small app-crate Rust edit from **~17% (~42 MiB download)** to **~62% (~19 MiB download)** with ~0.4 MiB layout padding and unchanged incremental link times.

### Prepare Local Baselines and Transfer Settings

- **Seed the first-hop baseline**: differential downloads require a local base package. Linux AppImage automatically falls back to `$APPIMAGE`, and Android falls back to the installed base APK. On other platforms, call `PackageCache::seed_from_file` after initial installation so the very first update can reuse local blocks.
- **Tune Range coalescing for your host**: static servers such as Nginx support multi-range requests directly, while object stores and CDNs (S3, R2, OSS, GitHub Releases) typically serve concurrent single-range requests. Tune `maxRangeGap` (to coalesce nearby small gaps into fewer requests) and `maxConcurrentRanges` (to match network throughput).

### Measure Reuse in CI Before Publishing

Compare consecutive `.blockmap` files in CI to catch regressions caused by compression settings, archive ordering, or newly embedded assets:

```sh
blockmap-gen diff \
  --old-blockmap MyApp-0.1.0.zip.blockmap \
  --new-blockmap MyApp-0.2.0.zip.blockmap
```

Watch `savedPercent` and `rangeCount`. When the required delta exceeds `fullDownloadThreshold` (default `0.85`), clients automatically fall back to a full download to avoid unnecessary round trips.

In short, blockmap updates deliver stateless hosting with zero version matrices; pairing non-solid deterministic packaging with clear separation between recompiled binaries and stable assets keeps incremental downloads consistently small.

## Contributing

PRs accepted.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
