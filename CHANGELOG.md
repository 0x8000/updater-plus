# Changelog

## [0.8.1](https://github.com/0x8000/updater-plus/compare/v0.8.0...v0.8.1) (2027-01-02)


### Bug Fixes

* **installer,plugin:** enforce linux cumulative archive bounds, target cfg gates, and guard-clause style ([794c25a](https://github.com/0x8000/updater-plus/commit/794c25ab8edb5274c97077fff710d7fe6074bdad))
* **security,installer,blockmap:** harden archive extraction, macOS bundle validation, blockmap bounds, and range downloads ([90db9d4](https://github.com/0x8000/updater-plus/commit/90db9d496f8ff4efb713bef1bbfc847e9fddc928))

## [0.8.0](https://github.com/0x8000/updater-plus/compare/v0.7.0...v0.8.0) (2027-01-01)


### Features

* **cli:** add --changing-last static-first ordering and multi-frame seekable pack-tarzst to blockmap-gen ([021a41d](https://github.com/0x8000/updater-plus/commit/021a41d8bdcb059f19b88e5d804bfc22473abda2))


### Bug Fixes

* **cli:** exclude .DS_Store and AppleDouble metadata from packed archives ([4284eb5](https://github.com/0x8000/updater-plus/commit/4284eb5578376ff29692bc156c0b92034fe73d05))
* **installer:** parse commented and universal ad-hoc macos codesign requirements ([e6b79de](https://github.com/0x8000/updater-plus/commit/e6b79de31e52245cd9a69c5272d93f540e93772f))

## [0.7.0](https://github.com/0x8000/updater-plus/compare/v0.6.1...v0.7.0) (2026-12-19)


### Features

* **updater,plugin:** add pre-download transfer size estimation ([0473eeb](https://github.com/0x8000/updater-plus/commit/0473eeb0677acdebaec86509cb08a59248142065))

## [0.6.1](https://github.com/0x8000/updater-plus/compare/v0.6.0...v0.6.1) (2026-12-09)


### Bug Fixes

* **cli:** stream deb repacking and rsyncable zip packing in bounded memory ([d76a41e](https://github.com/0x8000/updater-plus/commit/d76a41e0b4d54fda04f915bbede8d5eef787fc8c))
* **installer:** restore windows and android build compatibility ([1a523e1](https://github.com/0x8000/updater-plus/commit/1a523e15b2de98908c30c299b20e4a45a57a2e0a))

## [0.6.0](https://github.com/0x8000/updater-plus/compare/v0.5.1...v0.6.0) (2026-12-08)


### Features

* add single-pass streaming sha256 artifact verification ([0f96004](https://github.com/0x8000/updater-plus/commit/0f96004ea789e9993b7c21e9d0c9cbfc3f876eb0)), closes [#25](https://github.com/0x8000/updater-plus/issues/25)
* **blockmap:** embed optional chunker config in blockmap ([8f579d3](https://github.com/0x8000/updater-plus/commit/8f579d323483913e0dcd851d743f38b5f550d786))
* **cli:** add rsyncable archive packing, deb repacking, and diff diagnostics ([a019152](https://github.com/0x8000/updater-plus/commit/a019152cefe1424a09d488ac2fda930ba4913076))
* **installer:** support pure-rust multi-frame zstd archives and linux rpm downgrades ([a02e0cb](https://github.com/0x8000/updater-plus/commit/a02e0cb6a0e7af31e0b918c8b308991ae4380da1))


### Bug Fixes

* **cache:** validate version freshness, persist fallback blockmap, and prune AppImage duplicates ([ac82ccf](https://github.com/0x8000/updater-plus/commit/ac82ccfc05b26b7fbeaabe9b561848ce81568277))
* harden verifier, range retries, and platform installers ([#28](https://github.com/0x8000/updater-plus/issues/28)) ([35c5193](https://github.com/0x8000/updater-plus/commit/35c5193166a366186845233d4890357e29a01044)), closes [#21](https://github.com/0x8000/updater-plus/issues/21) [#24](https://github.com/0x8000/updater-plus/issues/24) [#26](https://github.com/0x8000/updater-plus/issues/26)

## [0.5.1](https://github.com/0x8000/updater-plus/compare/v0.5.0...v0.5.1) (2026-11-29)


### Bug Fixes

* harden security, concurrency, installers, and BDD coverage ([89c3723](https://github.com/0x8000/updater-plus/commit/89c3723ea54113384edb058f4897996b96f21653))

## [0.5.0](https://github.com/0x8000/updater-plus/compare/v0.4.0...v0.5.0) (2026-11-25)


### Features

* **workspace:** split updater-plus core crate and pluggable installers ([6d1e122](https://github.com/0x8000/updater-plus/commit/6d1e1226267802729e00aa64d8f7aa9c370ea849))

## [0.4.0](https://github.com/0x8000/tauri-plugin-updater-plus/compare/v0.3.0...v0.4.0) (2026-11-24)


### Features

* support plugins.updater config and native Android APK updates ([b56660c](https://github.com/0x8000/tauri-plugin-updater-plus/commit/b56660c93b75117e51e9543c5a7955ee55a8e161))

## [0.3.0](https://github.com/0x8000/tauri-plugin-updater-plus/compare/v0.2.1...v0.3.0) (2026-11-24)


### Features

* **provider:** decouple transport engine with pluggable providers and mqtt bdd ([eb01232](https://github.com/0x8000/tauri-plugin-updater-plus/commit/eb012324c85f554039551948e157b69fd375e4fe))

## [0.2.1](https://github.com/0x8000/tauri-plugin-updater-plus/compare/v0.2.0...v0.2.1) (2026-11-24)


### Bug Fixes

* harden verification, range bounds, and platform installers ([3ec164a](https://github.com/0x8000/tauri-plugin-updater-plus/commit/3ec164a1a0437094f76e21f6dce00815204d9a69))

## [0.2.0](https://github.com/0x8000/tauri-plugin-updater-plus/compare/v0.1.0...v0.2.0) (2026-11-24)


### Features

* initialize tauri-plugin-updater-plus ([62d0bc7](https://github.com/0x8000/tauri-plugin-updater-plus/commit/62d0bc7875eab12ed6a31403ae79200b82317910))
