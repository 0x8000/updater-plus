use std::fs::File;
use std::io::Read;
use std::path::Path;

use clap::Parser;
use updater_plus::zstd_stream::{MultiFrameZstdDecoder, is_zstd_magic};
use updater_plus::{BlockMap, DownloadPlan, PlanOptions};

use super::archive::synthetic_binary_blob;
use super::tarzst_frames::parse_zstd_seek_table;
use crate::Cli;
use crate::pack::{EntryOrder, PackTarzstOptions, pack_directory_tarzst};
use crate::zstd_rsyncable::ZstdFrameConfig;

fn synthetic_compressible_asset_blob(len: usize, seed: u64) -> Vec<u8> {
    // Realistic ~2.4:1 LZ77-compressible asset stream (>=8-byte recurring phrases interleaved with
    // varied 4-byte payloads) so `ruzstd` emits genuine `BlockType::Compressed` FSE/Huffman blocks
    // while FastCDC finds natural content-defined chunk boundaries across frames.
    const PHRASES: [&[u8; 12]; 8] = [
        b"ASSET_CHUNK_",
        b"SHADER_MAIN_",
        b"LOCALE_DICT_",
        b"SPRITE_RECT_",
        b"STYLE_TOKEN_",
        b"LAYOUT_NODE_",
        b"FONT_GLYPHS_",
        b"AUDIO_FRAME_",
    ];
    let mut out = Vec::with_capacity(len + 16);
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let phrase = PHRASES[((state >> 61) & 0x7) as usize];
        out.extend_from_slice(phrase);
        out.extend_from_slice(&(state as u32).to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn pack_tarzst_cli_generates_blockmap_roundtrips_app_bundle_and_reuses_over_90_percent_on_trailing_binary_edit()
 {
    let temp = tempfile::tempdir().expect("temp dir");
    let v1_app = temp.path().join("v1/MyApp.app");
    let v2_app = temp.path().join("v2/MyApp.app");

    // 4.2 MiB of unchanged static resources (`Contents/Resources/**`) + ~36 KiB changing binary.
    let res_ui = synthetic_compressible_asset_blob(2_100_000, 111);
    let res_data = synthetic_compressible_asset_blob(2_100_000, 222);
    let bin_v1 = synthetic_compressible_asset_blob(36_000, 333);
    let bin_v2 = synthetic_compressible_asset_blob(39_777, 444);

    for (app, ver, bin, sig) in [
        (&v1_app, "2.0.0", &bin_v1, b"codesig-v1".as_slice()),
        (&v2_app, "2.0.1", &bin_v2, b"codesig-v2-rebuilt".as_slice()),
    ] {
        std::fs::create_dir_all(app.join("Contents/Resources")).expect("mkdir res");
        std::fs::create_dir_all(app.join("Contents/MacOS")).expect("mkdir macos");
        std::fs::create_dir_all(app.join("Contents/_CodeSignature")).expect("mkdir sig");
        std::fs::create_dir_all(app.join("Contents/EmptyPluginDir")).expect("mkdir empty");

        // Ensure macOS metadata junk is excluded from `.tar.zst` too.
        std::fs::write(app.join(".DS_Store"), b"finder").expect("write ds_store");
        std::fs::write(app.join("Contents/MacOS/._MyApp"), b"appledouble").expect("write ._");

        std::fs::write(app.join("Contents/Resources/ui.pak"), &res_ui).expect("write ui");
        std::fs::write(app.join("Contents/Resources/assets.pak"), &res_data).expect("write data");
        std::fs::write(
            app.join("Contents/Info.plist"),
            format!("<plist>{ver}</plist>"),
        )
        .expect("write plist");
        std::fs::write(app.join("Contents/MacOS/MyApp"), bin).expect("write bin");
        std::fs::write(app.join("Contents/_CodeSignature/CodeResources"), sig).expect("write sig");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let bin_path = app.join("Contents/MacOS/MyApp");
            std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
            symlink("MyApp", app.join("Contents/MacOS/MyAppLauncher")).expect("symlink");
        }
    }

    // Verify deterministic byte-for-byte reproducibility on a compact multi-frame directory.
    let det_dir = temp.path().join("det_payload");
    std::fs::create_dir_all(det_dir.join("resources")).expect("mkdir det");
    std::fs::write(
        det_dir.join("resources/data.bin"),
        synthetic_binary_blob(120_000, 77),
    )
    .expect("write det data");
    std::fs::write(det_dir.join("app.exe"), b"MZ-det").expect("write det exe");
    let det_a = temp.path().join("det_a.tar.zst");
    let det_b = temp.path().join("det_b.tar.zst");
    let det_opts = PackTarzstOptions {
        solid: false,
        order: EntryOrder::ChangingLast,
        frame_config: ZstdFrameConfig::default(),
    };
    pack_directory_tarzst(&det_dir, &det_a, det_opts).expect("pack det a");
    pack_directory_tarzst(&det_dir, &det_b, det_opts).expect("pack det b");
    assert_eq!(
        std::fs::read(&det_a).expect("read det a"),
        std::fs::read(&det_b).expect("read det b")
    );

    let zst_v1 = temp.path().join("MyApp-2.0.0.app.tar.zst");
    let zst_v2 = temp.path().join("MyApp-2.0.1.app.tar.zst");
    let custom_bm_v2 = temp.path().join("custom-v2.blockmap");

    // Pack v1 via CLI with `--changing-last --blockmap` (default `<output>.blockmap` path).
    Cli::try_parse_from([
        "blockmap-gen",
        "pack-tarzst",
        "--dir",
        v1_app.to_str().expect("utf8"),
        "--output",
        zst_v1.to_str().expect("utf8"),
        "--changing-last",
        "--blockmap",
    ])
    .expect("parse pack-tarzst v1")
    .run()
    .expect("run pack-tarzst v1");
    let v1_bytes = std::fs::read(&zst_v1).expect("read v1");

    // Pack v2 via CLI with `--changing-last --blockmap-output`.
    Cli::try_parse_from([
        "blockmap-gen",
        "pack-tarzst",
        "--dir",
        v2_app.to_str().expect("utf8"),
        "--output",
        zst_v2.to_str().expect("utf8"),
        "--changing-last",
        "--blockmap-output",
        custom_bm_v2.to_str().expect("utf8"),
    ])
    .expect("parse pack-tarzst v2")
    .run()
    .expect("run pack-tarzst v2");

    let v2_bytes = std::fs::read(&zst_v2).expect("read v2");
    assert!(is_zstd_magic(&v2_bytes));
    let v2_seek = parse_zstd_seek_table(&v2_bytes);
    assert!(
        v2_seek.len() >= 10,
        "expected >=10 Gear-windowed zstd frames on ~2.2 MiB bundle, got {}",
        v2_seek.len()
    );

    // Round-trip decompress v2 using `updater_plus::zstd_stream::MultiFrameZstdDecoder`!
    let decoder = MultiFrameZstdDecoder::new(File::open(&zst_v2).expect("open zst v2"));
    let mut archive = tar::Archive::new(decoder);
    let mut entry_paths = Vec::new();
    let mut extracted_bin = Vec::new();
    let mut extracted_ui = Vec::new();
    for entry in archive.entries().expect("tar entries") {
        let mut entry = entry.expect("tar entry");
        assert_eq!(entry.header().mtime().expect("mtime"), 0);
        assert_eq!(entry.header().uid().expect("uid"), 0);
        assert_eq!(entry.header().gid().expect("gid"), 0);
        let p = entry.path().expect("path").to_string_lossy().into_owned();
        assert!(
            !p.contains(".DS_Store") && !p.contains("._"),
            "macOS junk leaked into .tar.zst: {p}"
        );
        if p == "MyApp.app/Contents/MacOS/MyApp" {
            #[cfg(unix)]
            assert_eq!(entry.header().mode().expect("mode") & 0o777, 0o755);
            entry.read_to_end(&mut extracted_bin).expect("read bin");
        } else if p == "MyApp.app/Contents/Resources/ui.pak" {
            entry.read_to_end(&mut extracted_ui).expect("read ui");
        }
        entry_paths.push(p);
    }
    assert_eq!(extracted_bin, bin_v2);
    assert_eq!(extracted_ui, res_ui);
    assert_eq!(
        entry_paths.first().map(String::as_str),
        Some("MyApp.app/Contents/Resources/assets.pak")
    );
    assert_eq!(
        entry_paths.last().map(String::as_str),
        Some("MyApp.app/Contents/_CodeSignature/CodeResources")
    );

    // Compare the generated `.blockmap` files directly!
    let default_bm_v1 = Path::new(&zst_v1).with_file_name("MyApp-2.0.0.app.tar.zst.blockmap");
    assert!(default_bm_v1.exists(), "default v1 .blockmap must exist");
    assert!(custom_bm_v2.exists(), "custom v2 .blockmap must exist");

    let bm1 = BlockMap::from_bytes(&std::fs::read(&default_bm_v1).expect("read bm1"))
        .expect("decode bm1");
    let bm2 =
        BlockMap::from_bytes(&std::fs::read(&custom_bm_v2).expect("read bm2")).expect("decode bm2");
    assert_eq!(bm1.total_size(), v1_bytes.len() as u64);
    assert_eq!(bm2.total_size(), v2_bytes.len() as u64);

    let plan = DownloadPlan::build(&bm1, &bm2, PlanOptions::default()).expect("build plan");
    assert!(
        plan.saved_percent() > 90.0,
        "expected >90% FastCDC reuse on multi-frame static-first .tar.zst, got {:.2}%",
        plan.saved_percent()
    );
    assert_eq!(
        plan.range_count(),
        1,
        "trailing binary + seek table update must coalesce into 1 contiguous HTTP Range"
    );

    // Verify prefix frame byte-identity: every single leading static zstd frame (100% of the
    // 4.2 MiB `Contents/Resources/**` + `EmptyPluginDir` tar prefix) is byte-for-byte identical!
    let v1_seek = parse_zstd_seek_table(&v1_bytes);
    let mut byte_cursor = 0usize;
    let mut shared_leading_frames = 0usize;
    let mut shared_uncompressed_bytes = 0usize;
    for (&(c1, d1), &(c2, d2)) in v1_seek.iter().zip(v2_seek.iter()) {
        if (c1, d1) != (c2, d2) {
            break;
        }
        let end = byte_cursor + c1 as usize;
        if v1_bytes[byte_cursor..end] != v2_bytes[byte_cursor..end] {
            break;
        }
        byte_cursor = end;
        shared_leading_frames += 1;
        shared_uncompressed_bytes += d1 as usize;
    }
    assert!(
        shared_leading_frames >= 20,
        "expected >=20 byte-identical leading static zstd frames, got {shared_leading_frames}"
    );
    assert!(
        shared_uncompressed_bytes >= res_ui.len() + res_data.len(),
        "tier-boundary frame flush must isolate 100% of static resource bytes ({}) from Info.plist edit, got {shared_uncompressed_bytes}",
        res_ui.len() + res_data.len()
    );
}
