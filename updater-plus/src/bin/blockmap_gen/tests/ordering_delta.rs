use std::io::Cursor;
use std::path::Path;

use flate2::{Compression, GzBuilder};
use updater_plus::{BlockMap, ChunkerConfig, DownloadPlan, PlanOptions};

use super::archive::synthetic_binary_blob;
use super::deb::write_test_deb;
use crate::deb::repack_deb_ordered;
use crate::pack::{EntryOrder, pack_directory_targz_ordered, pack_directory_zip_ordered};

#[test]
fn changing_last_preserves_over_90_percent_fastcdc_reuse_when_trailing_binary_and_signature_change()
{
    let temp = tempfile::tempdir().expect("temp dir");
    let v1_app = temp.path().join("v1/MyApp.app");
    let v2_app = temp.path().join("v2/MyApp.app");

    // 1.8 MiB of unchanged static resources (`Contents/Resources/**`) vs 90 KiB recompiled binary.
    let static_assets_a = synthetic_binary_blob(950_000, 1001);
    let static_assets_b = synthetic_binary_blob(950_000, 2002);
    let bin_v1 = synthetic_binary_blob(90_000, 3003);
    // Completely recompiled v2 binary + different length + updated Info.plist + updated CodeResources.
    let bin_v2 = synthetic_binary_blob(94_500, 9999);

    for (app, plist_ver, bin_bytes, sig_bytes) in [
        (
            &v1_app,
            "1.0.0",
            &bin_v1,
            b"sig-v1-aaaa-1111-2222".as_slice(),
        ),
        (
            &v2_app,
            "1.0.1",
            &bin_v2,
            b"sig-v2-bbbb-3333-4444-longer".as_slice(),
        ),
    ] {
        std::fs::create_dir_all(app.join("Contents/Resources")).expect("mkdir res");
        std::fs::create_dir_all(app.join("Contents/MacOS")).expect("mkdir macos");
        std::fs::create_dir_all(app.join("Contents/_CodeSignature")).expect("mkdir sig");

        std::fs::write(
            app.join("Contents/Resources/frontend.pak"),
            &static_assets_a,
        )
        .expect("write res a");
        std::fs::write(app.join("Contents/Resources/models.bin"), &static_assets_b)
            .expect("write res b");
        std::fs::write(
            app.join("Contents/Info.plist"),
            format!("<plist><string>{plist_ver}</string></plist>"),
        )
        .expect("write plist");
        std::fs::write(app.join("Contents/MacOS/MyApp"), bin_bytes).expect("write bin");
        std::fs::write(app.join("Contents/_CodeSignature/CodeResources"), sig_bytes)
            .expect("write sig");
    }

    let lex_v1 = temp.path().join("lex_v1.tar.gz");
    let lex_v2 = temp.path().join("lex_v2.tar.gz");
    pack_directory_targz_ordered(&v1_app, &lex_v1, true, EntryOrder::Lexicographic)
        .expect("pack lex v1");
    pack_directory_targz_ordered(&v2_app, &lex_v2, true, EntryOrder::Lexicographic)
        .expect("pack lex v2");

    let ord_v1 = temp.path().join("ord_v1.tar.gz");
    let ord_v2 = temp.path().join("ord_v2.tar.gz");
    pack_directory_targz_ordered(&v1_app, &ord_v1, true, EntryOrder::ChangingLast)
        .expect("pack ord v1");
    pack_directory_targz_ordered(&v2_app, &ord_v2, true, EntryOrder::ChangingLast)
        .expect("pack ord v2");

    // Measure with production default FastCDC v2 chunker (16 KiB / 64 KiB / 256 KiB).
    let cfg = ChunkerConfig::default();
    let measure_plan = |p1: &Path, p2: &Path| {
        let b1 = BlockMap::generate_from_path(p1, cfg).expect("bm1").blockmap;
        let b2 = BlockMap::generate_from_path(p2, cfg).expect("bm2").blockmap;
        DownloadPlan::build(&b1, &b2, PlanOptions::default()).expect("plan")
    };

    let lex_plan = measure_plan(&lex_v1, &lex_v2);
    let ord_plan = measure_plan(&ord_v1, &ord_v2);

    assert!(
        ord_plan.saved_percent() > 90.0,
        "expected >90% FastCDC reuse on static-first .tar.gz, got {:.2}% (lexicographic was {:.2}%)",
        ord_plan.saved_percent(),
        lex_plan.saved_percent()
    );
    assert!(
        ord_plan.saved_percent() > lex_plan.saved_percent(),
        "changing-last ({:.2}%) must beat lexicographic ({:.2}%) when Info.plist + MacOS + _CodeSignature all change",
        ord_plan.saved_percent(),
        lex_plan.saved_percent()
    );
    assert_eq!(
        ord_plan.range_count(),
        1,
        "trailing-only mutation must coalesce into a single contiguous tail download range"
    );

    // Also verify `.zip --rsyncable --changing-last` and `repack-deb --changing-last` achieve >90%
    // FastCDC reuse when only the trailing binary changes.
    let zip_v1 = temp.path().join("ord_v1.zip");
    let zip_v2 = temp.path().join("ord_v2.zip");
    pack_directory_zip_ordered(&v1_app, &zip_v1, true, EntryOrder::ChangingLast)
        .expect("pack zip v1");
    pack_directory_zip_ordered(&v2_app, &zip_v2, true, EntryOrder::ChangingLast)
        .expect("pack zip v2");
    let zip_plan = measure_plan(&zip_v1, &zip_v2);
    assert!(
        zip_plan.saved_percent() > 90.0,
        "expected >90% FastCDC reuse on static-first .zip, got {:.2}%",
        zip_plan.saved_percent()
    );

    // In `.deb`, the 60-byte GNU `ar` header for `data.tar.gz` at offset ~132 embeds `data.tar.gz`
    // total byte length, which touches the first FastCDC chunk whenever compressed size changes;
    // with realistic static payload ratios (or fine-grained 16 KiB avg FastCDC chunks), static-first
    // `repack-deb --changing-last` preserves >90% reuse across the unchanged `usr/share/**` prefix.
    let fine_cfg = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };
    let build_deb = |out: &Path, bin_bytes: &[u8]| {
        let gz = GzBuilder::new()
            .mtime(1_700_000_000)
            .write(Vec::new(), Compression::best());
        let mut tar = tar::Builder::new(gz);
        for (path, mode, body) in [
            ("usr/bin/myapp", 0o755u32, bin_bytes),
            ("usr/share/myapp/frontend.pak", 0o644, &static_assets_a),
            ("usr/share/myapp/models.bin", 0o644, &static_assets_b),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_mode(mode);
            hdr.set_size(body.len() as u64);
            tar.append_data(&mut hdr, path, Cursor::new(body))
                .expect("append");
        }
        let data_gz = tar.into_inner().expect("inner").finish().expect("gz");
        write_test_deb(out, "control.tar.gz", b"ctrl", "data.tar.gz", &data_gz);
    };

    let raw_deb_v1 = temp.path().join("raw_v1.deb");
    let raw_deb_v2 = temp.path().join("raw_v2.deb");
    build_deb(&raw_deb_v1, &bin_v1);
    build_deb(&raw_deb_v2, &bin_v2);

    let repacked_deb_v1 = temp.path().join("repacked_v1.deb");
    let repacked_deb_v2 = temp.path().join("repacked_v2.deb");
    repack_deb_ordered(&raw_deb_v1, &repacked_deb_v1, EntryOrder::ChangingLast)
        .expect("repack deb v1");
    repack_deb_ordered(&raw_deb_v2, &repacked_deb_v2, EntryOrder::ChangingLast)
        .expect("repack deb v2");

    let deb_b1 = BlockMap::generate_from_path(&repacked_deb_v1, fine_cfg)
        .expect("deb bm1")
        .blockmap;
    let deb_b2 = BlockMap::generate_from_path(&repacked_deb_v2, fine_cfg)
        .expect("deb bm2")
        .blockmap;
    let deb_plan = DownloadPlan::build(&deb_b1, &deb_b2, PlanOptions::default()).expect("deb plan");
    assert!(
        deb_plan.saved_percent() > 90.0,
        "expected >90% FastCDC reuse on static-first repacked .deb, got {:.2}%",
        deb_plan.saved_percent()
    );
}
