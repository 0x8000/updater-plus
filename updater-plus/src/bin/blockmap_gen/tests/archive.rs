use std::fs::File;
use std::io::{Read, Write};

use flate2::read::{GzDecoder, MultiGzDecoder};
use flate2::{Compression, GzBuilder};
use updater_plus::{BlockMap, ChunkerConfig, DownloadPlan, PlanOptions};

use crate::pack::{pack_directory_targz, pack_directory_zip, pack_directory_zip_with_spool};
use crate::rsyncable::RsyncableGzipWriter;

pub(super) fn synthetic_binary_blob(len: usize, seed: u32) -> Vec<u8> {
    // Mix structured repeating code-like patterns with varied addresses so DEFLATE compresses
    // realistically (~2:1) while FastCDC finds natural content-defined boundaries.
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    for i in 0..len {
        if i % 8 < 4 {
            out.push(((i / 16) ^ (i % 7)) as u8);
        } else {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            out.push((state >> 24) as u8);
        }
    }
    out
}

pub(super) fn fastcdc_saved_percent(old_bytes: &[u8], new_bytes: &[u8]) -> f64 {
    let cfg = ChunkerConfig {
        min_size: 4 * 1024,
        avg_size: 16 * 1024,
        max_size: 64 * 1024,
    };
    let old_map = BlockMap::generate(old_bytes, "file", cfg)
        .expect("old map")
        .blockmap;
    let new_map = BlockMap::generate(new_bytes, "file", cfg)
        .expect("new map")
        .blockmap;
    DownloadPlan::build(&old_map, &new_map, PlanOptions::default())
        .expect("plan")
        .saved_percent()
}

fn high_entropy_blob(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect()
}

#[test]
fn rsyncable_gzip_roundtrips_edge_sizes_and_localizes_mid_stream_insertions() {
    for sample in [
        Vec::new(),
        b"hello".to_vec(),
        vec![0u8; 32_768],
        vec![0u8; 70_000],
        high_entropy_blob(96_000, 0xCAFE_BABE),
        synthetic_binary_blob(450_000, 7),
    ] {
        let mut writer = RsyncableGzipWriter::new(Vec::new(), Compression::best()).expect("new");
        writer.write_all(&sample).expect("write");
        let gz = writer.finish().expect("finish");
        assert_eq!(&gz[..10], &[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03]);

        let mut decoded_single = Vec::new();
        GzDecoder::new(gz.as_slice())
            .read_to_end(&mut decoded_single)
            .expect("single gz decode");
        assert_eq!(decoded_single, sample);

        let mut decoded_multi = Vec::new();
        MultiGzDecoder::new(gz.as_slice())
            .read_to_end(&mut decoded_multi)
            .expect("multi gz decode");
        assert_eq!(decoded_multi, sample);
    }

    // Streaming writes across fast-skip and warmup window boundaries must match a single write_all.
    let stream_sample = synthetic_binary_blob(95_000, 55);
    let mut single_w = RsyncableGzipWriter::new(Vec::new(), Compression::default()).expect("new");
    single_w.write_all(&stream_sample).expect("write all");
    let single_gz = single_w.finish().expect("finish single");
    assert_eq!(single_gz[8], 0x00, "non-best compression must set XFL=0");

    for step in [1usize, 63, 137, 4031, 4032, 4033, 4096] {
        let mut chunked_w =
            RsyncableGzipWriter::new(Vec::new(), Compression::default()).expect("new");
        for chunk in stream_sample.chunks(step) {
            chunked_w.write_all(chunk).expect("write chunk");
        }
        let chunked_gz = chunked_w.finish().expect("finish chunked");
        assert_eq!(single_gz, chunked_gz, "chunk step {step} diverged");
    }

    let v1 = synthetic_binary_blob(500_000, 42);
    let mut v2 = Vec::with_capacity(v1.len() + 128);
    v2.extend_from_slice(&v1[..40_000]);
    v2.extend_from_slice(&[0xEEu8; 128]);
    v2.extend_from_slice(&v1[40_000..]);

    let compress_rsync = |data: &[u8]| {
        let mut w = RsyncableGzipWriter::new(Vec::new(), Compression::best()).expect("new");
        w.write_all(data).expect("write");
        w.finish().expect("finish")
    };
    let compress_solid = |data: &[u8]| {
        let mut w = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::best());
        w.write_all(data).expect("write");
        w.finish().expect("finish")
    };

    let solid_saved = fastcdc_saved_percent(&compress_solid(&v1), &compress_solid(&v2));
    let rsync_saved = fastcdc_saved_percent(&compress_rsync(&v1), &compress_rsync(&v2));
    assert!(
        solid_saved < 15.0,
        "solid gzip should avalanche on early insertion, got {solid_saved:.2}%"
    );
    assert!(
        rsync_saved > 65.0,
        "rsyncable gzip must recover high reuse after early insertion, got {rsync_saved:.2}%"
    );
}

#[test]
fn pack_zip_rsyncable_preserves_empty_dirs_spills_cleanly_and_localizes_edits() {
    let temp = tempfile::tempdir().expect("temp dir");
    let v1_dir = temp.path().join("v1");
    let v2_dir = temp.path().join("v2");
    std::fs::create_dir_all(v1_dir.join("empty_dir")).expect("mkdir");
    std::fs::create_dir_all(v2_dir.join("empty_dir")).expect("mkdir");

    let blob_v1 = synthetic_binary_blob(450_000, 99);
    let mut blob_v2 = blob_v1.clone();
    blob_v2.splice(40_000..40_000, [0x5Au8; 96]);
    std::fs::write(v1_dir.join("app.bin"), &blob_v1).expect("write v1");
    std::fs::write(v2_dir.join("app.bin"), &blob_v2).expect("write v2");
    std::fs::write(v1_dir.join("zero.dat"), b"").expect("write zero v1");
    std::fs::write(v2_dir.join("zero.dat"), b"").expect("write zero v2");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&v1_dir, &v2_dir] {
            std::fs::set_permissions(dir.join("app.bin"), std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
    }

    let z1 = temp.path().join("v1_rsync.zip");
    let z1_spilled = temp.path().join("v1_rsync_spilled.zip");
    let z2 = temp.path().join("v2_rsync.zip");
    pack_directory_zip(&v1_dir, &z1, true).expect("pack z1");
    // Force disk spillover (1 KiB threshold on a 450 KiB entry) and verify byte parity.
    pack_directory_zip_with_spool(&v1_dir, &z1_spilled, true, 1024).expect("pack z1 spilled");
    pack_directory_zip(&v2_dir, &z2, true).expect("pack z2");
    assert_eq!(
        std::fs::read(&z1).expect("read z1"),
        std::fs::read(&z1_spilled).expect("read spilled"),
        "on-disk spooled rsyncable zip must be byte-identical to in-memory spool"
    );

    let mut archive = zip::ZipArchive::new(File::open(&z2).expect("open")).expect("zip");
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).expect("entry").name().to_string())
        .collect();
    assert!(names.contains(&"empty_dir/".to_string()));
    assert!(names.contains(&"zero.dat".to_string()));
    let mut zero_bytes = Vec::new();
    archive
        .by_name("zero.dat")
        .expect("zero.dat")
        .read_to_end(&mut zero_bytes)
        .expect("read zero");
    assert!(zero_bytes.is_empty());

    let mut extracted = Vec::new();
    {
        let mut entry = archive.by_name("app.bin").expect("app.bin");
        #[cfg(unix)]
        assert_eq!(entry.unix_mode().expect("mode") & 0o777, 0o755);
        entry.read_to_end(&mut extracted).expect("read app.bin");
    }
    assert_eq!(extracted, blob_v2);

    let saved = fastcdc_saved_percent(
        &std::fs::read(&z1).expect("r1"),
        &std::fs::read(&z2).expect("r2"),
    );
    assert!(
        saved > 65.0,
        "rsyncable zip must preserve high reuse on single-file edit, got {saved:.2}%"
    );
}

#[test]
fn pack_targz_is_deterministic_preserves_bundle_metadata_and_localizes_edits() {
    let temp = tempfile::tempdir().expect("temp dir");
    let v1_app = temp.path().join("v1/MyApp.app");
    let v2_app = temp.path().join("v2/MyApp.app");
    for app in [&v1_app, &v2_app] {
        std::fs::create_dir_all(app.join("Contents/MacOS")).expect("mkdir");
        std::fs::create_dir_all(app.join("Contents/Empty")).expect("mkdir");
    }

    let blob_v1 = synthetic_binary_blob(450_000, 123);
    let mut blob_v2 = blob_v1.clone();
    blob_v2.splice(30_000..30_000, [0x77u8; 64]);
    std::fs::write(v1_app.join("Contents/MacOS/MyApp"), &blob_v1).expect("write v1");
    std::fs::write(v2_app.join("Contents/MacOS/MyApp"), &blob_v2).expect("write v2");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for app in [&v1_app, &v2_app] {
            let bin = app.join("Contents/MacOS/MyApp");
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            std::fs::hard_link(&bin, app.join("Contents/MacOS/MyAppHardLink")).expect("hardlink");
            symlink("MyApp", app.join("Contents/MacOS/MyAppSymLink")).expect("symlink");
        }
    }

    let t1 = temp.path().join("v1.tar.gz");
    let t1_dup = temp.path().join("v1_dup.tar.gz");
    let t2 = temp.path().join("v2.tar.gz");
    let t1_solid = temp.path().join("v1_solid.tar.gz");
    let t2_solid = temp.path().join("v2_solid.tar.gz");
    pack_directory_targz(&v1_app, &t1, true).expect("pack t1");
    pack_directory_targz(&v1_app, &t1_dup, true).expect("pack t1 dup");
    pack_directory_targz(&v2_app, &t2, true).expect("pack t2");
    pack_directory_targz(&v1_app, &t1_solid, false).expect("pack solid t1");
    pack_directory_targz(&v2_app, &t2_solid, false).expect("pack solid t2");
    assert_eq!(
        std::fs::read(&t1).expect("read t1"),
        std::fs::read(&t1_dup).expect("read dup")
    );

    let mut archive = tar::Archive::new(GzDecoder::new(File::open(&t2).expect("open t2")));
    let mut found_bin = false;
    let mut found_empty = false;
    #[cfg(unix)]
    let mut found_hardlink = false;
    #[cfg(unix)]
    let mut found_symlink = false;
    for entry in archive.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        assert_eq!(entry.header().mtime().expect("mtime"), 0);
        assert_eq!(entry.header().uid().expect("uid"), 0);
        assert_eq!(entry.header().gid().expect("gid"), 0);
        assert_eq!(entry.header().username().expect("user"), Some(""));
        assert_eq!(entry.header().groupname().expect("group"), Some(""));
        let p = entry.path().expect("path").to_string_lossy().into_owned();
        assert!(p.starts_with("MyApp.app/"), "unexpected path {p}");
        if p == "MyApp.app/Contents/MacOS/MyApp" {
            #[cfg(unix)]
            assert_eq!(entry.header().mode().expect("mode") & 0o7777, 0o755);
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read");
            assert_eq!(data, blob_v2);
            found_bin = true;
        } else if p == "MyApp.app/Contents/Empty" {
            assert!(entry.header().entry_type().is_dir());
            found_empty = true;
        }
        #[cfg(unix)]
        if p == "MyApp.app/Contents/MacOS/MyAppHardLink" {
            assert!(entry.header().entry_type().is_hard_link());
            assert_eq!(
                entry
                    .link_name()
                    .expect("link")
                    .map(|p| p.to_string_lossy().into_owned()),
                Some("MyApp.app/Contents/MacOS/MyApp".to_string())
            );
            found_hardlink = true;
        } else if p == "MyApp.app/Contents/MacOS/MyAppSymLink" {
            assert!(entry.header().entry_type().is_symlink());
            assert_eq!(
                entry
                    .link_name()
                    .expect("link")
                    .map(|p| p.to_string_lossy().into_owned()),
                Some("MyApp".to_string())
            );
            found_symlink = true;
        }
    }
    assert!(found_bin && found_empty);
    #[cfg(unix)]
    assert!(found_hardlink && found_symlink);

    let saved_solid = fastcdc_saved_percent(
        &std::fs::read(&t1_solid).expect("rs1"),
        &std::fs::read(&t2_solid).expect("rs2"),
    );
    let saved = fastcdc_saved_percent(
        &std::fs::read(&t1).expect("r1"),
        &std::fs::read(&t2).expect("r2"),
    );
    assert!(
        saved_solid < 15.0,
        "solid tar.gz should avalanche on early edit, got {saved_solid:.2}%"
    );
    assert!(
        saved > 65.0,
        "rsyncable tar.gz must preserve high reuse, got {saved:.2}%"
    );
}
