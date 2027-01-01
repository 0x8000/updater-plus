use std::fs::File;
use std::io::Cursor;
use std::path::Path;

use clap::Parser;
use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};

use super::deb::{parse_test_ar, write_test_deb};
use crate::Cli;
use crate::pack::{EntryOrder, EntryTier, classify_entry_tier, pack_directory_zip_ordered};

#[test]
fn classify_entry_tier_ranks_static_first_metadata_next_binaries_near_end_and_signatures_last() {
    // macOS .app bundle paths
    assert_eq!(
        classify_entry_tier(
            Path::new("MyApp.app/Contents/Resources/app.asar"),
            true,
            Some(0o644)
        ),
        EntryTier::StaticResources
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("MyApp.app/Contents/Resources/defaults.plist"),
            true,
            Some(0o644)
        ),
        EntryTier::StaticResources
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("MyApp.app/Contents/Info.plist"),
            true,
            Some(0o644)
        ),
        EntryTier::Metadata
    );
    assert_eq!(
        classify_entry_tier(Path::new("MyApp.app/Contents/PkgInfo"), true, Some(0o644)),
        EntryTier::Metadata
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("MyApp.app/Contents/Frameworks/Core.framework/Versions/A/Core"),
            true,
            Some(0o755)
        ),
        EntryTier::Libraries
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("MyApp.app/Contents/MacOS/MyApp"),
            true,
            Some(0o755)
        ),
        EntryTier::Executables
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("MyApp.app/Contents/_CodeSignature/CodeResources"),
            true,
            Some(0o644)
        ),
        EntryTier::Signatures
    );

    // Linux FHS & /opt paths (with and without leading `./`)
    assert_eq!(
        classify_entry_tier(
            Path::new("./usr/share/myapp/frontend.pak"),
            true,
            Some(0o644)
        ),
        EntryTier::StaticResources
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("./opt/MyApp/resources/assets.pak"),
            true,
            Some(0o644)
        ),
        EntryTier::StaticResources
    );
    assert_eq!(
        classify_entry_tier(Path::new("./etc/myapp/config.toml"), true, Some(0o644)),
        EntryTier::Metadata
    );
    assert_eq!(
        classify_entry_tier(
            Path::new("./usr/lib/x86_64-linux-gnu/libcore.so.1.2"),
            true,
            Some(0o644)
        ),
        EntryTier::Libraries
    );
    assert_eq!(
        classify_entry_tier(Path::new("./usr/bin/myapp"), true, Some(0o755)),
        EntryTier::Executables
    );
    assert_eq!(
        classify_entry_tier(Path::new("./opt/MyApp/myapp"), true, Some(0o755)),
        EntryTier::Executables
    );

    // Windows portable bundle paths
    assert_eq!(
        classify_entry_tier(Path::new("locales/en-US.pak"), true, None),
        EntryTier::StaticResources
    );
    assert_eq!(
        classify_entry_tier(Path::new("icudtl.dat"), true, None),
        EntryTier::GeneralStatic
    );
    assert_eq!(
        classify_entry_tier(Path::new("MyApp.exe.manifest"), true, None),
        EntryTier::Metadata
    );
    assert_eq!(
        classify_entry_tier(Path::new("ffmpeg.dll"), true, None),
        EntryTier::Libraries
    );
    assert_eq!(
        classify_entry_tier(Path::new("MyApp.exe"), true, None),
        EntryTier::Executables
    );
}

#[test]
fn changing_last_orders_entries_deterministically_across_targz_zip_and_deb() {
    let temp = tempfile::tempdir().expect("temp dir");
    let app_dir = temp.path().join("MyApp.app");
    std::fs::create_dir_all(app_dir.join("Contents/_CodeSignature")).expect("mkdir sig");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS")).expect("mkdir macos");
    std::fs::create_dir_all(app_dir.join("Contents/Frameworks")).expect("mkdir fw");
    std::fs::create_dir_all(app_dir.join("Contents/Resources")).expect("mkdir res");

    // Junk files that must still be filtered out under `--changing-last`.
    std::fs::write(app_dir.join("Contents/.DS_Store"), b"junk").expect("write ds_store");
    std::fs::write(app_dir.join("Contents/Resources/._icon.icns"), b"junk")
        .expect("write appledouble");

    std::fs::write(
        app_dir.join("Contents/_CodeSignature/CodeResources"),
        b"<plist>sig</plist>",
    )
    .expect("write sig");
    std::fs::write(app_dir.join("Contents/MacOS/MyApp"), b"macho-bin").expect("write bin");
    std::fs::write(
        app_dir.join("Contents/Frameworks/libhelper.dylib"),
        b"dylib",
    )
    .expect("write dylib");
    std::fs::write(app_dir.join("Contents/Info.plist"), b"<plist>1.0.0</plist>")
        .expect("write plist");
    std::fs::write(app_dir.join("Contents/PkgInfo"), b"APPL????").expect("write pkginfo");
    std::fs::write(app_dir.join("Contents/Resources/b_theme.css"), b"body{}").expect("write css");
    std::fs::write(app_dir.join("Contents/Resources/a_icon.icns"), b"icns").expect("write icns");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            app_dir.join("Contents/MacOS/MyApp"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod");
    }

    let expected_app_order = vec![
        "MyApp.app/Contents/Resources/a_icon.icns".to_string(),
        "MyApp.app/Contents/Resources/b_theme.css".to_string(),
        "MyApp.app/Contents/Info.plist".to_string(),
        "MyApp.app/Contents/PkgInfo".to_string(),
        "MyApp.app/Contents/Frameworks/libhelper.dylib".to_string(),
        "MyApp.app/Contents/MacOS/MyApp".to_string(),
        "MyApp.app/Contents/_CodeSignature/CodeResources".to_string(),
    ];

    // 1. Verify `.tar.gz` via CLI `--changing-last`
    let targz_out = temp.path().join("MyApp.app.tar.gz");
    Cli::try_parse_from([
        "blockmap-gen",
        "pack-targz",
        "--dir",
        app_dir.to_str().expect("utf8"),
        "--output",
        targz_out.to_str().expect("utf8"),
        "--changing-last",
    ])
    .expect("parse pack-targz")
    .run()
    .expect("run pack-targz");

    let mut tar_archive =
        tar::Archive::new(GzDecoder::new(File::open(&targz_out).expect("open targz")));
    let mut targz_names = Vec::new();
    for entry in tar_archive.entries().expect("tar entries") {
        let entry = entry.expect("entry");
        assert_eq!(entry.header().mtime().expect("mtime"), 0);
        let p = entry.path().expect("path").to_string_lossy().into_owned();
        #[cfg(unix)]
        if p == "MyApp.app/Contents/MacOS/MyApp" {
            assert_eq!(entry.header().mode().expect("mode") & 0o777, 0o755);
        }
        targz_names.push(p);
    }
    assert_eq!(targz_names, expected_app_order);

    // 2. Verify `.zip` (both standard and `--rsyncable`) via CLI `--changing-last`
    for rsyncable in [false, true] {
        let zip_out = temp.path().join(format!("MyApp-{rsyncable}.zip"));
        pack_directory_zip_ordered(&app_dir, &zip_out, rsyncable, EntryOrder::ChangingLast)
            .expect("pack ordered zip");
        let mut zip_archive =
            zip::ZipArchive::new(File::open(&zip_out).expect("open zip")).expect("zip archive");
        let zip_names: Vec<String> = (0..zip_archive.len())
            .map(|i| {
                let entry = zip_archive.by_index(i).expect("zip entry");
                assert_eq!(
                    entry.last_modified(),
                    Some(zip::DateTime::default()),
                    "zip mtime must stay deterministic 1980-01-01"
                );
                entry.name().to_string()
            })
            .collect();
        assert_eq!(zip_names, expected_app_order);
    }

    // 3. Verify Windows portable directory ordering (static -> general -> metadata -> dll -> exe)
    let win_dir = temp.path().join("win_payload");
    std::fs::create_dir_all(win_dir.join("resources")).expect("mkdir win res");
    std::fs::write(win_dir.join("MyApp.exe"), b"MZ-exe").expect("write exe");
    std::fs::write(win_dir.join("core.dll"), b"MZ-dll").expect("write dll");
    std::fs::write(win_dir.join("app.manifest"), b"<assembly/>").expect("write manifest");
    std::fs::write(win_dir.join("icudtl.dat"), b"icu").expect("write dat");
    std::fs::write(win_dir.join("resources/ui.pak"), b"pak").expect("write pak");

    let win_zip = temp.path().join("win.zip");
    Cli::try_parse_from([
        "blockmap-gen",
        "pack-zip",
        "--dir",
        win_dir.to_str().expect("utf8"),
        "--output",
        win_zip.to_str().expect("utf8"),
        "--rsyncable",
        "--changing-last",
    ])
    .expect("parse win pack-zip")
    .run()
    .expect("run win pack-zip");

    let mut win_archive =
        zip::ZipArchive::new(File::open(&win_zip).expect("open win zip")).expect("win zip");
    let win_names: Vec<String> = (0..win_archive.len())
        .map(|i| win_archive.by_index(i).expect("entry").name().to_string())
        .collect();
    assert_eq!(
        win_names,
        vec![
            "resources/ui.pak",
            "icudtl.dat",
            "app.manifest",
            "core.dll",
            "MyApp.exe",
        ]
    );

    // 4. Verify `.deb` ordering via CLI `repack-deb --changing-last` (including hardlinks last)
    let gz = GzBuilder::new()
        .mtime(1_700_000_000)
        .write(Vec::new(), Compression::best());
    let mut deb_tar = tar::Builder::new(gz);

    let mut link_hdr = tar::Header::new_gnu();
    link_hdr.set_entry_type(tar::EntryType::Link);
    link_hdr.set_mode(0o755);
    link_hdr.set_size(0);
    deb_tar
        .append_link(&mut link_hdr, "./usr/bin/a-alias", "./usr/bin/myapp")
        .expect("append hardlink");

    for (path, mode, body) in [
        ("./usr/bin/myapp", 0o755u32, b"elf-bin".as_slice()),
        ("./usr/lib/libcore.so.1", 0o644, b"elf-so".as_slice()),
        ("./etc/myapp/app.conf", 0o644, b"port=8080".as_slice()),
        (
            "./usr/share/myapp/z_asset.bin",
            0o644,
            b"asset-z".as_slice(),
        ),
        (
            "./usr/share/applications/myapp.desktop",
            0o644,
            b"[Desktop Entry]".as_slice(),
        ),
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(mode);
        hdr.set_mtime(1_700_000_100);
        hdr.set_size(body.len() as u64);
        deb_tar
            .append_data(&mut hdr, path, Cursor::new(body))
            .expect("append deb entry");
    }
    let data_gz = deb_tar.into_inner().expect("inner").finish().expect("gz");
    let raw_deb = temp.path().join("in.deb");
    let out_deb = temp.path().join("out.deb");
    write_test_deb(&raw_deb, "control.tar.gz", b"ctrl", "data.tar.gz", &data_gz);

    Cli::try_parse_from([
        "blockmap-gen",
        "repack-deb",
        "--input",
        raw_deb.to_str().expect("utf8"),
        "--output",
        out_deb.to_str().expect("utf8"),
        "--changing-last",
    ])
    .expect("parse repack-deb")
    .run()
    .expect("run repack-deb");

    let members = parse_test_ar(&std::fs::read(&out_deb).expect("read deb"));
    let repacked_data_gz = &members
        .iter()
        .find(|(n, _)| n == "data.tar.gz")
        .expect("data.tar.gz")
        .1;
    let mut repacked_tar = tar::Archive::new(GzDecoder::new(Cursor::new(repacked_data_gz)));
    let deb_names: Vec<String> = repacked_tar
        .entries()
        .expect("entries")
        .map(|e| {
            let e = e.expect("entry");
            assert_eq!(e.header().mtime().expect("mtime"), 0);
            e.path().expect("path").to_string_lossy().into_owned()
        })
        .collect();
    assert_eq!(
        deb_names,
        vec![
            "usr/share/applications/myapp.desktop",
            "usr/share/myapp/z_asset.bin",
            "etc/myapp/app.conf",
            "usr/lib/libcore.so.1",
            "usr/bin/myapp",
            "usr/bin/a-alias",
        ]
    );
}
