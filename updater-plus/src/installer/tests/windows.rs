#[cfg(all(feature = "native-installer", target_os = "windows"))]
#[test]
fn sweeps_only_matching_stale_windows_staging_directories() {
    use crate::installer::windows::WindowsInstaller;

    let temp_root = tempfile::tempdir().expect("temp root");
    let stale_new = temp_root.path().join("MyApp-updater-0.3.0-abc123");
    let stale_legacy_v1 = temp_root.path().join("MyApp-0.1.0-updater-abc123");
    let stale_legacy_pre = temp_root.path().join("MyApp-0.2.0-beta.1-updater-xyz999");
    let other_app = temp_root.path().join("MyAppOther-0.1.0-updater-abc123");
    let hyphen_sibling_legacy = temp_root.path().join("MyApp-Helper-0.1.0-updater-abc123");
    let hyphen_sibling_new = temp_root.path().join("MyApp-Helper-updater-0.1.0-abc123");
    let unrelated = temp_root.path().join("MyApp-logs");
    let empty_ver = temp_root.path().join("MyApp--updater-abc123");
    let empty_suffix = temp_root.path().join("MyApp-0.1.0-updater-");
    let matching_file = temp_root.path().join("MyApp-updater-0.1.0-file.txt");

    for dir in [
        &stale_new,
        &stale_legacy_v1,
        &stale_legacy_pre,
        &other_app,
        &hyphen_sibling_legacy,
        &hyphen_sibling_new,
        &unrelated,
        &empty_ver,
        &empty_suffix,
    ] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    std::fs::write(stale_new.join("setup.exe"), b"old").expect("write stale");
    std::fs::write(&matching_file, b"keep").expect("write file");

    WindowsInstaller::sweep_stale_staging_dirs(temp_root.path(), "MyApp");

    assert!(!stale_new.exists(), "stale new staging dir must be swept");
    assert!(
        !stale_legacy_v1.exists(),
        "stale legacy v1 staging dir must be swept"
    );
    assert!(
        !stale_legacy_pre.exists(),
        "stale legacy prerelease staging dir must be swept"
    );
    assert!(other_app.exists(), "different app prefix must stay intact");
    assert!(
        hyphen_sibling_legacy.exists(),
        "hyphenated sibling app legacy dir must stay intact"
    );
    assert!(
        hyphen_sibling_new.exists(),
        "hyphenated sibling app new dir must stay intact"
    );
    assert!(unrelated.exists(), "unrelated dir must stay intact");
    assert!(
        empty_ver.exists(),
        "malformed empty version must stay intact"
    );
    assert!(
        empty_suffix.exists(),
        "malformed empty suffix must stay intact"
    );
    assert!(matching_file.exists(), "regular file must stay intact");
}
