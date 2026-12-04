use std::collections::HashMap;

use serde_json::json;

use super::{Config, WindowsConfig, WindowsInstallMode, WindowsInstallerFlavor};
use crate::Error;

#[test]
fn resolves_default_when_neither_updater_key_is_present() {
    let mut absent = HashMap::new();
    absent.insert("deep-link".to_string(), json!({}));
    assert_eq!(
        Config::from_tauri_plugins(&absent).expect("absent keys default"),
        Config::default()
    );

    let mut nulls = HashMap::new();
    nulls.insert("updater".to_string(), serde_json::Value::Null);
    nulls.insert("updater-plus".to_string(), serde_json::Value::Null);
    assert_eq!(
        Config::from_tauri_plugins(&nulls).expect("null keys default"),
        Config::default()
    );
}

#[test]
fn reads_single_plugins_updater_section_for_tauri_cli_compatibility() {
    let mut plugins = HashMap::new();
    plugins.insert(
        "updater".to_string(),
        json!({
            "pubkey": "dGVzdC1wdWJrZXk=",
            "differential": true,
            "endpoints": ["https://example.com/latest.json"],
            "windows": {
                "installMode": "quiet"
            }
        }),
    );

    let config = Config::from_tauri_plugins(&plugins).expect("updater config");
    assert_eq!(config.pubkey.as_deref(), Some("dGVzdC1wdWJrZXk="));
    assert!(config.differential);
    assert_eq!(config.endpoints.len(), 1);
    assert_eq!(
        config.endpoints[0].as_str(),
        "https://example.com/latest.json"
    );
    assert_eq!(
        config.windows.expect("windows").install_mode,
        WindowsInstallMode::Quiet
    );
}

#[test]
fn reads_legacy_plugins_updater_plus_section_directly() {
    let mut plugins = HashMap::new();
    plugins.insert(
        "updater-plus".to_string(),
        json!({
            "pubkey": "bGVnYWN5LWtleQ==",
            "differential": false,
            "endpoints": ["https://example.com/v2/latest.json"]
        }),
    );

    let config = Config::from_tauri_plugins(&plugins).expect("updater-plus config");
    assert_eq!(config.pubkey.as_deref(), Some("bGVnYWN5LWtleQ=="));
    assert!(!config.differential);
    assert_eq!(
        config.endpoints[0].as_str(),
        "https://example.com/v2/latest.json"
    );
}

#[test]
fn overlays_updater_plus_fields_and_nested_windows_onto_updater_base() {
    let mut plugins = HashMap::new();
    plugins.insert(
        "updater".to_string(),
        json!({
            "pubkey": "YmFzZS1rZXk=",
            "endpoints": ["https://base.example.com/latest.json"],
            "windows": {
                "installMode": "basicUi",
                "installerArgs": ["/BASE"]
            }
        }),
    );
    plugins.insert(
        "updater-plus".to_string(),
        json!({
            "differential": false,
            "endpoints": ["https://override.example.com/latest.json"],
            "windows": {
                "publisherName": "CN=Acme, O=Acme, C=US",
                "allowCatalogSignature": true
            }
        }),
    );

    let config = Config::from_tauri_plugins(&plugins).expect("merged config");
    assert_eq!(config.pubkey.as_deref(), Some("YmFzZS1rZXk="));
    assert!(!config.differential);
    assert_eq!(
        config.endpoints[0].as_str(),
        "https://override.example.com/latest.json"
    );
    let windows = config.windows.expect("windows");
    assert_eq!(windows.install_mode, WindowsInstallMode::BasicUi);
    assert_eq!(windows.installer_args, vec!["/BASE"]);
    assert_eq!(windows.publisher_name, vec!["CN=Acme, O=Acme, C=US"]);
    assert!(windows.allow_catalog_signature);
}

#[test]
fn rejects_non_object_or_malformed_plugin_config() {
    let mut non_object = HashMap::new();
    non_object.insert("updater".to_string(), json!("not-an-object"));
    assert!(matches!(
        Config::from_tauri_plugins(&non_object),
        Err(Error::InvalidConfig(msg)) if msg.contains("plugins.updater")
    ));

    let mut bad_overlay = HashMap::new();
    bad_overlay.insert("updater".to_string(), json!({ "differential": true }));
    bad_overlay.insert("updater-plus".to_string(), json!(["not-an-object"]));
    assert!(matches!(
        Config::from_tauri_plugins(&bad_overlay),
        Err(Error::InvalidConfig(msg)) if msg.contains("plugins.updater-plus")
    ));

    let mut bad_url = HashMap::new();
    bad_url.insert(
        "updater".to_string(),
        json!({
            "endpoints": ["not a valid url"]
        }),
    );
    assert!(matches!(
        Config::from_tauri_plugins(&bad_url),
        Err(Error::InvalidConfig(msg)) if msg.contains("failed to parse updater config")
    ));
}

#[test]
fn builds_windows_exe_args_per_installer_flavor_and_deserializes_camel_case() {
    let default_nsis = WindowsConfig::default();
    assert_eq!(default_nsis.installer_flavor, WindowsInstallerFlavor::Nsis);
    assert_eq!(
        default_nsis.build_exe_args(true),
        vec!["/P", "/UPDATE", "/R"]
    );
    assert_eq!(default_nsis.build_exe_args(false), vec!["/P", "/UPDATE"]);

    let quiet_nsis = WindowsConfig {
        install_mode: WindowsInstallMode::Quiet,
        installer_args: vec!["/D=C:\\App".into()],
        ..Default::default()
    };
    assert_eq!(
        quiet_nsis.build_exe_args(true),
        vec!["/S", "/UPDATE", "/R", "/D=C:\\App"]
    );

    let inno_passive: WindowsConfig = serde_json::from_value(json!({
        "installerFlavor": "innoSetup",
        "installMode": "passive",
        "installerArgs": ["/DIR=C:\\MyApp"]
    }))
    .expect("innoSetup config");
    assert_eq!(
        inno_passive.build_exe_args(true),
        vec!["/SILENT", "/NORESTART", "/DIR=C:\\MyApp"]
    );

    let inno_quiet = WindowsConfig {
        installer_flavor: WindowsInstallerFlavor::InnoSetup,
        install_mode: WindowsInstallMode::Quiet,
        ..Default::default()
    };
    assert_eq!(
        inno_quiet.build_exe_args(false),
        vec!["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
    );

    let inno_basic = WindowsConfig {
        installer_flavor: WindowsInstallerFlavor::InnoSetup,
        install_mode: WindowsInstallMode::BasicUi,
        installer_args: vec!["/LOG".into()],
        ..Default::default()
    };
    assert_eq!(inno_basic.build_exe_args(true), vec!["/LOG"]);

    let basic_nsis: WindowsConfig = serde_json::from_value(json!({
        "installerFlavor": "nsis",
        "installMode": "basicUi",
        "installerArgs": ["/CUSTOM"]
    }))
    .expect("nsis basicUi config");
    assert_eq!(
        basic_nsis.build_exe_args(true),
        vec!["/UPDATE", "/R", "/CUSTOM"]
    );
    assert_eq!(basic_nsis.build_exe_args(false), vec!["/UPDATE", "/CUSTOM"]);
    assert!(
        serde_json::from_value::<WindowsConfig>(json!({ "installerFlavor": "msi" })).is_err(),
        "invalid installerFlavor must be rejected"
    );

    let custom: WindowsConfig = serde_json::from_value(json!({
        "installerFlavor": "custom",
        "installMode": "quiet",
        "installerArgs": ["--silent", "--no-restart"]
    }))
    .expect("custom flavor config");
    assert_eq!(
        custom.build_exe_args(true),
        vec!["--silent", "--no-restart"]
    );
}
