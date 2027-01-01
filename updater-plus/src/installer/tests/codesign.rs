use crate::Error;
use crate::installer::{MacosCodeSignVerifier, MacosSigningRequirement};

#[test]
fn parses_developer_id_designated_requirement_from_codesign_output() {
    let stdout = concat!(
        "designated => identifier \"com.example.app\" and anchor apple generic ",
        "and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ ",
        "and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ ",
        "and certificate leaf[subject.OU] = ABCDE12345\n"
    );
    let stderr = "Executable=/Applications/MyApp.app/Contents/MacOS/my-app\n";

    let req = MacosCodeSignVerifier::parse_designated_requirement(stdout, stderr)
        .expect("designated requirement parses");
    assert_eq!(
        req,
        MacosSigningRequirement::Designated(
            concat!(
                "identifier \"com.example.app\" and anchor apple generic ",
                "and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ ",
                "and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ ",
                "and certificate leaf[subject.OU] = ABCDE12345"
            )
            .to_string()
        )
    );

    // Some macOS tools combine stdout/stderr into stderr; parser must accept CRLF and stderr-only output.
    let from_stderr = MacosCodeSignVerifier::parse_designated_requirement(
        "",
        "Executable=/Applications/MyApp.app/Contents/MacOS/my-app\r\ndesignated => identifier \"com.example.app\" and certificate leaf[subject.OU] = TEAM99\r\n",
    )
    .expect("stderr designated requirement parses");
    assert_eq!(
        from_stderr,
        MacosSigningRequirement::Designated(
            "identifier \"com.example.app\" and certificate leaf[subject.OU] = TEAM99".to_string()
        )
    );

    // Implicit `# designated => ...` certificate requirement strips the `# ` comment prefix cleanly.
    let commented_cert = MacosCodeSignVerifier::parse_designated_requirement(
        "# designated => identifier \"com.example.app\" and anchor apple generic\n",
        "Executable=/Applications/MyApp.app/Contents/MacOS/my-app\n",
    )
    .expect("commented certificate requirement parses");
    assert_eq!(
        commented_cert,
        MacosSigningRequirement::Designated(
            "identifier \"com.example.app\" and anchor apple generic".to_string()
        )
    );

    // Compound requirement with cdhash stays Designated rather than bare AdHoc.
    let compound = MacosCodeSignVerifier::parse_designated_requirement(
        "designated => identifier \"com.example.app\" and cdhash H\"0123456789abcdef\"\n",
        "",
    )
    .expect("compound requirement parses");
    assert_eq!(
        compound,
        MacosSigningRequirement::Designated(
            "identifier \"com.example.app\" and cdhash H\"0123456789abcdef\"".to_string()
        )
    );
}

#[test]
fn classifies_unsigned_adhoc_and_malformed_codesign_outputs() {
    let unsigned = MacosCodeSignVerifier::parse_designated_requirement(
        "",
        "/Applications/MyApp.app: code object is not signed at all\n",
    )
    .expect("unsigned bundle classified");
    assert_eq!(unsigned, MacosSigningRequirement::Unsigned);

    for adhoc_line in [
        "designated => cdhash H\"0123456789abcdef0123456789abcdef01234567\"\n",
        "designated => cdhash H\"ABCDEF0123456789\"\r\n",
        "# designated => cdhash H\"0545cec9925439f136cb3fe115879b680a349ee1\"\n",
        "#designated => cdhash H\"9cdd8d20bc3ad0dccee5ce8e20ed1025b80ffb4f\"\r\n",
        "# designated => cdhash H\"a5fcccefdadb653c726c39c88ada53e2ec858f33\" or cdhash H\"dec0e68ed06dbdd3aded41d6f7ad7ffdcc7547ca\"\n",
    ] {
        let adhoc = MacosCodeSignVerifier::parse_designated_requirement(
            adhoc_line,
            "Executable=/Applications/MyApp.app/Contents/MacOS/my-app\n",
        )
        .expect("ad-hoc cdhash classified");
        assert_eq!(adhoc, MacosSigningRequirement::AdHoc);
    }

    for (stdout, stderr) in [
        ("", ""),
        ("", "/Applications/MyApp.app: No such file or directory\n"),
        ("designated =>   \n", ""),
        ("# designated =>   \n", ""),
        (
            "designated =>   \n",
            "Executable=/Applications/MyApp.app/Contents/MacOS/my-app\n",
        ),
        (
            "designated =>\n",
            "Executable=/Applications/MyApp.app/Contents/MacOS/my-app\n",
        ),
        ("prefix designated => identifier \"com.example.app\"\n", ""),
        (
            "prefix # designated => identifier \"com.example.app\"\n",
            "",
        ),
    ] {
        let err = MacosCodeSignVerifier::parse_designated_requirement(stdout, stderr)
            .expect_err("malformed or blank designated requirement must fail");
        assert!(
            matches!(err, Error::Signature(ref msg) if msg.contains("failed to extract macOS codesign")),
            "unexpected error for ({stdout:?}, {stderr:?}): {err:?}"
        );
    }
}

#[cfg(all(feature = "native-installer", target_os = "macos"))]
#[test]
fn verifies_real_adhoc_and_linker_signed_app_bundle_updates() {
    use std::path::Path;
    use std::process::Command;

    fn build_app_bundle(root: &Path, name: &str, exit_code: i32) -> std::path::PathBuf {
        let app = root.join(format!("{name}.app"));
        let macos = app.join("Contents/MacOS");
        std::fs::create_dir_all(&macos).expect("mkdir MacOS");
        let src = root.join(format!("{name}.c"));
        std::fs::write(&src, format!("int main(void) {{ return {exit_code}; }}\n"))
            .expect("write c source");
        let bin = macos.join("TestApp");
        let compile = Command::new("clang")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .output()
            .expect("invoke clang");
        assert!(
            compile.status.success(),
            "clang failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
        std::fs::write(
            app.join("Contents/Info.plist"),
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                "<plist version=\"1.0\"><dict>\n",
                "<key>CFBundleExecutable</key><string>TestApp</string>\n",
                "<key>CFBundleIdentifier</key><string>com.example.testapp</string>\n",
                "</dict></plist>\n",
            ),
        )
        .expect("write Info.plist");
        app
    }

    let temp = tempfile::tempdir().expect("temp dir");
    let v1_app = build_app_bundle(temp.path(), "v1", 0);
    let v2_app = build_app_bundle(temp.path(), "v2", 1);

    // On Apple Silicon, clang emits a linker-signed Mach-O whose `codesign -d -r -` output starts
    // with `# designated => cdhash H"..."`.
    let linker_inspect = Command::new("/usr/bin/codesign")
        .args(["-d", "-r", "-"])
        .arg(&v1_app)
        .output()
        .expect("codesign inspect linker-signed");
    if cfg!(target_arch = "aarch64") {
        assert!(linker_inspect.status.success());
        let stdout = String::from_utf8_lossy(&linker_inspect.stdout);
        assert!(
            stdout.starts_with("# designated => cdhash "),
            "expected `# designated => cdhash` from linker-signed binary, got: {stdout:?}"
        );
        let parsed = MacosCodeSignVerifier::parse_designated_requirement(
            &stdout,
            &String::from_utf8_lossy(&linker_inspect.stderr),
        )
        .expect("linker-signed requirement parses");
        assert_eq!(parsed, MacosSigningRequirement::AdHoc);
    }

    // Ad-hoc sign both bundles (`flags=0x2(adhoc)`), producing distinct cdhashes.
    for app in [&v1_app, &v2_app] {
        let sign = Command::new("/usr/bin/codesign")
            .args(["--force", "--deep", "--sign", "-"])
            .arg(app)
            .output()
            .expect("codesign ad-hoc");
        assert!(
            sign.status.success(),
            "codesign --sign - failed: {}",
            String::from_utf8_lossy(&sign.stderr)
        );
    }

    let adhoc_inspect = Command::new("/usr/bin/codesign")
        .args(["-d", "-r", "-"])
        .arg(&v1_app)
        .output()
        .expect("codesign inspect adhoc");
    assert!(adhoc_inspect.status.success());
    assert!(
        String::from_utf8_lossy(&adhoc_inspect.stdout).starts_with("# designated => cdhash "),
        "expected `# designated => cdhash` from ad-hoc bundle, got: {:?}",
        String::from_utf8_lossy(&adhoc_inspect.stdout)
    );

    // Updating from an ad-hoc .app to a different ad-hoc .app must pass deep verification
    // without failing on cross-version cdhash mismatch.
    let verified = MacosCodeSignVerifier::verify_bundle_update(&v1_app, &v2_app)
        .expect("ad-hoc to ad-hoc bundle update verifies");
    assert_eq!(verified, MacosSigningRequirement::AdHoc);

    // Tampering with the new bundle's sealed executable must still fail deep verification.
    std::fs::write(v2_app.join("Contents/MacOS/TestApp"), b"tampered-binary")
        .expect("tamper v2 binary");
    let err = MacosCodeSignVerifier::verify_bundle_update(&v1_app, &v2_app)
        .expect_err("tampered ad-hoc bundle must fail verification");
    assert!(
        matches!(err, Error::Signature(ref msg) if msg.contains("deep verification failed")),
        "unexpected error for tampered bundle: {err:?}"
    );
}

#[cfg(all(feature = "native-installer", target_os = "macos"))]
#[test]
fn elevated_macos_replace_script_stages_securely_verifies_codesign_and_swaps_atomically() {
    use std::path::Path;
    use std::process::Command;

    use crate::installer::macos::MacosInstaller;

    let src = Path::new("/tmp/stage dir/O'Brien New.app");
    let dst = Path::new("/Applications/O'Brien App.app");
    let designated =
        r#"identifier "com.example.o'brien" and certificate leaf[subject.OU] = TEAM123"#;

    let designated_script = MacosInstaller::build_elevated_replace_script(
        src,
        dst,
        &MacosSigningRequirement::Designated(designated.into()),
    );
    assert!(designated_script.contains("umask 077"));
    assert!(
        designated_script.contains("/usr/bin/mktemp -d '/Applications/.updater-plus-stage.XXXXXX'")
    );
    assert!(designated_script.contains("/bin/chmod 700 \"$stage\""));
    assert!(designated_script.contains("backup=\"$stage/backup.app\""));
    assert!(designated_script.contains("/usr/bin/codesign --verify --deep --strict \"$staged\""));
    assert!(designated_script.contains(
        r#"/usr/bin/codesign --verify --strict -R 'identifier "com.example.o'\''brien" and certificate leaf[subject.OU] = TEAM123' "$staged""#
    ));
    assert!(designated_script.contains("/usr/sbin/chown -Rh \"$owner\" \"$staged\""));

    let adhoc_script =
        MacosInstaller::build_elevated_replace_script(src, dst, &MacosSigningRequirement::AdHoc);
    assert!(adhoc_script.contains("/usr/bin/codesign --verify --deep --strict \"$staged\""));
    assert!(!adhoc_script.contains("/usr/bin/codesign --verify --strict -R "));

    let unsigned_script =
        MacosInstaller::build_elevated_replace_script(src, dst, &MacosSigningRequirement::Unsigned);
    assert!(!unsigned_script.contains("/usr/bin/codesign"));

    // Verify every generated variant is syntactically valid POSIX sh on macOS.
    for script in [&designated_script, &adhoc_script, &unsigned_script] {
        let syntax = Command::new("/bin/sh")
            .args(["-n", "-c", script])
            .output()
            .expect("invoke sh -n");
        assert!(
            syntax.status.success(),
            "generated elevated script failed sh -n: {}\nscript: {script}",
            String::from_utf8_lossy(&syntax.stderr)
        );
    }

    // Execute failing codesign scripts first on an unsigned bundle to verify failure leaves
    // target_app untouched and cleans up the staging directory via the EXIT trap.
    let temp = tempfile::tempdir().expect("temp dir");
    let target_app = temp.path().join("My's App.app");
    let new_app = temp.path().join("staging").join("My's App.app");
    std::fs::create_dir_all(target_app.join("Contents/MacOS")).expect("mkdir old");
    std::fs::create_dir_all(new_app.join("Contents/MacOS")).expect("mkdir new");
    std::fs::write(target_app.join("Contents/MacOS/bin"), b"old-binary").expect("write old");
    std::fs::write(new_app.join("Contents/MacOS/bin"), b"new-binary").expect("write new");

    let list_temp = || {
        let mut entries: Vec<String> = std::fs::read_dir(temp.path())
            .expect("read temp dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        entries.sort();
        entries
    };

    for req in [
        MacosSigningRequirement::AdHoc,
        MacosSigningRequirement::Designated(designated.into()),
    ] {
        let fail_script =
            MacosInstaller::build_elevated_replace_script(&new_app, &target_app, &req);
        let fail_out = Command::new("/bin/sh")
            .args(["-c", &fail_script])
            .output()
            .expect("execute failing codesign swap script");
        assert!(
            !fail_out.status.success(),
            "unsigned bundle must fail codesign verification for {req:?}"
        );
        assert_eq!(
            std::fs::read(target_app.join("Contents/MacOS/bin")).expect("read preserved"),
            b"old-binary"
        );
        assert_eq!(
            list_temp(),
            vec!["My's App.app", "staging"],
            "EXIT trap must clean up staging directory on codesign failure"
        );
    }

    // Execute the Unsigned happy-path swap script end to end and verify cleanup.
    let run_script = MacosInstaller::build_elevated_replace_script(
        &new_app,
        &target_app,
        &MacosSigningRequirement::Unsigned,
    );
    let output = Command::new("/bin/sh")
        .args(["-c", &run_script])
        .output()
        .expect("execute swap script");
    assert!(
        output.status.success(),
        "swap script failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(target_app.join("Contents/MacOS/bin")).expect("read swapped"),
        b"new-binary"
    );
    assert_eq!(
        list_temp(),
        vec!["My's App.app", "staging"],
        "EXIT trap must clean up staging and backup directory"
    );
}
