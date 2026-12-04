use std::io::{self, BufReader};
use std::rc::Rc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::minisign::{
    LEGACY_TEST_SIG, PREHASHED_TEST_SIG, TEST_PUBKEY, is_minisign_verify_failure,
};
use super::{
    ChunkedBufReader, KNOWN_PAYLOAD, ReadStats, TAMPERED_PAYLOAD_SHA512, TEST_PAYLOAD_SHA512,
};
use crate::Error;
use crate::verifier::{ArtifactVerifier, Checksum, VerifyExpectation, VerifyPolicy};

// Independent FIPS 180-4 SHA-256 test vectors (computed outside `crown`).
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ABC_SHA256_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const KNOWN_SHA256_HEX: &str = "3642bddde250c358f2483885a6acca03727fdd3016829316cf0897e691453373";
const KNOWN_SHA256_B64: &str = "NkK93eJQw1jySDiFpqzKA3J/3TAWgpMWzwiX5pFFM3M=";
const LARGE_SHA256_HEX: &str = "7db7de02805282d3332a52410cd586f9a7be3bf46702b8be91b8779b8593a477";
const TEST_SHA256_HEX: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const TEST_SHA256_B64: &str = "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=";
const TAMPERED_SHA256_HEX: &str =
    "d121be3103007b41edf96f8262925f8c7d61894afe9a041843b631f69445bc57";
const TAMPERED_SHA256_B64: &str = "0SG+MQMAe0Ht+W+CYpJfjH1hiUr+mgQYQ7Yx9pRFvFc=";

#[test]
fn verifies_streaming_sha256_formats_empty_and_multi_buffer_files() {
    assert_eq!(ArtifactVerifier::sha256_bytes(b"abc"), ABC_SHA256_HEX);
    assert_eq!(
        ArtifactVerifier::sha256_bytes(KNOWN_PAYLOAD),
        KNOWN_SHA256_HEX
    );

    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), KNOWN_PAYLOAD).expect("write known");
    assert_eq!(
        ArtifactVerifier::sha256_file(file.path()).expect("sha256 file"),
        KNOWN_SHA256_HEX
    );

    // Accept hex (lower/upper), optional case-insensitive `sha256:` prefix, and padded/unpadded base64.
    let unpadded_b64 = KNOWN_SHA256_B64.trim_end_matches('=');
    for accepted in [
        KNOWN_SHA256_HEX.to_string(),
        KNOWN_SHA256_HEX.to_ascii_uppercase(),
        format!("sha256:{KNOWN_SHA256_HEX}"),
        format!("SHA256:{}", KNOWN_SHA256_HEX.to_ascii_uppercase()),
        format!("  sha256: {KNOWN_SHA256_HEX}\n"),
        KNOWN_SHA256_B64.to_string(),
        unpadded_b64.to_string(),
        format!("sha256:{KNOWN_SHA256_B64}"),
    ] {
        ArtifactVerifier::verify_file_with_policy(file.path(), &VerifyPolicy::sha256(&accepted))
            .unwrap_or_else(|err| panic!("expected accepted sha256 '{accepted}', got {err:?}"));
    }

    // Mismatched hex reports lowercase hex `actual`; mismatched base64 reports base64 `actual`.
    let wrong_hex = ArtifactVerifier::verify_file_with_policy(
        file.path(),
        &VerifyPolicy::sha256(TAMPERED_SHA256_HEX),
    )
    .expect_err("wrong hex must fail");
    assert!(matches!(
        wrong_hex,
        Error::ChecksumMismatch { ref expected, ref actual }
            if expected == TAMPERED_SHA256_HEX && actual == KNOWN_SHA256_HEX
    ));

    for wrong_b64_input in [
        TAMPERED_SHA256_B64,
        TAMPERED_SHA256_B64.trim_end_matches('='),
    ] {
        let wrong_b64 = ArtifactVerifier::verify_file_with_policy(
            file.path(),
            &VerifyPolicy::sha256(wrong_b64_input),
        )
        .expect_err("wrong base64 must fail");
        assert!(matches!(
            wrong_b64,
            Error::ChecksumMismatch { ref expected, ref actual }
                if expected == wrong_b64_input && actual == KNOWN_SHA256_B64
        ));
    }

    // Malformed digests (including mid-char UTF-8 boundary at byte 7 and 43/44-char base64 edge cases).
    let short_hex = &KNOWN_SHA256_HEX[..63];
    let long_hex = format!("{KNOWN_SHA256_HEX}0");
    let non_hex_64 = "z".repeat(64);
    let b64_31_bytes = STANDARD.encode([0x11u8; 31]);
    let b64_33_bytes = STANDARD.encode([0x11u8; 33]);
    let bad_b64_44 = "!".repeat(44);
    let bad_b64_43 = "!".repeat(43);
    for malformed in [
        "not-a-digest",
        "sha256:",
        "校验和sha256",
        "abcde🚀",
        short_hex,
        long_hex.as_str(),
        non_hex_64.as_str(),
        b64_31_bytes.as_str(),
        b64_33_bytes.as_str(),
        bad_b64_44.as_str(),
        bad_b64_43.as_str(),
    ] {
        let err = ArtifactVerifier::verify_file_with_policy(
            file.path(),
            &VerifyPolicy::sha256(malformed),
        )
        .expect_err("malformed sha256 must fail");
        assert!(
            matches!(
                err,
                Error::ChecksumMismatch { ref expected, ref actual }
                    if expected == malformed && actual == KNOWN_SHA256_HEX
            ),
            "unexpected error for malformed '{malformed}': {err:?}"
        );
    }

    // Empty file and multi-buffer (> 256 KiB) streaming coverage.
    std::fs::write(file.path(), b"").expect("write empty");
    assert_eq!(
        ArtifactVerifier::sha256_file(file.path()).expect("empty sha256"),
        EMPTY_SHA256_HEX
    );
    ArtifactVerifier::verify_file_with_policy(file.path(), &VerifyPolicy::sha256(EMPTY_SHA256_HEX))
        .expect("empty sha256 verifies");

    let large: Vec<u8> = (0..600 * 1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(file.path(), &large).expect("write large");
    assert_eq!(
        ArtifactVerifier::sha256_file(file.path()).expect("large sha256"),
        LARGE_SHA256_HEX
    );
    ArtifactVerifier::verify_file_with_policy(file.path(), &VerifyPolicy::sha256(LARGE_SHA256_HEX))
        .expect("multi-buffer file sha256 verifies");

    let stats = Rc::new(ReadStats::default());
    let mut chunked_large = ChunkedBufReader::new(&large, &stats);
    chunked_large.max_chunk = 4096;
    ArtifactVerifier::verify_reader_with_policy(
        chunked_large,
        &VerifyPolicy::sha256(LARGE_SHA256_HEX),
    )
    .expect("chunked streaming sha256 verifies");
    assert_eq!(stats.bytes_consumed.get(), large.len());
    assert!(stats.fill_buf_calls.get() >= 150);
    assert_eq!(stats.read_calls.get(), 0);

    let missing = tempfile::tempdir()
        .expect("temp dir")
        .path()
        .join("missing.bin");
    assert!(matches!(
        ArtifactVerifier::sha256_file(&missing),
        Err(Error::Io(ref err)) if err.kind() == io::ErrorKind::NotFound
    ));
}

#[test]
fn verifies_sha256_in_single_streaming_pass_with_sha512_and_minisign() {
    let pubkey_b64 = STANDARD.encode(TEST_PUBKEY);
    let sig_b64 = STANDARD.encode(PREHASHED_TEST_SIG);
    let legacy_sig_b64 = STANDARD.encode(LEGACY_TEST_SIG);

    let policy = VerifyPolicy::Both {
        checksum: Checksum::Both {
            sha512: TEST_PAYLOAD_SHA512.into(),
            sha256: TEST_SHA256_B64.into(),
        },
        pubkey: pubkey_b64.clone(),
        signature: sig_b64.clone(),
        announced_version: "1.0.0".into(),
        require_signed_version: false,
    };
    assert_eq!(
        policy.checksum().and_then(Checksum::sha512),
        Some(TEST_PAYLOAD_SHA512)
    );
    assert_eq!(
        policy.checksum().and_then(Checksum::sha256),
        Some(TEST_SHA256_B64)
    );

    let stats = Rc::new(ReadStats::default());
    let mut reader = ChunkedBufReader::new(b"test", &stats);
    reader.interrupt_once = true;
    ArtifactVerifier::verify_reader_with_policy(reader, &policy)
        .expect("single-pass combined SHA-512 + SHA-256 + minisign passes");
    assert!(stats.interrupted_hit.get());
    assert_eq!(stats.bytes_consumed.get(), b"test".len());
    assert!(stats.fill_buf_calls.get() > 1);
    assert_eq!(stats.read_calls.get(), 0);

    // Valid SHA-512 + valid minisign + wrong SHA-256 must fail on SHA-256 mismatch.
    let bad_sha256 = ArtifactVerifier::verify_reader(
        BufReader::new(b"test".as_slice()),
        &VerifyExpectation {
            sha512: Some(TEST_PAYLOAD_SHA512.into()),
            sha256: Some(TAMPERED_SHA256_HEX.into()),
            pubkey: Some(pubkey_b64.clone()),
            signature: Some(sig_b64.clone()),
            announced_version: "1.0.0".into(),
            require_signed_version: false,
        },
    )
    .expect_err("wrong sha256 must fail even when sha512 and minisign pass");
    assert!(matches!(
        bad_sha256,
        Error::ChecksumMismatch { ref expected, ref actual }
            if expected == TAMPERED_SHA256_HEX && actual == TEST_SHA256_HEX
    ));

    // Wrong SHA-512 + valid SHA-256 + valid minisign must still fail on SHA-512 in both streaming and legacy modes.
    for sig in [&sig_b64, &legacy_sig_b64] {
        let bad_sha512 = ArtifactVerifier::verify_reader(
            BufReader::new(b"test".as_slice()),
            &VerifyExpectation {
                sha512: Some(TAMPERED_PAYLOAD_SHA512.into()),
                sha256: Some(TEST_SHA256_HEX.into()),
                pubkey: Some(pubkey_b64.clone()),
                signature: Some(sig.clone()),
                announced_version: "1.0.0".into(),
                require_signed_version: false,
            },
        )
        .expect_err("wrong sha512 must fail even when sha256 and minisign pass");
        assert!(matches!(
            bad_sha512,
            Error::ChecksumMismatch { ref expected, ref actual }
                if expected == TAMPERED_PAYLOAD_SHA512 && actual == TEST_PAYLOAD_SHA512
        ));
    }

    // Valid SHA-256 + tampered signature fails on minisign verification.
    let bad_sig = ArtifactVerifier::verify_reader(
        BufReader::new(b"tampered".as_slice()),
        &VerifyExpectation {
            sha256: Some(TAMPERED_SHA256_HEX.into()),
            pubkey: Some(pubkey_b64.clone()),
            signature: Some(sig_b64),
            announced_version: "1.0.0".into(),
            require_signed_version: false,
            ..Default::default()
        },
    )
    .expect_err("matching sha256 with invalid minisign must fail");
    assert!(is_minisign_verify_failure(&bad_sig), "got {bad_sig:?}");

    // Legacy non-prehashed minisign path also enforces SHA-256.
    ArtifactVerifier::verify_reader(
        BufReader::new(b"test".as_slice()),
        &VerifyExpectation {
            sha256: Some(TEST_SHA256_HEX.into()),
            pubkey: Some(pubkey_b64.clone()),
            signature: Some(legacy_sig_b64.clone()),
            announced_version: "1.0.0".into(),
            require_signed_version: false,
            ..Default::default()
        },
    )
    .expect("legacy minisign + matching sha256 passes");

    let legacy_bad_sha256 = ArtifactVerifier::verify_reader(
        BufReader::new(b"test".as_slice()),
        &VerifyExpectation {
            sha256: Some(TAMPERED_SHA256_HEX.into()),
            pubkey: Some(pubkey_b64),
            signature: Some(legacy_sig_b64),
            announced_version: "1.0.0".into(),
            require_signed_version: false,
            ..Default::default()
        },
    )
    .expect_err("legacy minisign + wrong sha256 must fail");
    assert!(matches!(
        legacy_bad_sha256,
        Error::ChecksumMismatch { ref expected, ref actual }
            if expected == TAMPERED_SHA256_HEX && actual == TEST_SHA256_HEX
    ));
}

#[test]
fn fails_closed_on_blank_sha256_policy_and_propagates_stream_io_errors() {
    let missing = tempfile::tempdir()
        .expect("temp dir")
        .path()
        .join("must-not-be-opened.bin");

    let pubkey_b64 = STANDARD.encode(TEST_PUBKEY);
    let sig_b64 = STANDARD.encode(PREHASHED_TEST_SIG);

    // Fully blank AND partially blank VerifyPolicy variants must fail closed without silently dropping any check.
    for blank_policy in [
        VerifyPolicy::sha256(""),
        VerifyPolicy::sha256("   \t\n "),
        VerifyPolicy::Checksum(Checksum::Both {
            sha512: "  ".into(),
            sha256: "\t".into(),
        }),
        VerifyPolicy::Checksum(Checksum::Both {
            sha512: TEST_PAYLOAD_SHA512.into(),
            sha256: "   ".into(),
        }),
        VerifyPolicy::Checksum(Checksum::Both {
            sha512: "".into(),
            sha256: TEST_SHA256_HEX.into(),
        }),
        VerifyPolicy::Both {
            checksum: Checksum::Sha256("   ".into()),
            pubkey: pubkey_b64.clone(),
            signature: sig_b64.clone(),
            announced_version: "1.0.0".into(),
            require_signed_version: false,
        },
        VerifyPolicy::Both {
            checksum: Checksum::Sha256(TEST_SHA256_HEX.into()),
            pubkey: "  ".into(),
            signature: sig_b64,
            announced_version: "1.0.0".into(),
            require_signed_version: false,
        },
    ] {
        let stats = Rc::new(ReadStats::default());
        let reader_err = ArtifactVerifier::verify_reader_with_policy(
            ChunkedBufReader::new(b"ignored", &stats),
            &blank_policy,
        )
        .expect_err("blank sha256 policy must fail closed on verify_reader_with_policy");
        assert!(matches!(reader_err, Error::InvalidConfig(_)));
        assert_eq!(stats.fill_buf_calls.get(), 0);
        assert_eq!(stats.read_calls.get(), 0);

        let file_err = ArtifactVerifier::verify_file_with_policy(&missing, &blank_policy)
            .expect_err("blank sha256 policy must fail closed before opening file");
        assert!(matches!(file_err, Error::InvalidConfig(_)));
    }

    let blank_sig_policy = VerifyPolicy::Both {
        checksum: Checksum::Sha256(TEST_SHA256_HEX.into()),
        pubkey: pubkey_b64,
        signature: "   ".into(),
        announced_version: "1.0.0".into(),
        require_signed_version: false,
    };
    assert!(matches!(
        ArtifactVerifier::verify_file_with_policy(&missing, &blank_sig_policy),
        Err(Error::Signature(ref msg)) if msg.contains("missing signature")
    ));

    let stats = Rc::new(ReadStats::default());
    let mut failing_reader = ChunkedBufReader::new(b"test", &stats);
    failing_reader.fail_after = Some(2);
    let io_err = ArtifactVerifier::verify_reader_with_policy(
        failing_reader,
        &VerifyPolicy::sha256(TEST_SHA256_HEX),
    )
    .expect_err("non-EINTR stream error must abort sha256 verification");
    assert!(matches!(io_err, Error::Io(ref err) if err.kind() == io::ErrorKind::BrokenPipe));

    assert_eq!(
        VerifyPolicy::from_expectation(&VerifyExpectation {
            sha256: Some(format!("  {TEST_SHA256_HEX}  ")),
            ..Default::default()
        })
        .expect("sha256 policy"),
        VerifyPolicy::sha256(TEST_SHA256_HEX)
    );
    assert_eq!(
        VerifyPolicy::from_expectation(&VerifyExpectation {
            sha512: Some(TEST_PAYLOAD_SHA512.into()),
            sha256: Some(TEST_SHA256_HEX.into()),
            ..Default::default()
        })
        .expect("combined checksum policy"),
        VerifyPolicy::Checksum(Checksum::Both {
            sha512: TEST_PAYLOAD_SHA512.into(),
            sha256: TEST_SHA256_HEX.into(),
        })
    );
}
