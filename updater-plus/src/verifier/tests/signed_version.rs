use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

use super::{KNOWN_PAYLOAD, KNOWN_SHA512, TEST_PAYLOAD_SHA512};
use crate::Error;
use crate::verifier::{ArtifactVerifier, VerifyExpectation, VerifyPolicy};

const BLAKE2B_512_TEST: [u8; 64] = [
    0xa7, 0x10, 0x79, 0xd4, 0x28, 0x53, 0xde, 0xa2, 0x6e, 0x45, 0x30, 0x04, 0x33, 0x86, 0x70, 0xa5,
    0x38, 0x14, 0xb7, 0x81, 0x37, 0xff, 0xbe, 0xd0, 0x76, 0x03, 0xa4, 0x1d, 0x76, 0xa4, 0x83, 0xaa,
    0x9b, 0xc3, 0x3b, 0x58, 0x2f, 0x77, 0xd3, 0x0a, 0x65, 0xe6, 0xf2, 0x9a, 0x89, 0x6c, 0x04, 0x11,
    0xf3, 0x83, 0x12, 0xe1, 0xd6, 0x6e, 0x0b, 0xf1, 0x63, 0x86, 0xc8, 0x6a, 0x89, 0xbe, 0xa5, 0x72,
];

fn make_versioned_minisign(prehashed: bool, trusted_comment: &str) -> (String, String) {
    let secret = [0x42; 32];
    let public_key = crown::ed25519::public_from_secret(&secret);
    let key_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

    let mut pub_bin = Vec::with_capacity(42);
    pub_bin.extend_from_slice(b"Ed");
    pub_bin.extend_from_slice(&key_id);
    pub_bin.extend_from_slice(&public_key);
    let pubkey_text = format!(
        "untrusted comment: minisign public key\n{}",
        STANDARD.encode(&pub_bin)
    );

    let (alg, message): (&[u8; 2], &[u8]) = if prehashed {
        (b"ED", &BLAKE2B_512_TEST)
    } else {
        (b"Ed", b"test")
    };
    let sig_bytes = crown::ed25519::sign(&secret, message);
    let mut sig_bin = Vec::with_capacity(74);
    sig_bin.extend_from_slice(alg);
    sig_bin.extend_from_slice(&key_id);
    sig_bin.extend_from_slice(&sig_bytes);

    let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
    global_msg.extend_from_slice(&sig_bytes);
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_sig = crown::ed25519::sign(&secret, &global_msg);

    let sig_text = format!(
        "untrusted comment: minisign signature\n{}\ntrusted comment: {trusted_comment}\n{}",
        STANDARD.encode(&sig_bin),
        STANDARD.encode(global_sig),
    );
    (STANDARD.encode(pubkey_text), STANDARD.encode(sig_text))
}

#[test]
fn enforces_signed_version_match_and_rejects_replay_across_prehashed_and_legacy_modes() {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), b"test").expect("write");

    for prehashed in [true, false] {
        let (pubkey, sig) =
            make_versioned_minisign(prehashed, "timestamp:1700000000\tfile:test\tversion:1.2.0");

        ArtifactVerifier::verify_file(
            file.path(),
            &VerifyExpectation {
                sha512: Some(TEST_PAYLOAD_SHA512.into()),
                sha256: None,
                pubkey: Some(pubkey.clone()),
                signature: Some(sig.clone()),
                announced_version: "v1.2.0".into(),
                require_signed_version: true,
            },
        )
        .expect("matching signed version must pass end-to-end verification");

        let replay_err = ArtifactVerifier::verify_file(
            file.path(),
            &VerifyExpectation {
                sha512: Some(TEST_PAYLOAD_SHA512.into()),
                sha256: None,
                pubkey: Some(pubkey),
                signature: Some(sig),
                announced_version: "1.3.0".into(),
                require_signed_version: true,
            },
        )
        .expect_err("valid signature for older version must fail replay check");
        assert!(matches!(
            replay_err,
            Error::SignedVersionMismatch { ref signed, ref announced }
                if signed == "1.2.0" && announced == "1.3.0"
        ));
    }
}

#[test]
fn hardens_signed_version_token_edge_cases_and_sha512_encodings() {
    // CRLF trailing whitespace on version token is trimmed cleanly.
    ArtifactVerifier::verify_signed_version("timestamp:1\tversion:1.2.3\r", "1.2.3", true)
        .expect("CRLF version token");
    // Whitespace-only `version:   ` must be treated as missing rather than matching blank announced.
    assert!(matches!(
        ArtifactVerifier::verify_signed_version("timestamp:1\tversion:   ", "   ", true),
        Err(Error::MissingSignedVersion)
    ));
    // Valid signed version against blank announced version must fail closed.
    assert!(matches!(
        ArtifactVerifier::verify_signed_version("timestamp:1\tversion:1.2.3", "   ", false),
        Err(Error::SignedVersionMismatch { .. })
    ));
    // Conflicting duplicate `version:` tokens in trusted comment must fail closed with Signature.
    assert!(matches!(
        ArtifactVerifier::verify_signed_version(
            "timestamp:1\tversion:1.0.0\tversion:2.0.0",
            "1.0.0",
            true
        ),
        Err(Error::Signature(ref msg)) if msg.contains("conflicting version")
    ));
    assert!(matches!(
        ArtifactVerifier::verify_signed_version(
            "timestamp:1\tversion:1.0.0\tversion:   ",
            "1.0.0",
            true
        ),
        Err(Error::Signature(ref msg)) if msg.contains("conflicting version")
    ));
    // Identical duplicate `version:` tokens are unambiguous and accepted.
    ArtifactVerifier::verify_signed_version("version:1.0.0\tversion:1.0.0", "1.0.0", true)
        .expect("identical duplicate version tokens");

    // SHA-512 accepts standard base64, unpadded base64, SRI/colon prefixes, and hex.
    let raw_digest: [u8; 64] = STANDARD
        .decode(KNOWN_SHA512)
        .expect("decode b64")
        .try_into()
        .expect("64 bytes");
    let unpadded = STANDARD_NO_PAD.encode(raw_digest);
    let hex_lower = crate::blockmap::encode_hex(&raw_digest);
    let hex_upper = hex_lower.to_ascii_uppercase();

    for accepted in [
        KNOWN_SHA512.to_string(),
        unpadded,
        format!("sha512-{KNOWN_SHA512}"),
        format!("SHA512:{KNOWN_SHA512}"),
        hex_lower.clone(),
        hex_upper,
        format!("sha512:{hex_lower}"),
    ] {
        ArtifactVerifier::verify_reader(
            std::io::Cursor::new(KNOWN_PAYLOAD),
            &VerifyPolicy::sha512(&accepted).to_expectation(),
        )
        .unwrap_or_else(|e| panic!("expected SHA-512 '{accepted}' to verify: {e}"));
    }

    // Mismatched 128-char hex SHA-512 formats `actual` as hex in ChecksumMismatch.
    let wrong_hex = "0".repeat(128);
    let hex_err = ArtifactVerifier::verify_reader(
        std::io::Cursor::new(KNOWN_PAYLOAD),
        &VerifyPolicy::sha512(&wrong_hex).to_expectation(),
    )
    .expect_err("wrong hex sha512 must fail");
    assert!(matches!(
        hex_err,
        Error::ChecksumMismatch { ref expected, ref actual }
            if expected == &wrong_hex && actual == &hex_lower
    ));
}
