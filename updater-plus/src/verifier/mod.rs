use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crown::core::CoreWrite;
use crown::hash::Hash;
use crown::hash::sha256::{Sha256, new256, sum256};
use crown::hash::sha512::{Sha512, new512, sum512};
use minisign_verify::{PublicKey, Signature, StreamVerifier};
use semver::Version;

use crate::{Error, Result};

mod digest;
mod policy;
#[cfg(test)]
mod tests;

pub use policy::{Checksum, VerifyExpectation, VerifyPolicy};

const STREAM_BUFFER_BYTES: usize = 256 * 1024;
const MAX_LEGACY_MINISIGN_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Default)]
struct StreamSinks<'a> {
    sha512: Option<Sha512<64>>,
    sha256: Option<Sha256<32, false>>,
    minisign: Option<(&'a Signature, StreamVerifier<'a>)>,
}

/// Streaming artifact verifier supporting SHA-512, SHA-256, and minisign signatures in a single pass.
pub struct ArtifactVerifier;

impl ArtifactVerifier {
    /// Computes the base64-encoded SHA-512 digest of a file on disk via streaming I/O.
    pub fn sha512_file(path: &Path) -> Result<String> {
        let reader = BufReader::with_capacity(STREAM_BUFFER_BYTES, File::open(path)?);
        let mut sinks = StreamSinks {
            sha512: Some(new512()),
            ..Default::default()
        };
        Self::stream_reader(reader, &mut sinks)?;
        let mut hasher = sinks.sha512.expect("sha512 sink initialized");
        Ok(STANDARD.encode(hasher.sum()))
    }

    /// Computes the base64-encoded SHA-512 digest of an in-memory byte slice.
    pub fn sha512_bytes(data: &[u8]) -> String {
        STANDARD.encode(sum512(data))
    }

    /// Computes the lowercase hex-encoded SHA-256 digest of a file on disk via streaming I/O.
    pub fn sha256_file(path: &Path) -> Result<String> {
        let reader = BufReader::with_capacity(STREAM_BUFFER_BYTES, File::open(path)?);
        let mut sinks = StreamSinks {
            sha256: Some(new256()),
            ..Default::default()
        };
        Self::stream_reader(reader, &mut sinks)?;
        let mut hasher = sinks.sha256.expect("sha256 sink initialized");
        Ok(digest::encode_hex(&hasher.sum()))
    }

    /// Computes the lowercase hex-encoded SHA-256 digest of an in-memory byte slice.
    pub fn sha256_bytes(data: &[u8]) -> String {
        digest::encode_hex(&sum256(data))
    }

    /// Validates a file on disk against all configured checksum and signature expectations.
    ///
    /// Fails closed with [`Error::InvalidConfig`] when none of SHA-512, SHA-256, or minisign
    /// public key is configured.
    pub fn verify_file(path: &Path, expectation: &VerifyExpectation) -> Result<()> {
        let policy = VerifyPolicy::from_expectation(expectation)?;
        Self::verify_file_with_policy(path, &policy)
    }

    /// Validates a file on disk against a fail-closed [`VerifyPolicy`] using streaming I/O.
    pub fn verify_file_with_policy(path: &Path, policy: &VerifyPolicy) -> Result<()> {
        let expectation = policy.validated_expectation()?;
        let decoded = Self::decode_expectation_minisign(&expectation)?;
        let reader = BufReader::with_capacity(STREAM_BUFFER_BYTES, File::open(path)?);
        Self::verify_decoded_reader(reader, decoded.as_ref(), &expectation)
    }

    /// Validates a buffered byte stream against all configured checksum and signature expectations.
    ///
    /// Fails closed with [`Error::InvalidConfig`] when none of SHA-512, SHA-256, or minisign
    /// public key is configured.
    pub fn verify_reader<R: BufRead>(reader: R, expectation: &VerifyExpectation) -> Result<()> {
        let policy = VerifyPolicy::from_expectation(expectation)?;
        Self::verify_reader_with_policy(reader, &policy)
    }

    /// Validates a buffered byte stream against a fail-closed [`VerifyPolicy`] in a single pass.
    pub fn verify_reader_with_policy<R: BufRead>(reader: R, policy: &VerifyPolicy) -> Result<()> {
        let expectation = policy.validated_expectation()?;
        let decoded = Self::decode_expectation_minisign(&expectation)?;
        Self::verify_decoded_reader(reader, decoded.as_ref(), &expectation)
    }

    fn verify_decoded_reader<R: BufRead>(
        reader: R,
        minisign: Option<&(PublicKey, Signature)>,
        expectation: &VerifyExpectation,
    ) -> Result<()> {
        fn verify_legacy_reader<R: BufRead>(
            mut reader: R,
            minisign: (&PublicKey, &Signature),
            expectation: &VerifyExpectation,
        ) -> Result<()> {
            let (public_key, signature) = minisign;
            tracing::warn!(
                "minisign signature uses legacy non-prehashed mode; falling back to bounded buffered verification"
            );
            let mut data = Vec::new();
            reader
                .by_ref()
                .take(MAX_LEGACY_MINISIGN_BYTES + 1)
                .read_to_end(&mut data)?;
            if data.len() as u64 > MAX_LEGACY_MINISIGN_BYTES {
                return Err(Error::Signature(format!(
                    "legacy non-prehashed minisign verification exceeds {} MiB limit; sign with prehashed minisign (-H)",
                    MAX_LEGACY_MINISIGN_BYTES / (1024 * 1024)
                )));
            }
            if let Some(expected) = expectation.sha512.as_deref() {
                digest::check_sha512(expected, sum512(&data))?;
            }
            if let Some(expected) = expectation.sha256.as_deref() {
                digest::check_sha256(expected, sum256(&data))?;
            }
            public_key.verify(&data, signature, true).map_err(|error| {
                Error::Signature(format!("minisign verification failed: {error}"))
            })?;
            ArtifactVerifier::verify_signed_version(
                signature.trusted_comment(),
                &expectation.announced_version,
                expectation.require_signed_version,
            )
        }

        let stream_verifier = if let Some((public_key, signature)) = minisign {
            match public_key.verify_stream(signature) {
                Ok(verifier) => Some((signature, verifier)),
                Err(minisign_verify::Error::UnsupportedLegacyMode) => {
                    return verify_legacy_reader(reader, (public_key, signature), expectation);
                }
                Err(error) => {
                    return Err(Error::Signature(format!(
                        "minisign verification failed: {error}"
                    )));
                }
            }
        } else {
            None
        };

        let mut sinks = StreamSinks {
            sha512: expectation.sha512.as_ref().map(|_| new512()),
            sha256: expectation.sha256.as_ref().map(|_| new256()),
            minisign: stream_verifier,
        };
        Self::stream_reader(reader, &mut sinks)?;

        if let (Some(expected), Some(mut hasher)) = (expectation.sha512.as_deref(), sinks.sha512) {
            digest::check_sha512(expected, hasher.sum())?;
        }

        if let (Some(expected), Some(mut hasher)) = (expectation.sha256.as_deref(), sinks.sha256) {
            digest::check_sha256(expected, hasher.sum())?;
        }

        if let Some((signature, mut verifier)) = sinks.minisign {
            verifier.finalize().map_err(|error| {
                Error::Signature(format!("minisign verification failed: {error}"))
            })?;
            Self::verify_signed_version(
                signature.trusted_comment(),
                &expectation.announced_version,
                expectation.require_signed_version,
            )?;
        }

        Ok(())
    }

    fn decode_expectation_minisign(
        expectation: &VerifyExpectation,
    ) -> Result<Option<(PublicKey, Signature)>> {
        fn decode_base64_utf8(encoded: &str, field: &str) -> Result<String> {
            let raw = STANDARD
                .decode(encoded.trim())
                .map_err(|error| Error::Signature(format!("invalid base64 {field}: {error}")))?;
            String::from_utf8(raw)
                .map_err(|error| Error::Signature(format!("non-utf8 {field}: {error}")))
        }

        let Some(pubkey_b64) = expectation.pubkey.as_deref() else {
            return Ok(None);
        };
        let signature_b64 = expectation
            .signature
            .as_deref()
            .ok_or_else(|| Error::Signature("missing signature for configured pubkey".into()))?;
        let pubkey_text = decode_base64_utf8(pubkey_b64, "pubkey")?;
        let sig_text = decode_base64_utf8(signature_b64, "signature")?;
        let public_key = PublicKey::decode(&pubkey_text)
            .map_err(|error| Error::Signature(format!("invalid minisign pubkey: {error}")))?;
        let signature = Signature::decode(&sig_text)
            .map_err(|error| Error::Signature(format!("invalid minisign signature: {error}")))?;
        Ok(Some((public_key, signature)))
    }

    fn stream_reader<R: BufRead>(mut reader: R, sinks: &mut StreamSinks<'_>) -> Result<()> {
        loop {
            let chunk = match reader.fill_buf() {
                Ok([]) => break,
                Ok(chunk) => chunk,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            if let Some(hasher) = sinks.sha512.as_mut() {
                hasher.write_all(chunk).expect("sha512 write is infallible");
            }
            if let Some(hasher) = sinks.sha256.as_mut() {
                hasher.write_all(chunk).expect("sha256 write is infallible");
            }
            if let Some((_, verifier)) = sinks.minisign.as_mut() {
                verifier.update(chunk);
            }
            let consumed = chunk.len();
            reader.consume(consumed);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn extract_signed_version(trusted_comment: &str) -> Option<&str> {
        Self::extract_checked_signed_version(trusted_comment)
            .ok()
            .flatten()
    }

    fn extract_checked_signed_version(trusted_comment: &str) -> Result<Option<&str>> {
        let mut found: Option<&str> = None;
        for token in trusted_comment.split('\t') {
            let Some(raw_ver) = token.strip_prefix("version:") else {
                continue;
            };
            let trimmed = raw_ver.trim();
            if trimmed.is_empty() {
                if found.is_some() {
                    return Err(Error::Signature(
                        "minisign trusted comment contains conflicting version tokens".into(),
                    ));
                }
                continue;
            }
            if let Some(prev) = found
                && prev != trimmed
            {
                return Err(Error::Signature(
                    "minisign trusted comment contains conflicting version tokens".into(),
                ));
            }
            found = Some(trimmed);
        }
        Ok(found)
    }

    pub(crate) fn verify_signed_version(
        trusted_comment: &str,
        announced_version: &str,
        require_signed_version: bool,
    ) -> Result<()> {
        let Some(signed) = Self::extract_checked_signed_version(trusted_comment)? else {
            return if require_signed_version {
                Err(Error::MissingSignedVersion)
            } else {
                Ok(())
            };
        };

        let announced = announced_version.trim();
        if announced.is_empty() {
            return Err(Error::SignedVersionMismatch {
                signed: signed.to_string(),
                announced: announced_version.to_string(),
            });
        }

        let matches = match (
            Version::from_str(signed.trim_start_matches('v')),
            Version::from_str(announced.trim_start_matches('v')),
        ) {
            (Ok(signed_ver), Ok(announced_ver)) => signed_ver == announced_ver,
            _ => signed == announced,
        };

        if matches {
            Ok(())
        } else {
            Err(Error::SignedVersionMismatch {
                signed: signed.to_string(),
                announced: announced.to_string(),
            })
        }
    }
}
