use crate::{Error, Result};

/// Expected integrity and authenticity parameters for a downloaded update artifact.
#[derive(Debug, Clone, Default)]
pub struct VerifyExpectation {
    /// Optional base64-encoded SHA-512 checksum.
    pub sha512: Option<String>,
    /// Optional hex (with optional `sha256:` prefix) or base64-encoded SHA-256 checksum.
    pub sha256: Option<String>,
    /// Optional base64-encoded minisign signature.
    pub signature: Option<String>,
    /// Optional base64-encoded minisign public key.
    pub pubkey: Option<String>,
    /// Version announced by the release manifest.
    pub announced_version: String,
    /// Require the minisign trusted comment to carry a matching version.
    pub require_signed_version: bool,
}

/// Full-file cryptographic checksum expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Checksum {
    /// Base64-encoded SHA-512 digest (Electron convention).
    Sha512(String),
    /// Hex (with optional `sha256:` prefix) or base64-encoded SHA-256 digest.
    Sha256(String),
    /// Verify both SHA-512 and SHA-256 digests.
    Both {
        /// Base64-encoded SHA-512 digest.
        sha512: String,
        /// Hex (with optional `sha256:` prefix) or base64-encoded SHA-256 digest.
        sha256: String,
    },
}

impl Checksum {
    /// Returns the expected SHA-512 digest when configured.
    pub fn sha512(&self) -> Option<&str> {
        match self {
            Self::Sha512(digest) | Self::Both { sha512: digest, .. } => Some(digest.as_str()),
            Self::Sha256(_) => None,
        }
    }

    /// Returns the expected SHA-256 digest when configured.
    pub fn sha256(&self) -> Option<&str> {
        match self {
            Self::Sha256(digest) | Self::Both { sha256: digest, .. } => Some(digest.as_str()),
            Self::Sha512(_) => None,
        }
    }

    pub(crate) fn validated(&self) -> Result<Self> {
        match self {
            Self::Sha512(digest) => Ok(Self::Sha512(require_non_empty(digest, "sha512")?)),
            Self::Sha256(digest) => Ok(Self::Sha256(require_non_empty(digest, "sha256")?)),
            Self::Both { sha512, sha256 } => Ok(Self::Both {
                sha512: require_non_empty(sha512, "sha512")?,
                sha256: require_non_empty(sha256, "sha256")?,
            }),
        }
    }
}

/// Fail-closed verification policy required by transport-agnostic staging sessions.
///
/// Unlike [`VerifyExpectation`], [`VerifyPolicy`] does not implement [`Default`] and makes it
/// impossible to accidentally commit an unverified artifact to [`crate::PackageCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyPolicy {
    /// Verify full-file checksum(s) (`SHA-512`, `SHA-256`, or both).
    Checksum(Checksum),
    /// Verify streaming minisign signature and optional signed version comment.
    Minisign {
        /// Base64-encoded minisign public key.
        pubkey: String,
        /// Base64-encoded minisign signature.
        signature: String,
        /// Version announced by the release metadata.
        announced_version: String,
        /// Reject signatures missing a matching `version:` trusted comment.
        require_signed_version: bool,
    },
    /// Verify both full-file checksum(s) and streaming minisign signature.
    Both {
        /// Full-file checksum requirement.
        checksum: Checksum,
        /// Base64-encoded minisign public key.
        pubkey: String,
        /// Base64-encoded minisign signature.
        signature: String,
        /// Version announced by the release metadata.
        announced_version: String,
        /// Reject signatures missing a matching `version:` trusted comment.
        require_signed_version: bool,
    },
}

impl VerifyPolicy {
    /// Convenience constructor for a base64 SHA-512 verification policy.
    pub fn sha512(expected: impl Into<String>) -> Self {
        Self::Checksum(Checksum::Sha512(expected.into()))
    }

    /// Convenience constructor for a hex or base64 SHA-256 verification policy.
    pub fn sha256(expected: impl Into<String>) -> Self {
        Self::Checksum(Checksum::Sha256(expected.into()))
    }

    /// Constructs a fail-closed [`VerifyPolicy`] from a [`VerifyExpectation`].
    pub fn from_expectation(expectation: &VerifyExpectation) -> Result<Self> {
        let sha512 = trim_non_empty(expectation.sha512.as_deref());
        let sha256 = trim_non_empty(expectation.sha256.as_deref());
        let pubkey = trim_non_empty(expectation.pubkey.as_deref());

        let checksum = match (sha512, sha256) {
            (Some(sha512), Some(sha256)) => Some(Checksum::Both { sha512, sha256 }),
            (Some(sha512), None) => Some(Checksum::Sha512(sha512)),
            (None, Some(sha256)) => Some(Checksum::Sha256(sha256)),
            (None, None) => None,
        };

        match (checksum, pubkey) {
            (Some(checksum), Some(pubkey)) => {
                let signature = require_signature(expectation.signature.as_deref())?;
                Ok(Self::Both {
                    checksum,
                    pubkey,
                    signature,
                    announced_version: expectation.announced_version.clone(),
                    require_signed_version: expectation.require_signed_version,
                })
            }
            (Some(checksum), None) => Ok(Self::Checksum(checksum)),
            (None, Some(pubkey)) => {
                let signature = require_signature(expectation.signature.as_deref())?;
                Ok(Self::Minisign {
                    pubkey,
                    signature,
                    announced_version: expectation.announced_version.clone(),
                    require_signed_version: expectation.require_signed_version,
                })
            }
            (None, None) => Err(Error::InvalidConfig(
                "verification policy requires non-empty sha512, sha256, or minisign pubkey".into(),
            )),
        }
    }

    /// Converts this fail-closed policy into a [`VerifyExpectation`] for [`super::ArtifactVerifier`].
    pub fn to_expectation(&self) -> VerifyExpectation {
        match self {
            Self::Checksum(checksum) => VerifyExpectation {
                sha512: checksum.sha512().map(ToString::to_string),
                sha256: checksum.sha256().map(ToString::to_string),
                ..Default::default()
            },
            Self::Minisign {
                pubkey,
                signature,
                announced_version,
                require_signed_version,
            } => VerifyExpectation {
                sha512: None,
                sha256: None,
                signature: Some(signature.clone()),
                pubkey: Some(pubkey.clone()),
                announced_version: announced_version.clone(),
                require_signed_version: *require_signed_version,
            },
            Self::Both {
                checksum,
                pubkey,
                signature,
                announced_version,
                require_signed_version,
            } => VerifyExpectation {
                sha512: checksum.sha512().map(ToString::to_string),
                sha256: checksum.sha256().map(ToString::to_string),
                signature: Some(signature.clone()),
                pubkey: Some(pubkey.clone()),
                announced_version: announced_version.clone(),
                require_signed_version: *require_signed_version,
            },
        }
    }

    /// Returns the configured full-file checksum requirement, if any.
    pub fn checksum(&self) -> Option<&Checksum> {
        match self {
            Self::Checksum(checksum) | Self::Both { checksum, .. } => Some(checksum),
            Self::Minisign { .. } => None,
        }
    }

    /// Validates every required field of this policy variant and returns a normalized expectation.
    pub(crate) fn validated_expectation(&self) -> Result<VerifyExpectation> {
        let normalized = match self {
            Self::Checksum(checksum) => Self::Checksum(checksum.validated()?),
            Self::Minisign {
                pubkey,
                signature,
                announced_version,
                require_signed_version,
            } => Self::Minisign {
                pubkey: require_non_empty(pubkey, "minisign pubkey")?,
                signature: require_signature(Some(signature.as_str()))?,
                announced_version: announced_version.clone(),
                require_signed_version: *require_signed_version,
            },
            Self::Both {
                checksum,
                pubkey,
                signature,
                announced_version,
                require_signed_version,
            } => Self::Both {
                checksum: checksum.validated()?,
                pubkey: require_non_empty(pubkey, "minisign pubkey")?,
                signature: require_signature(Some(signature.as_str()))?,
                announced_version: announced_version.clone(),
                require_signed_version: *require_signed_version,
            },
        };
        Ok(normalized.to_expectation())
    }
}

fn require_non_empty(value: &str, field: &str) -> Result<String> {
    trim_non_empty(Some(value)).ok_or_else(|| {
        Error::InvalidConfig(format!("verification policy requires non-empty {field}"))
    })
}

fn trim_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn require_signature(signature: Option<&str>) -> Result<String> {
    trim_non_empty(signature)
        .ok_or_else(|| Error::Signature("missing signature for configured pubkey".into()))
}
