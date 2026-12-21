//! Secure Git / GitHub Releases update manifest verification (SHA-256 + Ed25519).
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("invalid manifest json: {0}")]
    InvalidManifest(#[from] serde_json::Error),
    #[error("invalid version string: {0}")]
    InvalidVersion(#[from] semver::Error),
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid ed25519 public key length or encoding")]
    InvalidPublicKey,
    #[error("invalid ed25519 signature encoding")]
    InvalidSignatureEncoding,
    #[error("sha256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("ed25519 signature verification failed")]
    SignatureInvalid,
}

pub type Result<T> = std::result::Result<T, UpdateError>;

/// Published in GitHub Releases as `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: Version,
    pub download_url: String,
    /// Hex-encoded SHA-256 digest of the release artifact bytes.
    pub sha256: String,
    /// Hex-encoded 64-byte Ed25519 signature over the artifact's SHA-256 hex string (UTF-8).
    pub signature_ed25519: String,
    pub notes: String,
}

impl ReleaseManifest {
    pub fn from_json(json: &str) -> Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    pub fn is_newer_than(&self, current: &Version) -> bool {
        self.version > *current
    }
}

/// Parses a semantic version string (used by the host application updater).
pub fn parse_version(raw: &str) -> Result<Version> {
    Ok(Version::parse(raw)?)
}

/// Computes lowercase hex-encoded SHA-256 digest for arbitrary bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Verifies both SHA-256 integrity and Ed25519 signature against the embedded public key.
pub fn verify_release_artifact(
    manifest: &ReleaseManifest,
    artifact_bytes: &[u8],
    public_key_bytes: &[u8; 32],
) -> Result<()> {
    let actual_hash = sha256_hex(artifact_bytes);
    let expected_hash = manifest.sha256.to_ascii_lowercase();
    if actual_hash != expected_hash {
        return Err(UpdateError::ChecksumMismatch {
            expected: expected_hash,
            actual: actual_hash,
        });
    }

    let sig_vec = hex::decode(&manifest.signature_ed25519)?;
    let sig_array: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| UpdateError::InvalidSignatureEncoding)?;
    let signature = Signature::from_bytes(&sig_array);

    let verifying_key =
        VerifyingKey::from_bytes(public_key_bytes).map_err(|_| UpdateError::InvalidPublicKey)?;

    verifying_key
        .verify(expected_hash.as_bytes(), &signature)
        .map_err(|_| UpdateError::SignatureInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_keypair() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn accepts_valid_signed_release_and_detects_newer_version() {
        let signing_key = test_keypair();
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"feri-browser-binary-v0.2.0";
        let hash = sha256_hex(payload);
        let signature = signing_key.sign(hash.as_bytes());

        let manifest = ReleaseManifest {
            version: Version::parse("0.2.0").expect("version"),
            download_url: "https://github.com/example/feri/releases/download/v0.2.0/feri.exe"
                .to_string(),
            sha256: hash,
            signature_ed25519: hex::encode(signature.to_bytes()),
            notes: "Security & adblock update".to_string(),
        };

        assert!(manifest.is_newer_than(&Version::parse("0.1.0").expect("current")));
        assert!(!manifest.is_newer_than(&Version::parse("0.2.0").expect("same")));
        verify_release_artifact(&manifest, payload, &pub_key).expect("valid signature");
    }

    #[test]
    fn rejects_tampered_binary_or_wrong_signature() {
        let signing_key = test_keypair();
        let pub_key = signing_key.verifying_key().to_bytes();
        let payload = b"clean-binary";
        let hash = sha256_hex(payload);
        let signature = signing_key.sign(hash.as_bytes());

        let manifest = ReleaseManifest {
            version: Version::parse("0.2.0").expect("version"),
            download_url: "https://example.com/feri.exe".to_string(),
            sha256: hash,
            signature_ed25519: hex::encode(signature.to_bytes()),
            notes: String::new(),
        };

        let err = verify_release_artifact(&manifest, b"tampered-binary", &pub_key)
            .expect_err("must reject tampered bytes");
        assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));

        let wrong_key = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let sig_err = verify_release_artifact(&manifest, payload, &wrong_key)
            .expect_err("must reject wrong key");
        assert!(matches!(sig_err, UpdateError::SignatureInvalid));
    }
}
