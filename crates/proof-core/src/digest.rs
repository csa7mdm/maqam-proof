use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::ProofError;

/// Dual zero-knowledge cryptographic digest (`SHA-256` + `BLAKE3`).
///
/// Raw artifact bytes never leave the client; only this dual digest is stamped
/// and anchored. Storing both `SHA-256` (universal legal/RFC 3161 standard) and
/// `BLAKE3` (high-speed modern hash) protects against single-primitive breaks.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DualDigest {
    /// Lowercase hex-encoded 32-byte SHA-256 digest.
    pub sha256: String,
    /// Lowercase hex-encoded 32-byte BLAKE3 digest.
    pub blake3: String,
}

impl DualDigest {
    /// Computes both `SHA-256` and `BLAKE3` digests in a single pass over `data`.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut hasher = DigestHasher::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Constructs a `DualDigest` from raw 32-byte `SHA-256` and `BLAKE3` arrays.
    #[must_use]
    pub fn from_raw(sha256: [u8; 32], blake3: [u8; 32]) -> Self {
        Self {
            sha256: hex::encode(sha256),
            blake3: hex::encode(blake3),
        }
    }

    /// Decodes the `SHA-256` hex string into a 32-byte array.
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidHexLength`] if `sha256` is not valid 64-char hex.
    pub fn sha256_bytes(&self) -> Result<[u8; 32], ProofError> {
        decode_hex_32(&self.sha256, "digest.sha256")
    }

    /// Decodes the `BLAKE3` hex string into a 32-byte array.
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidHexLength`] if `blake3` is not valid 64-char hex.
    pub fn blake3_bytes(&self) -> Result<[u8; 32], ProofError> {
        decode_hex_32(&self.blake3, "digest.blake3")
    }

    /// Returns the canonical 64-byte leaf payload (`sha256_bytes || blake3_bytes`)
    /// used when inserting a `DualDigest` into an RFC 6962 [`crate::MerkleTree`].
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidHexLength`] if either hex digest is malformed.
    pub fn canonical_leaf_bytes(&self) -> Result<[u8; 64], ProofError> {
        let s = self.sha256_bytes()?;
        let b = self.blake3_bytes()?;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&s);
        out[32..].copy_from_slice(&b);
        Ok(out)
    }

    /// Validates that both `sha256` and `blake3` are well-formed lowercase 32-byte hex strings.
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidHexLength`] if either digest is malformed.
    pub fn validate(&self) -> Result<(), ProofError> {
        let _ = self.sha256_bytes()?;
        let _ = self.blake3_bytes()?;
        Ok(())
    }
}

/// Streaming dual hasher computing `SHA-256` and `BLAKE3` incrementally without
/// buffering the full file in memory.
#[derive(Debug, Clone)]
pub struct DigestHasher {
    sha256: Sha256,
    blake3: blake3::Hasher,
}

impl Default for DigestHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl DigestHasher {
    /// Creates a new empty streaming `DigestHasher`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            blake3: blake3::Hasher::new(),
        }
    }

    /// Feeds a chunk of bytes into both hashers.
    pub fn update(&mut self, chunk: &[u8]) {
        self.sha256.update(chunk);
        self.blake3.update(chunk);
    }

    /// Finalizes both hashers and returns the resulting [`DualDigest`].
    #[must_use]
    pub fn finalize(self) -> DualDigest {
        let sha_raw: [u8; 32] = self.sha256.finalize().into();
        let b3_raw: [u8; 32] = *self.blake3.finalize().as_bytes();
        DualDigest::from_raw(sha_raw, b3_raw)
    }
}

pub(crate) fn decode_hex_32(input: &str, field: &'static str) -> Result<[u8; 32], ProofError> {
    let bytes = hex::decode(input).map_err(|_| ProofError::InvalidHexLength {
        field,
        expected_bytes: 32,
    })?;
    bytes.try_into().map_err(|_| ProofError::InvalidHexLength {
        field,
        expected_bytes: 32,
    })
}

pub(crate) fn decode_hex_64(input: &str, field: &'static str) -> Result<[u8; 64], ProofError> {
    let bytes = hex::decode(input).map_err(|_| ProofError::InvalidHexLength {
        field,
        expected_bytes: 64,
    })?;
    bytes.try_into().map_err(|_| ProofError::InvalidHexLength {
        field,
        expected_bytes: 64,
    })
}
