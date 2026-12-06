use thiserror::Error;

/// Typed errors returned by `proof-core` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// Attempted to construct or verify a Merkle tree with zero leaves.
    #[error("merkle tree cannot be empty")]
    EmptyTree,

    /// Requested leaf index is outside the bounds of the Merkle tree.
    #[error("leaf index {index} out of bounds for tree with {leaf_count} leaves")]
    IndexOutOfBounds {
        /// Zero-based index requested.
        index: usize,
        /// Total number of leaves in the tree.
        leaf_count: usize,
    },

    /// Merkle proof verification failed (tampered leaf, sibling, path shape, or root).
    #[error("merkle proof verification failed: {0}")]
    InvalidMerkleProof(String),

    /// Hex-encoded digest, key, or signature had invalid characters or wrong byte length.
    #[error("invalid hex encoding for {field}: expected {expected_bytes} bytes")]
    InvalidHexLength {
        /// Name of the field that failed validation.
        field: &'static str,
        /// Required decoded byte length.
        expected_bytes: usize,
    },

    /// Cryptographic signature verification failed.
    #[error("signature verification failed: {0}")]
    InvalidSignature(String),

    /// Digest in receipt does not match the expected artifact digest.
    #[error("artifact digest mismatch")]
    DigestMismatch,

    /// Receipt schema version is unsupported.
    #[error("unsupported receipt schema version: {0}")]
    UnsupportedSchemaVersion(String),

    /// Signature algorithm is declared for crypto-agility but not implemented in Phase 1.
    #[error("signature algorithm not yet implemented: {0}")]
    UnsupportedAlgorithm(String),

    /// Canonical serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// External provider (anchor, TSA, provenance) error.
    #[error("provider error: {0}")]
    Provider(String),
}
