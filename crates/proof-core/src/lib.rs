#![forbid(unsafe_code)]

//! `proof-core` — Zero-knowledge cryptographic primitives, RFC 6962 Merkle trees,
//! crypto-agile traits, and Long-Term Validation (LTV) `ProofReceipt` v1 schema
//! for **Maqam Proof (وثيقة)**.

pub mod digest;
pub mod error;
pub mod merkle;
pub mod receipt;
pub mod traits;
pub mod trust;

pub use digest::{DigestHasher, DualDigest};
pub use error::ProofError;
pub use merkle::{
    hash_leaf, hash_node, MerkleConsistencyProof, MerkleProof, MerkleTree, ProofSide, ProofStep,
};
#[cfg(feature = "batch")]
pub use receipt::verify_receipts_batch;
pub use receipt::{ProofReceipt, ReceiptDraft, SCHEMA_VERSION_V1};
pub use traits::{
    AnchorProvider, AnchorReceipt, Ed25519Signer, ProvenanceClaim, ProvenanceHook,
    SignatureAlgorithm, SignatureBundle, Signer, TimestampAuthority, TimestampToken,
};
pub use trust::{
    derive_anchor_state, AnchorState, KeyTrust, TimestampStatus, TrustReport, TrustedKeyRing,
    CLAIM_SCOPE, OFFICIAL_MAQAM_KEYS,
};
