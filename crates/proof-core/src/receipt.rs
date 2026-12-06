#[cfg(feature = "batch")]
use ed25519_dalek::{Signature as DalekSignature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::digest::DualDigest;
#[cfg(feature = "batch")]
use crate::digest::{decode_hex_32, decode_hex_64};
use crate::error::ProofError;
use crate::merkle::MerkleProof;
#[cfg(feature = "batch")]
use crate::traits::SignatureAlgorithm;
use crate::traits::{AnchorReceipt, ProvenanceClaim, SignatureBundle, Signer, TimestampToken};

/// Canonical schema version for Long-Term Validation (LTV) receipts.
pub const SCHEMA_VERSION_V1: &str = "mproof.v1";

/// Domain separation prefix prepended to canonical receipt JSON before signing.
const RECEIPT_SIGNING_DOMAIN: &[u8] = b"maqam-proof:receipt:v1\n";

/// Self-contained Long-Term Validation (LTV) Proof-of-Creation receipt (`.mproof.json`).
///
/// Designed to be verified **offline forever** without contacting Maqam servers.
/// Strictly allowlisted to cryptographic hashes, proofs, and opaque IDs — zero PII
/// and zero raw artifact content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofReceipt {
    /// Schema version identifier (must be [`SCHEMA_VERSION_V1`]).
    pub schema_version: String,
    /// Opaque receipt identifier (e.g. UUID or ULID; zero PII).
    pub receipt_id: String,
    /// Issuance timestamp in Unix seconds (UTC).
    pub created_at_unix: u64,
    /// Zero-knowledge dual digest (`SHA-256` + `BLAKE3`) of the artifact.
    pub digest: DualDigest,
    /// Optional RFC 6962 Merkle inclusion proof binding `digest` into a batch root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle: Option<MerkleProof>,
    /// Public/permissioned ledger anchor receipts (e.g. `OpenTimestamps`, EVM).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<AnchorReceipt>,
    /// Legally recognized RFC 3161 TSA tokens (`FreeTSA`, ITIDA, eIDAS).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamps: Vec<TimestampToken>,
    /// Media provenance claims (C2PA Phase 2 interface).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceClaim>,
    /// Crypto-agile signature over the canonical representation of all fields above.
    pub signature: SignatureBundle,
}

/// Unsigned draft inputs used to issue a signed [`ProofReceipt`] v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptDraft {
    /// Opaque receipt identifier (e.g. UUID or ULID; zero PII).
    pub receipt_id: String,
    /// Issuance timestamp in Unix seconds (UTC).
    pub created_at_unix: u64,
    /// Zero-knowledge dual digest (`SHA-256` + `BLAKE3`) of the artifact.
    pub digest: DualDigest,
    /// Optional RFC 6962 Merkle inclusion proof binding `digest` into a batch root.
    pub merkle: Option<MerkleProof>,
    /// Public/permissioned ledger anchor receipts.
    pub anchors: Vec<AnchorReceipt>,
    /// Legally recognized RFC 3161 TSA tokens.
    pub timestamps: Vec<TimestampToken>,
    /// Media provenance claims (C2PA Phase 2 interface).
    pub provenance: Vec<ProvenanceClaim>,
}

/// Borrowed canonical view of [`ProofReceipt`] excluding `signature`, guaranteeing
/// deterministic field-ordered JSON serialization for signing and verification.
#[derive(Serialize)]
struct SignableReceiptView<'a> {
    schema_version: &'a str,
    receipt_id: &'a str,
    created_at_unix: u64,
    digest: &'a DualDigest,
    #[serde(skip_serializing_if = "Option::is_none")]
    merkle: Option<&'a MerkleProof>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    anchors: &'a [AnchorReceipt],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    timestamps: &'a [TimestampToken],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    provenance: &'a [ProvenanceClaim],
}

impl ProofReceipt {
    /// Issues and signs a new LTV `ProofReceipt` v1 from a [`ReceiptDraft`].
    ///
    /// Validates `draft.digest` and (if present) verifies that `draft.merkle` matches
    /// `draft.digest.canonical_leaf_bytes()` before signing so invalid receipts cannot be issued.
    ///
    /// # Errors
    /// Returns [`ProofError`] if `digest` is malformed, `merkle` fails verification,
    /// serialization fails, or signing fails.
    pub fn issue<S: Signer + ?Sized>(draft: ReceiptDraft, signer: &S) -> Result<Self, ProofError> {
        draft.digest.validate()?;
        if let Some(ref proof) = draft.merkle {
            let leaf_bytes = draft.digest.canonical_leaf_bytes()?;
            proof.verify_leaf_bytes(&leaf_bytes)?;
        }

        let view = SignableReceiptView {
            schema_version: SCHEMA_VERSION_V1,
            receipt_id: &draft.receipt_id,
            created_at_unix: draft.created_at_unix,
            digest: &draft.digest,
            merkle: draft.merkle.as_ref(),
            anchors: &draft.anchors,
            timestamps: &draft.timestamps,
            provenance: &draft.provenance,
        };
        let signable = canonical_signable_bytes(&view)?;
        let signature = signer.sign(&signable)?;

        Ok(Self {
            schema_version: SCHEMA_VERSION_V1.to_owned(),
            receipt_id: draft.receipt_id,
            created_at_unix: draft.created_at_unix,
            digest: draft.digest,
            merkle: draft.merkle,
            anchors: draft.anchors,
            timestamps: draft.timestamps,
            provenance: draft.provenance,
            signature,
        })
    }

    /// Serializes the receipt to canonical, deterministic compact JSON.
    ///
    /// # Errors
    /// Returns [`ProofError::Serialization`] if JSON encoding fails.
    pub fn to_canonical_json(&self) -> Result<String, ProofError> {
        serde_json::to_string(self).map_err(|e| ProofError::Serialization(e.to_string()))
    }

    /// Parses a `ProofReceipt` from JSON.
    ///
    /// # Errors
    /// Returns [`ProofError::Serialization`] if JSON decoding fails.
    pub fn from_json(json: &str) -> Result<Self, ProofError> {
        serde_json::from_str(json).map_err(|e| ProofError::Serialization(e.to_string()))
    }

    /// Verifies this receipt completely offline:
    /// 1. Checks `schema_version == "mproof.v1"`.
    /// 2. Validates `digest` format (and compares against `expected_digest` if supplied).
    /// 3. If `merkle` is present, verifies `digest.canonical_leaf_bytes()` against the Merkle proof.
    /// 4. Recomputes the canonical signable payload and verifies `signature`.
    ///
    /// # Errors
    /// Returns [`ProofError`] if any check fails.
    pub fn verify_offline(&self, expected_digest: Option<&DualDigest>) -> Result<(), ProofError> {
        if self.schema_version != SCHEMA_VERSION_V1 {
            return Err(ProofError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }

        self.digest.validate()?;

        if let Some(expected) = expected_digest {
            if &self.digest != expected {
                return Err(ProofError::DigestMismatch);
            }
        }

        if let Some(ref proof) = self.merkle {
            let leaf_bytes = self.digest.canonical_leaf_bytes()?;
            proof.verify_leaf_bytes(&leaf_bytes)?;
        }

        let view = SignableReceiptView {
            schema_version: &self.schema_version,
            receipt_id: &self.receipt_id,
            created_at_unix: self.created_at_unix,
            digest: &self.digest,
            merkle: self.merkle.as_ref(),
            anchors: &self.anchors,
            timestamps: &self.timestamps,
            provenance: &self.provenance,
        };
        let signable = canonical_signable_bytes(&view)?;

        self.signature.verify(&signable)
    }
}

fn canonical_signable_bytes(view: &SignableReceiptView<'_>) -> Result<Vec<u8>, ProofError> {
    let json = serde_json::to_vec(view).map_err(|e| ProofError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(RECEIPT_SIGNING_DOMAIN.len() + json.len());
    out.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
    out.extend_from_slice(&json);
    Ok(out)
}

/// High-throughput offline batch verification of LTV `ProofReceipt` v1 records using
/// Bos-Coster multi-scalar `ed25519_dalek::verify_batch`.
///
/// Validates schema version, dual digest format, and Merkle proofs for every receipt,
/// then verifies all Ed25519 signatures simultaneously (~2× faster than sequential verification).
///
/// # Errors
/// Returns [`ProofError`] if any receipt has an unsupported schema/algorithm, malformed digest,
/// invalid Merkle proof, or invalid signature.
#[cfg(feature = "batch")]
pub fn verify_receipts_batch(receipts: &[ProofReceipt]) -> Result<(), ProofError> {
    if receipts.is_empty() {
        return Ok(());
    }

    let mut messages: Vec<Vec<u8>> = Vec::with_capacity(receipts.len());
    let mut signatures: Vec<DalekSignature> = Vec::with_capacity(receipts.len());
    let mut verifying_keys: Vec<VerifyingKey> = Vec::with_capacity(receipts.len());

    for receipt in receipts {
        if receipt.schema_version != SCHEMA_VERSION_V1 {
            return Err(ProofError::UnsupportedSchemaVersion(
                receipt.schema_version.clone(),
            ));
        }
        receipt.digest.validate()?;
        if let Some(ref proof) = receipt.merkle {
            let leaf_bytes = receipt.digest.canonical_leaf_bytes()?;
            proof.verify_leaf_bytes(&leaf_bytes)?;
        }
        if receipt.signature.alg != SignatureAlgorithm::Ed25519 {
            return Err(ProofError::UnsupportedAlgorithm(
                receipt.signature.alg.as_str().to_owned(),
            ));
        }

        let pk_bytes = decode_hex_32(
            &receipt.signature.public_key_hex,
            "signature.public_key_hex",
        )?;
        let sig_bytes = decode_hex_64(&receipt.signature.signature_hex, "signature.signature_hex")?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
            ProofError::InvalidSignature(format!("invalid ed25519 public key: {e}"))
        })?;
        if vk.is_weak() {
            return Err(ProofError::InvalidSignature(
                "ed25519 public key is small-order / weak".to_owned(),
            ));
        }
        let sig = DalekSignature::from_bytes(&sig_bytes);

        let view = SignableReceiptView {
            schema_version: &receipt.schema_version,
            receipt_id: &receipt.receipt_id,
            created_at_unix: receipt.created_at_unix,
            digest: &receipt.digest,
            merkle: receipt.merkle.as_ref(),
            anchors: &receipt.anchors,
            timestamps: &receipt.timestamps,
            provenance: &receipt.provenance,
        };
        messages.push(canonical_signable_bytes(&view)?);
        signatures.push(sig);
        verifying_keys.push(vk);
    }

    let msg_slices: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    ed25519_dalek::verify_batch(&msg_slices, &signatures, &verifying_keys)
        .map_err(|e| ProofError::InvalidSignature(format!("ed25519 batch verify failed: {e}")))
}
