#![forbid(unsafe_code)]

//! `proof-nda` — Click-Wrap Mutual NDA canonicalization, zero-PII party hashing,
//! and bilateral cryptographic acceptance receipts for **Maqam Proof (وثيقة)**.

use proof_core::{DualDigest, ProofError, SignatureBundle, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

/// Canonical schema version for Click-Wrap NDA receipts.
pub const NDA_SCHEMA_VERSION_V1: &str = "mproof-nda.v1";

/// Domain separation prefix prepended to canonical NDA JSON before signing.
const NDA_SIGNING_DOMAIN: &[u8] = b"maqam-proof:nda:v1\n";

/// Canonicalizes an NDA template text so line-ending and trailing-space differences
/// do not alter its cryptographic hash:
/// - Converts `\r\n` and `\r` to `\n`
/// - Trims trailing horizontal whitespace from each line
/// - Trims leading and trailing blank lines
#[must_use]
pub fn canonicalize_nda_text(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().map(str::trim_end).collect();
    lines.join("\n").trim().to_owned()
}

/// Computes the zero-knowledge [`DualDigest`] of a canonicalized NDA template.
#[must_use]
pub fn hash_nda_template(raw_template: &str) -> DualDigest {
    let canonical = canonicalize_nda_text(raw_template);
    DualDigest::from_bytes(canonical.as_bytes())
}

/// Computes a salted `SHA-256` party hash (`creator_hash` or `viewer_hash`) so raw
/// PII (email, phone, national ID, or user handle) never enters any receipt.
#[must_use]
pub fn hash_party_id(salt: &str, raw_party_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"maqam-proof:party:v1\n");
    hasher.update(salt.as_bytes());
    hasher.update(b"\x00");
    hasher.update(raw_party_id.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Unsigned bilateral acceptance draft used to issue an [`NdaReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdaDraft {
    /// Opaque NDA receipt identifier (zero PII).
    pub receipt_id: String,
    /// Salted 32-byte lowercase hex hash of the creator / disclosing party.
    pub creator_hash: String,
    /// Salted 32-byte lowercase hex hash of the viewer / receiving party.
    pub viewer_hash: String,
    /// Dual digest (`SHA-256` + `BLAKE3`) of the protected artifact.
    pub artifact_digest: DualDigest,
    /// Dual digest (`SHA-256` + `BLAKE3`) of the canonicalized NDA template text.
    pub nda_hash: DualDigest,
    /// Acceptance timestamp in Unix seconds (UTC).
    pub signed_at_unix: u64,
}

/// Self-contained bilateral Click-Wrap Mutual NDA receipt verifiable offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdaReceipt {
    /// Schema version (must be [`NDA_SCHEMA_VERSION_V1`]).
    pub schema_version: String,
    /// Opaque receipt identifier (zero PII).
    pub receipt_id: String,
    /// Salted 32-byte hex hash identifying the disclosing creator (zero PII).
    pub creator_hash: String,
    /// Salted 32-byte hex hash identifying the accepting viewer (zero PII).
    pub viewer_hash: String,
    /// Dual digest of the protected artifact being disclosed.
    pub artifact_digest: DualDigest,
    /// Dual digest of the canonical NDA template accepted.
    pub nda_hash: DualDigest,
    /// Acceptance timestamp in Unix seconds (UTC).
    pub signed_at_unix: u64,
    /// Crypto-agile signature over all fields above.
    pub signature: SignatureBundle,
}

#[derive(Serialize)]
struct SignableNdaView<'a> {
    schema_version: &'a str,
    receipt_id: &'a str,
    creator_hash: &'a str,
    viewer_hash: &'a str,
    artifact_digest: &'a DualDigest,
    nda_hash: &'a DualDigest,
    signed_at_unix: u64,
}

impl NdaReceipt {
    /// Issues and signs a bilateral [`NdaReceipt`] v1 from an [`NdaDraft`].
    ///
    /// # Errors
    /// Returns [`ProofError`] if party hashes or digests are malformed, or signing fails.
    pub fn issue<S: Signer + ?Sized>(draft: NdaDraft, signer: &S) -> Result<Self, ProofError> {
        validate_hex_32(&draft.creator_hash, "nda.creator_hash")?;
        validate_hex_32(&draft.viewer_hash, "nda.viewer_hash")?;
        draft.artifact_digest.validate()?;
        draft.nda_hash.validate()?;

        let view = SignableNdaView {
            schema_version: NDA_SCHEMA_VERSION_V1,
            receipt_id: &draft.receipt_id,
            creator_hash: &draft.creator_hash,
            viewer_hash: &draft.viewer_hash,
            artifact_digest: &draft.artifact_digest,
            nda_hash: &draft.nda_hash,
            signed_at_unix: draft.signed_at_unix,
        };
        let signable = canonical_signable_bytes(&view)?;
        let signature = signer.sign(&signable)?;

        Ok(Self {
            schema_version: NDA_SCHEMA_VERSION_V1.to_owned(),
            receipt_id: draft.receipt_id,
            creator_hash: draft.creator_hash,
            viewer_hash: draft.viewer_hash,
            artifact_digest: draft.artifact_digest,
            nda_hash: draft.nda_hash,
            signed_at_unix: draft.signed_at_unix,
            signature,
        })
    }

    /// Serializes the NDA receipt to deterministic compact JSON.
    ///
    /// # Errors
    /// Returns [`ProofError::Serialization`] on JSON encoding failure.
    pub fn to_canonical_json(&self) -> Result<String, ProofError> {
        serde_json::to_string(self).map_err(|e| ProofError::Serialization(e.to_string()))
    }

    /// Parses an [`NdaReceipt`] from JSON.
    ///
    /// # Errors
    /// Returns [`ProofError::Serialization`] on JSON decoding failure.
    pub fn from_json(json: &str) -> Result<Self, ProofError> {
        serde_json::from_str(json).map_err(|e| ProofError::Serialization(e.to_string()))
    }

    /// Verifies the NDA receipt offline, optionally cross-checking the protected
    /// artifact digest and/or raw NDA template text.
    ///
    /// # Errors
    /// Returns [`ProofError`] if schema, digests, party hashes, optional bindings,
    /// or the cryptographic signature fail verification.
    pub fn verify_offline(
        &self,
        expected_artifact: Option<&DualDigest>,
        expected_nda_text: Option<&str>,
    ) -> Result<(), ProofError> {
        if self.schema_version != NDA_SCHEMA_VERSION_V1 {
            return Err(ProofError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }

        validate_hex_32(&self.creator_hash, "nda.creator_hash")?;
        validate_hex_32(&self.viewer_hash, "nda.viewer_hash")?;
        self.artifact_digest.validate()?;
        self.nda_hash.validate()?;

        if let Some(expected) = expected_artifact {
            if &self.artifact_digest != expected {
                return Err(ProofError::DigestMismatch);
            }
        }

        if let Some(raw_text) = expected_nda_text {
            let computed_nda = hash_nda_template(raw_text);
            if self.nda_hash != computed_nda {
                return Err(ProofError::DigestMismatch);
            }
        }

        let view = SignableNdaView {
            schema_version: &self.schema_version,
            receipt_id: &self.receipt_id,
            creator_hash: &self.creator_hash,
            viewer_hash: &self.viewer_hash,
            artifact_digest: &self.artifact_digest,
            nda_hash: &self.nda_hash,
            signed_at_unix: self.signed_at_unix,
        };
        let signable = canonical_signable_bytes(&view)?;
        self.signature.verify(&signable)
    }
}

fn canonical_signable_bytes(view: &SignableNdaView<'_>) -> Result<Vec<u8>, ProofError> {
    let json = serde_json::to_vec(view).map_err(|e| ProofError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(NDA_SIGNING_DOMAIN.len() + json.len());
    out.extend_from_slice(NDA_SIGNING_DOMAIN);
    out.extend_from_slice(&json);
    Ok(out)
}

fn validate_hex_32(input: &str, field: &'static str) -> Result<[u8; 32], ProofError> {
    let bytes = hex::decode(input).map_err(|_| ProofError::InvalidHexLength {
        field,
        expected_bytes: 32,
    })?;
    bytes.try_into().map_err(|_| ProofError::InvalidHexLength {
        field,
        expected_bytes: 32,
    })
}
