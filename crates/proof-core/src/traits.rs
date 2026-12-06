use std::fmt;

use ed25519_dalek::{Signer as DalekSigner, SigningKey, VerifyingKey};
#[cfg(feature = "signing")]
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::digest::{decode_hex_32, decode_hex_64};
use crate::error::ProofError;

/// Crypto-agile signature algorithm identifier.
///
/// Every signed receipt carries an explicit `alg` tag so `Ed25519` can migrate
/// seamlessly to Post-Quantum `ML-DSA-65` (FIPS 204) in Phase 2/3 without
/// breaking existing receipts or verification APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// RFC 8032 Ed25519 (Phase 1 default).
    #[serde(rename = "ed25519")]
    Ed25519,
    /// FIPS 204 ML-DSA-65 Post-Quantum signature slot (Phase 2/3 interface only).
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

impl SignatureAlgorithm {
    /// Returns the canonical string identifier for this algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// Self-contained cryptographic signature attached to a [`crate::ProofReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureBundle {
    /// Explicit algorithm identifier for crypto-agility.
    pub alg: SignatureAlgorithm,
    /// Opaque key identifier (e.g. key fingerprint or tenant key version; zero PII).
    pub key_id: String,
    /// Hex-encoded public key bytes.
    pub public_key_hex: String,
    /// Hex-encoded signature bytes over the canonical receipt payload.
    pub signature_hex: String,
}

impl SignatureBundle {
    /// Verifies this signature bundle offline against `message`.
    ///
    /// # Errors
    /// Returns [`ProofError::UnsupportedAlgorithm`] for unimplemented PQC slots,
    /// [`ProofError::InvalidHexLength`] for malformed hex, or
    /// [`ProofError::InvalidSignature`] if verification fails.
    pub fn verify(&self, message: &[u8]) -> Result<(), ProofError> {
        match self.alg {
            SignatureAlgorithm::Ed25519 => {
                let pk_bytes = decode_hex_32(&self.public_key_hex, "signature.public_key_hex")?;
                let sig_bytes = decode_hex_64(&self.signature_hex, "signature.signature_hex")?;
                let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
                    ProofError::InvalidSignature(format!("invalid ed25519 public key: {e}"))
                })?;
                let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
                verifying_key
                    .verify_strict(message, &signature)
                    .map_err(|e| {
                        ProofError::InvalidSignature(format!("ed25519 verify failed: {e}"))
                    })
            }
            SignatureAlgorithm::MlDsa65 => Err(ProofError::UnsupportedAlgorithm(
                self.alg.as_str().to_owned(),
            )),
        }
    }
}

/// Crypto-agile signing abstraction.
///
/// Backends include local [`Ed25519Signer`] (Phase 1) and future PKCS#11 HSM or
/// FIPS 204 ML-DSA signers (Phase 2/3).
pub trait Signer: Send + Sync {
    /// Returns the algorithm produced by this signer.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Returns an opaque, non-PII key identifier.
    fn key_id(&self) -> &str;

    /// Returns the hex-encoded public key.
    fn public_key_hex(&self) -> String;

    /// Signs `message` and returns a self-contained [`SignatureBundle`].
    ///
    /// # Errors
    /// Returns [`ProofError`] if signing fails.
    fn sign(&self, message: &[u8]) -> Result<SignatureBundle, ProofError>;
}

/// Phase 1 Ed25519 signer backed by `ed25519-dalek` with automatic zeroization on drop.
pub struct Ed25519Signer {
    key_id: String,
    signing_key: SigningKey,
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("key_id", &self.key_id)
            .field("public_key_hex", &self.public_key_hex())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl Ed25519Signer {
    /// Generates a fresh random Ed25519 keypair using OS CSPRNG.
    #[cfg(feature = "signing")]
    #[must_use]
    pub fn generate(key_id: impl Into<String>) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self {
            key_id: key_id.into(),
            signing_key,
        }
    }

    /// Constructs a deterministic Ed25519 signer from a 32-byte seed.
    ///
    /// The caller's mutable seed buffer is zeroized immediately after key derivation.
    #[must_use]
    pub fn from_seed_bytes(key_id: impl Into<String>, seed: &mut [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        seed.zeroize();
        Self {
            key_id: key_id.into(),
            signing_key,
        }
    }

    /// Returns the raw 32-byte verifying (public) key.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

impl Signer for Ed25519Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes())
    }

    fn sign(&self, message: &[u8]) -> Result<SignatureBundle, ProofError> {
        let sig = self.signing_key.sign(message);
        Ok(SignatureBundle {
            alg: self.algorithm(),
            key_id: self.key_id.clone(),
            public_key_hex: self.public_key_hex(),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Public anchoring proof record (`OpenTimestamps` Bitcoin, EVM, or Permissioned Chain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorReceipt {
    /// Provider identifier (e.g. `"opentimestamps"`, `"evm-polygon"`, `"besu-enterprise"`).
    pub provider: String,
    /// Hex-encoded 32-byte Merkle root that was anchored.
    pub merkle_root_hex: String,
    /// Provider-specific external reference (calendar URL, tx hash, or block height).
    pub external_ref: String,
    /// Hex-encoded opaque proof payload (e.g. `.ots` bytes or ABI receipt) for offline LTV.
    pub proof_hex: String,
    /// Anchoring timestamp in Unix seconds (UTC).
    pub anchored_at_unix: u64,
}

/// Pluggable public/permissioned ledger anchoring trait.
///
/// Implemented by `proof-ots` (Phase 1 Slice 1) and EVM/Besu adapters (Phase 2).
pub trait AnchorProvider: Send + Sync {
    /// Returns the canonical provider identifier.
    fn provider_id(&self) -> &'static str;

    /// Anchors a 32-byte Merkle root and returns an LTV [`AnchorReceipt`].
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if anchoring fails.
    fn anchor_root(&self, merkle_root: &[u8; 32]) -> Result<AnchorReceipt, ProofError>;

    /// Verifies an [`AnchorReceipt`] offline against `merkle_root`.
    ///
    /// # Errors
    /// Returns [`ProofError`] if the anchor proof is invalid.
    fn verify_anchor(
        &self,
        merkle_root: &[u8; 32],
        receipt: &AnchorReceipt,
    ) -> Result<(), ProofError>;
}

/// RFC 3161 Timestamp Authority token (`FreeTSA`, EU eIDAS QTSP, or Egypt ITIDA CA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampToken {
    /// TSA identifier (e.g. `"freetsa"`, `"itida-egypt-trust"`, `"eidas-qtsp"`).
    pub authority: String,
    /// Hash algorithm OID or canonical name (e.g. `"sha256"`).
    pub hash_alg: String,
    /// Hex-encoded DER `TimeStampResp` / `TimeStampToken` for offline legal verification.
    pub der_token_hex: String,
    /// `GeneralizedTime` converted to Unix seconds (UTC).
    pub issued_at_unix: u64,
}

/// Pluggable RFC 3161 Timestamp Authority trait (Egypt Law 15/2004 & eIDAS ready).
///
/// Implemented by `proof-tsa` (Phase 1 Slice 1) and ITIDA HSM adapters (Phase 2).
pub trait TimestampAuthority: Send + Sync {
    /// Returns the canonical TSA authority identifier.
    fn authority_id(&self) -> &'static str;

    /// Requests an RFC 3161 timestamp token for a 32-byte `SHA-256` digest.
    ///
    /// # Errors
    /// Returns [`ProofError::Provider`] if the TSA request fails.
    fn stamp_sha256(&self, sha256_digest: &[u8; 32]) -> Result<TimestampToken, ProofError>;

    /// Verifies an RFC 3161 [`TimestampToken`] offline against `sha256_digest`.
    ///
    /// # Errors
    /// Returns [`ProofError`] if the DER token does not validate against the digest.
    fn verify_token(
        &self,
        sha256_digest: &[u8; 32],
        token: &TimestampToken,
    ) -> Result<(), ProofError>;
}

/// Media provenance claim (C2PA manifest reference — Phase 2 interface only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceClaim {
    /// Provenance standard identifier (e.g. `"c2pa.v2"`).
    pub standard: String,
    /// Hex-encoded SHA-256 digest of the C2PA manifest store (no raw media or PII).
    pub manifest_digest_hex: String,
    /// Optional opaque assertion label (e.g. `"c2pa.created"`).
    pub assertion_label: String,
}

/// Phase 2 C2PA media provenance hook (interface only in Phase 1).
pub trait ProvenanceHook: Send + Sync {
    /// Returns the provenance standard identifier.
    fn standard_id(&self) -> &'static str;

    /// Validates a [`ProvenanceClaim`] against an artifact's `SHA-256` digest.
    ///
    /// # Errors
    /// Returns [`ProofError`] if the provenance claim is invalid.
    fn validate_claim(
        &self,
        artifact_sha256: &[u8; 32],
        claim: &ProvenanceClaim,
    ) -> Result<(), ProofError>;
}
