use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::digest::{decode_hex_32, DualDigest};
use crate::error::ProofError;
use crate::receipt::ProofReceipt;
use crate::traits::SignatureBundle;

/// Official Maqam Proof production signing keys pinned as `(key_id, ed25519_public_key_hex)`.
///
/// Rotating or adding an official key appends a new entry here so previously
/// issued receipts continue verifying offline forever.
pub const OFFICIAL_MAQAM_KEYS: &[(&str, &str)] = &[(
    "maqam-cloud-prod-v1",
    "d9214ee642266605a02b98b5468069b46476fafc55bc7225b6c1abe10441c3d8",
)];

/// Honest legal/technical scope of a receipt.
pub const CLAIM_SCOPE: &str = "Proves this exact content existed by a given time. It does not prove who created it or who owns it.";

/// Trust classification for a receipt's signing key against a [`TrustedKeyRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyTrust {
    /// `key_id` and 32-byte public key match a pinned official Maqam key.
    OfficialMatch,
    /// `key_id` and 32-byte public key match a caller-supplied white-label trusted key.
    TrustedCustomMatch,
    /// `key_id` matches a pinned key ID (official or custom), but the public key bytes do NOT match.
    KeyIdForged,
    /// `key_id` is not present in either official or custom trusted keys.
    UnknownKey,
}

impl KeyTrust {
    /// Returns the canonical `snake_case` string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialMatch => "official_match",
            Self::TrustedCustomMatch => "trusted_custom_match",
            Self::KeyIdForged => "key_id_forged",
            Self::UnknownKey => "unknown_key",
        }
    }
}

/// Honest anchoring lifecycle state for a receipt. Pending is never reported as confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorState {
    /// Signed receipt with Merkle proof, not yet submitted to a public ledger.
    #[serde(rename = "signed")]
    Signed,
    /// Signed receipt waiting for the hourly Merkle batch & public anchor (up to 1 hour).
    #[serde(rename = "waiting for public anchor")]
    WaitingForPublicAnchor,
    /// Submitted to an `OpenTimestamps` calendar; awaiting Bitcoin block confirmation.
    #[serde(rename = "calendar pending")]
    CalendarPending,
    /// Bitcoin attestation tag present in `.ots` proof, but block header Merkle root was not independently checked.
    #[serde(rename = "Bitcoin attestation present, not checked")]
    BitcoinAttestationNotChecked,
    /// Confirmed against an independent Bitcoin block header Merkle root.
    #[serde(rename = "confirmed in Bitcoin")]
    ConfirmedInBitcoin,
}

impl AnchorState {
    /// Returns the exact human-readable status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::WaitingForPublicAnchor => "waiting for public anchor",
            Self::CalendarPending => "calendar pending",
            Self::BitcoinAttestationNotChecked => "Bitcoin attestation present, not checked",
            Self::ConfirmedInBitcoin => "confirmed in Bitcoin",
        }
    }
}

/// Honest RFC 3161 TSA certificate verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimestampStatus {
    /// Receipt contains no RFC 3161 TSA timestamp tokens.
    #[serde(rename = "none")]
    None,
    /// TSA token structure and digest match were checked, but no pinned X.509 CA certificate was verified.
    #[serde(rename = "not certificate-checked")]
    NotCertificateChecked,
    /// TSA token CMS `SignedData` signature was cryptographically verified against a pinned X.509 certificate.
    #[serde(rename = "certificate-verified")]
    CertificateVerified,
}

impl TimestampStatus {
    /// Returns the exact human-readable status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NotCertificateChecked => "not certificate-checked",
            Self::CertificateVerified => "certificate-verified",
        }
    }
}

/// Pinned public key ring separating official Maqam keys from white-label customer keys.
///
/// White-label custom keys can never override an official Maqam `key_id` or set `issued_by_maqam = true`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeyRing {
    official: BTreeMap<String, [u8; 32]>,
    custom: BTreeMap<String, [u8; 32]>,
}

impl TrustedKeyRing {
    /// Creates a ring preloaded with [`OFFICIAL_MAQAM_KEYS`].
    #[must_use]
    pub fn official_maqam() -> Self {
        let mut ring = Self::default();
        for (key_id, pk_hex) in OFFICIAL_MAQAM_KEYS {
            if let Ok(bytes) = decode_hex_32(pk_hex, "official_public_key_hex") {
                ring.official.insert((*key_id).to_owned(), bytes);
            }
        }
        ring
    }

    /// Adds an official Maqam key (e.g., the live Maqam server's own configured key).
    ///
    /// # Errors
    /// Returns [`ProofError::InvalidHexLength`] if `public_key_hex` is not valid 64-char hex.
    pub fn add_official(
        &mut self,
        key_id: impl Into<String>,
        public_key_hex: &str,
    ) -> Result<(), ProofError> {
        let bytes = decode_hex_32(public_key_hex, "official_public_key_hex")?;
        self.official.insert(key_id.into(), bytes);
        Ok(())
    }

    /// Adds a white-label customer trusted key (`key_id -> 64-hex Ed25519 pubkey`).
    ///
    /// Never overwrites an official Maqam `key_id` (returns [`ProofError::InvalidSignature`] if attempted).
    ///
    /// # Errors
    /// Returns [`ProofError`] if `public_key_hex` is malformed or collides with an official `key_id`.
    pub fn add_custom(
        &mut self,
        key_id: impl Into<String>,
        public_key_hex: &str,
    ) -> Result<(), ProofError> {
        let id = key_id.into();
        if self.official.contains_key(&id) {
            return Err(ProofError::InvalidSignature(format!(
                "custom trusted key cannot override official key_id '{id}'"
            )));
        }
        let bytes = decode_hex_32(public_key_hex, "custom_public_key_hex")?;
        self.custom.insert(id, bytes);
        Ok(())
    }

    /// Builds a ring with official Maqam keys plus caller-supplied white-label keys.
    ///
    /// # Errors
    /// Returns [`ProofError`] if any custom key has invalid hex or collides with an official `key_id`.
    pub fn with_custom_entries<I, K, V>(entries: I) -> Result<Self, ProofError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: AsRef<str>,
    {
        let mut ring = Self::official_maqam();
        for (k, v) in entries {
            ring.add_custom(k, v.as_ref())?;
        }
        Ok(ring)
    }

    /// Returns `true` if `key_id` is pinned as an official Maqam key ID.
    #[must_use]
    pub fn is_official_key_id(&self, key_id: &str) -> bool {
        self.official.contains_key(key_id)
    }

    /// Checks whether `(key_id, public_key_hex)` matches a pinned official Maqam key.
    ///
    /// Returns `Some(true)` on exact match, `Some(false)` if `key_id` is an official ID
    /// with a mismatched public key, or `None` if `key_id` is not an official Maqam ID.
    #[must_use]
    pub fn matches_official(&self, key_id: &str, public_key_hex: &str) -> Option<bool> {
        let pinned = self.official.get(key_id)?;
        let Ok(candidate) = decode_hex_32(public_key_hex, "public_key_hex") else {
            return Some(false);
        };
        Some(constant_time_eq_32(pinned, &candidate))
    }

    /// Checks a [`SignatureBundle`] against pinned official and custom keys.
    #[must_use]
    pub fn check_signature(&self, sig: &SignatureBundle) -> KeyTrust {
        let Ok(candidate) = decode_hex_32(&sig.public_key_hex, "signature.public_key_hex") else {
            return if self.official.contains_key(&sig.key_id)
                || self.custom.contains_key(&sig.key_id)
            {
                KeyTrust::KeyIdForged
            } else {
                KeyTrust::UnknownKey
            };
        };

        if let Some(pinned) = self.official.get(&sig.key_id) {
            return if constant_time_eq_32(pinned, &candidate) {
                KeyTrust::OfficialMatch
            } else {
                KeyTrust::KeyIdForged
            };
        }

        if let Some(pinned) = self.custom.get(&sig.key_id) {
            return if constant_time_eq_32(pinned, &candidate) {
                KeyTrust::TrustedCustomMatch
            } else {
                KeyTrust::KeyIdForged
            };
        }

        KeyTrust::UnknownKey
    }
}

/// Separate integrity and issuer-trust verification report for a [`ProofReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustReport {
    /// `true` if schema, digest, Merkle proof, and self-contained signature are cryptographically unaltered.
    pub intact: bool,
    /// `true` ONLY if `intact` AND signed by a pinned official Maqam key.
    pub issued_by_maqam: bool,
    /// `true` if `intact` AND signed by either a pinned official Maqam key or a caller-supplied white-label key.
    pub issued_by_trusted_key: bool,
    /// Detailed key-pinning verdict.
    pub key_trust: KeyTrust,
    /// Honest anchoring lifecycle state (`signed`, `waiting for public anchor`, `calendar pending`, `confirmed in Bitcoin`).
    pub anchor_state: AnchorState,
    /// Honest TSA certificate verification status.
    pub timestamp_status: TimestampStatus,
    /// Explicit scope of what this proof establishes.
    pub claim_scope: String,
    /// Optional error description if integrity or key-pinning failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ProofReceipt {
    /// Verifies both cryptographic integrity (`intact`) and issuer key pinning (`issued_by_maqam`),
    /// returning honest anchor, timestamp, and claim-scope metadata.
    #[must_use]
    pub fn verify_with_trust(
        &self,
        expected_digest: Option<&DualDigest>,
        ring: &TrustedKeyRing,
    ) -> TrustReport {
        let anchor_state = derive_anchor_state(self, false, false);
        let timestamp_status = if self.timestamps.is_empty() {
            TimestampStatus::None
        } else {
            TimestampStatus::NotCertificateChecked
        };

        let key_trust = ring.check_signature(&self.signature);
        if let Err(err) = self.verify_offline(expected_digest) {
            return TrustReport {
                intact: false,
                issued_by_maqam: false,
                issued_by_trusted_key: false,
                key_trust,
                anchor_state,
                timestamp_status,
                claim_scope: CLAIM_SCOPE.to_owned(),
                error: Some(err.to_string()),
            };
        }

        let issued_by_maqam = key_trust == KeyTrust::OfficialMatch;
        let issued_by_trusted_key = matches!(
            key_trust,
            KeyTrust::OfficialMatch | KeyTrust::TrustedCustomMatch
        );
        let error = match key_trust {
            KeyTrust::OfficialMatch | KeyTrust::TrustedCustomMatch => None,
            KeyTrust::KeyIdForged => Some(format!(
                "forged key_id '{}': receipt public key does not match pinned key",
                self.signature.key_id
            )),
            KeyTrust::UnknownKey => Some(format!(
                "unknown signing key '{}': receipt is intact but not signed by a pinned trusted key",
                self.signature.key_id
            )),
        };

        TrustReport {
            intact: true,
            issued_by_maqam,
            issued_by_trusted_key,
            key_trust,
            anchor_state,
            timestamp_status,
            claim_scope: CLAIM_SCOPE.to_owned(),
            error,
        }
    }
}

/// Derives the honest anchor lifecycle state from a receipt.
///
/// `ConfirmedInBitcoin` is ONLY returned when `verified_bitcoin_header == true` (commitment
/// compared against an independent Bitcoin block header Merkle root). An `.ots` Bitcoin tag
/// without an independent block header check returns `BitcoinAttestationNotChecked`.
#[must_use]
pub fn derive_anchor_state(
    receipt: &ProofReceipt,
    has_bitcoin_attestation_unchecked: bool,
    verified_bitcoin_header: bool,
) -> AnchorState {
    if verified_bitcoin_header {
        return AnchorState::ConfirmedInBitcoin;
    }
    if has_bitcoin_attestation_unchecked {
        return AnchorState::BitcoinAttestationNotChecked;
    }
    if !receipt.anchors.is_empty() {
        return AnchorState::CalendarPending;
    }
    if receipt.merkle.is_none() {
        return AnchorState::WaitingForPublicAnchor;
    }
    AnchorState::Signed
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
