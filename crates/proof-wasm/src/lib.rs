#![forbid(unsafe_code)]

//! `proof-wasm` — Thin `wasm-bindgen` wrapper for zero-upload client-side
//! `SHA-256` + `BLAKE3` streaming hashing and offline receipt verification
//! targeting `wasm32-unknown-unknown`.

use std::collections::BTreeMap;

use proof_core::{
    AnchorState, DigestHasher, DualDigest, KeyTrust, ProofReceipt, TimestampStatus, TrustedKeyRing,
    CLAIM_SCOPE,
};
use proof_nda::{hash_nda_template, hash_party_id, NdaReceipt};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)] // Explicit JSON DTO flags: valid, intact, issued_by_maqam, issued_by_trusted_key
struct WasmVerifyOutcome {
    valid: bool,
    intact: bool,
    issued_by_maqam: bool,
    issued_by_trusted_key: bool,
    key_trust: KeyTrust,
    anchor_state: AnchorState,
    timestamp_status: TimestampStatus,
    claim_scope: String,
    receipt_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct WasmNdaVerifyOutcome {
    valid: bool,
    receipt_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Streaming zero-upload dual hasher (`SHA-256` + `BLAKE3`) exposed to browser JS/TS.
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct WasmDigestHasher {
    inner: DigestHasher,
}

#[wasm_bindgen]
impl WasmDigestHasher {
    /// Creates a new streaming `WasmDigestHasher`.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: DigestHasher::new(),
        }
    }

    /// Feeds a byte chunk (e.g. from `File.stream()` or `Blob.slice()`) into both hashers.
    pub fn update(&mut self, chunk: &[u8]) {
        self.inner.update(chunk);
    }

    /// Finalizes both hashers and returns a JSON-encoded `DualDigest`.
    ///
    /// # Errors
    /// Returns a string error if JSON serialization fails.
    pub fn finalize_json(self) -> Result<String, String> {
        let digest = self.inner.finalize();
        serde_json::to_string(&digest).map_err(|e| e.to_string())
    }
}

/// Computes a one-shot `DualDigest` (`SHA-256` + `BLAKE3`) JSON string from raw bytes.
///
/// # Errors
/// Returns a string error if JSON serialization fails.
#[wasm_bindgen]
pub fn hash_bytes_json(data: &[u8]) -> Result<String, String> {
    let digest = DualDigest::from_bytes(data);
    serde_json::to_string(&digest).map_err(|e| e.to_string())
}

/// Computes a salted `SHA-256` hex hash for a party ID (zero-PII helper for Click-Wrap NDA).
#[wasm_bindgen]
#[must_use]
pub fn hash_party_id_wasm(salt: &str, raw_party_id: &str) -> String {
    hash_party_id(salt, raw_party_id)
}

/// Canonicalizes an NDA template text and returns its `DualDigest` JSON string.
///
/// # Errors
/// Returns a string error if JSON serialization fails.
#[wasm_bindgen]
pub fn hash_nda_template_json(raw_template: &str) -> Result<String, String> {
    let digest = hash_nda_template(raw_template);
    serde_json::to_string(&digest).map_err(|e| e.to_string())
}

/// Verifies a `.mproof.json` LTV receipt completely offline in the browser,
/// checking both cryptographic integrity (`intact`) and pinned issuer keys (`issued_by_maqam`).
///
/// Optional `trusted_keys_json` accepts a white-label JSON object (`{"key_id": "64-hex-pubkey"}`)
/// that can never override pinned official Maqam keys.
///
/// # Errors
/// Returns a string error only if the input JSON is unparseable or output serialization fails.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // wasm-bindgen ABI requires owned Option<String>
pub fn verify_receipt_json(
    receipt_json: &str,
    expected_digest_json: Option<String>,
    trusted_keys_json: Option<String>,
) -> Result<String, String> {
    let receipt = ProofReceipt::from_json(receipt_json).map_err(|e| e.to_string())?;
    let expected: Option<DualDigest> = match expected_digest_json {
        Some(raw) => Some(serde_json::from_str(&raw).map_err(|e| e.to_string())?),
        None => None,
    };

    let mut ring = TrustedKeyRing::official_maqam();
    if let Some(raw_keys) = trusted_keys_json {
        let custom: BTreeMap<String, String> =
            serde_json::from_str(&raw_keys).map_err(|e| e.to_string())?;
        for (kid, pk_hex) in custom {
            ring.add_custom(kid, &pk_hex).map_err(|e| e.to_string())?;
        }
    }

    let report = receipt.verify_with_trust(expected.as_ref(), &ring);
    let outcome = WasmVerifyOutcome {
        valid: report.intact && report.issued_by_trusted_key,
        intact: report.intact,
        issued_by_maqam: report.issued_by_maqam,
        issued_by_trusted_key: report.issued_by_trusted_key,
        key_trust: report.key_trust,
        anchor_state: report.anchor_state,
        timestamp_status: report.timestamp_status,
        claim_scope: report.claim_scope,
        receipt_id: receipt.receipt_id,
        error: report.error,
    };
    serde_json::to_string(&outcome).map_err(|e| e.to_string())
}

/// Verifies a `.mproof-nda.json` bilateral NDA receipt completely offline in the browser.
///
/// # Errors
/// Returns a string error only if the input JSON is unparseable or output serialization fails.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // wasm-bindgen ABI requires owned Option<String>
pub fn verify_nda_receipt_json(
    nda_json: &str,
    expected_artifact_json: Option<String>,
    expected_nda_text: Option<String>,
) -> Result<String, String> {
    let receipt = NdaReceipt::from_json(nda_json).map_err(|e| e.to_string())?;
    let expected_artifact: Option<DualDigest> = match expected_artifact_json {
        Some(raw) => Some(serde_json::from_str(&raw).map_err(|e| e.to_string())?),
        None => None,
    };

    let outcome =
        match receipt.verify_offline(expected_artifact.as_ref(), expected_nda_text.as_deref()) {
            Ok(()) => WasmNdaVerifyOutcome {
                valid: true,
                receipt_id: receipt.receipt_id,
                error: None,
            },
            Err(err) => WasmNdaVerifyOutcome {
                valid: false,
                receipt_id: receipt.receipt_id,
                error: Some(err.to_string()),
            },
        };
    let _ = CLAIM_SCOPE;
    serde_json::to_string(&outcome).map_err(|e| e.to_string())
}
