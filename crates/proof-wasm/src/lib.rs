#![forbid(unsafe_code)]

//! `proof-wasm` — Thin `wasm-bindgen` wrapper for zero-upload client-side
//! `SHA-256` + `BLAKE3` streaming hashing and offline receipt verification
//! targeting `wasm32-unknown-unknown`.

use proof_core::{DigestHasher, DualDigest, ProofReceipt};
use proof_nda::{hash_nda_template, hash_party_id, NdaReceipt};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct WasmVerifyOutcome {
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
/// returning a JSON-encoded `{ valid, receipt_id, error? }` verdict.
///
/// # Errors
/// Returns a string error only if the input JSON is unparseable or output serialization fails.
#[wasm_bindgen]
pub fn verify_receipt_json(
    receipt_json: &str,
    expected_digest_json: Option<String>,
) -> Result<String, String> {
    let receipt = ProofReceipt::from_json(receipt_json).map_err(|e| e.to_string())?;
    let expected: Option<DualDigest> = match expected_digest_json {
        Some(raw) => Some(serde_json::from_str(&raw).map_err(|e| e.to_string())?),
        None => None,
    };

    let outcome = match receipt.verify_offline(expected.as_ref()) {
        Ok(()) => WasmVerifyOutcome {
            valid: true,
            receipt_id: receipt.receipt_id,
            error: None,
        },
        Err(err) => WasmVerifyOutcome {
            valid: false,
            receipt_id: receipt.receipt_id,
            error: Some(err.to_string()),
        },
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
            Ok(()) => WasmVerifyOutcome {
                valid: true,
                receipt_id: receipt.receipt_id,
                error: None,
            },
            Err(err) => WasmVerifyOutcome {
                valid: false,
                receipt_id: receipt.receipt_id,
                error: Some(err.to_string()),
            },
        };
    serde_json::to_string(&outcome).map_err(|e| e.to_string())
}
