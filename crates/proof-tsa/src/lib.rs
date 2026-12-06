#![forbid(unsafe_code)]

//! `proof-tsa` — Pure-Rust RFC 3161 Timestamp Authority client and offline verifier
//! supporting `FreeTSA` (dev/free tier), EU eIDAS QTSPs, and Egypt ITIDA-licensed CAs.

pub mod cms_verify;
pub mod der;

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proof_core::{ProofError, TimestampAuthority, TimestampToken};

pub use cms_verify::{verify_cms_timestamp_resp, VerifiedCmsTimestamp};
pub use der::{
    build_mock_timestamp_resp, build_timestamp_req, verify_timestamp_resp, ParsedTsaResponse,
};

/// Default public `FreeTSA` RFC 3161 endpoint (dev / free tier).
pub const FREETSA_ENDPOINT: &str = "https://freetsa.org/tsr";

/// Deterministic offline RFC 3161 mock TSA for unit tests and air-gapped development.
#[derive(Debug, Clone)]
pub struct MockTsa {
    /// Fixed Unix timestamp embedded in issued tokens.
    pub issued_at_unix: u64,
}

impl MockTsa {
    /// Creates a new deterministic [`MockTsa`] issuing tokens at `issued_at_unix`.
    #[must_use]
    pub const fn new(issued_at_unix: u64) -> Self {
        Self { issued_at_unix }
    }
}

impl TimestampAuthority for MockTsa {
    fn authority_id(&self) -> &'static str {
        "mock-rfc3161"
    }

    fn stamp_sha256(&self, sha256_digest: &[u8; 32]) -> Result<TimestampToken, ProofError> {
        let resp_der = build_mock_timestamp_resp(sha256_digest, 0, self.issued_at_unix);
        Ok(TimestampToken {
            authority: self.authority_id().to_owned(),
            hash_alg: "sha256".to_owned(),
            der_token_hex: hex::encode(resp_der),
            issued_at_unix: self.issued_at_unix,
        })
    }

    fn verify_token(
        &self,
        sha256_digest: &[u8; 32],
        token: &TimestampToken,
    ) -> Result<(), ProofError> {
        verify_timestamp_token(sha256_digest, token)
    }
}

/// HTTP RFC 3161 TSA client compatible with `FreeTSA`, EU eIDAS QTSPs, and Egypt ITIDA CAs.
#[derive(Debug, Clone)]
pub struct HttpTsaClient {
    authority_label: &'static str,
    endpoint_url: String,
    timeout: Duration,
}

impl HttpTsaClient {
    /// Creates an [`HttpTsaClient`] targeting the public `FreeTSA` endpoint.
    #[must_use]
    pub fn freetsa() -> Self {
        Self {
            authority_label: "freetsa",
            endpoint_url: FREETSA_ENDPOINT.to_owned(),
            timeout: Duration::from_secs(15),
        }
    }

    /// Creates an [`HttpTsaClient`] targeting a custom RFC 3161 endpoint (e.g. ITIDA CA or eIDAS QTSP).
    #[must_use]
    pub fn custom(
        authority_label: &'static str,
        endpoint_url: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            authority_label,
            endpoint_url: endpoint_url.into(),
            timeout,
        }
    }
}

impl TimestampAuthority for HttpTsaClient {
    fn authority_id(&self) -> &'static str {
        self.authority_label
    }

    fn stamp_sha256(&self, sha256_digest: &[u8; 32]) -> Result<TimestampToken, ProofError> {
        let req_der = build_timestamp_req(sha256_digest, None, true);
        let agent = ureq::AgentBuilder::new().timeout(self.timeout).build();
        let response = agent
            .post(&self.endpoint_url)
            .set("Content-Type", "application/timestamp-query")
            .send_bytes(&req_der)
            .map_err(|e| ProofError::Provider(format!("TSA HTTP request failed: {e}")))?;

        let mut resp_der = Vec::new();
        response
            .into_reader()
            .take(512 * 1024)
            .read_to_end(&mut resp_der)
            .map_err(|e| ProofError::Provider(format!("failed to read TSA response: {e}")))?;

        let _ = verify_timestamp_resp(&resp_der, sha256_digest)?;

        let issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        Ok(TimestampToken {
            authority: self.authority_label.to_owned(),
            hash_alg: "sha256".to_owned(),
            der_token_hex: hex::encode(resp_der),
            issued_at_unix,
        })
    }

    fn verify_token(
        &self,
        sha256_digest: &[u8; 32],
        token: &TimestampToken,
    ) -> Result<(), ProofError> {
        verify_timestamp_token(sha256_digest, token)
    }
}

/// Offline verification helper for any RFC 3161 [`TimestampToken`] stored in a receipt.
///
/// # Errors
/// Returns [`ProofError`] if `hash_alg` is not `sha256`, `der_token_hex` is invalid hex,
/// or the embedded `TimeStampResp` fails validation against `sha256_digest`.
pub fn verify_timestamp_token(
    sha256_digest: &[u8; 32],
    token: &TimestampToken,
) -> Result<(), ProofError> {
    if token.hash_alg != "sha256" {
        return Err(ProofError::UnsupportedAlgorithm(token.hash_alg.clone()));
    }
    let resp_der = hex::decode(&token.der_token_hex).map_err(|_| {
        ProofError::Provider("invalid hex in TimestampToken.der_token_hex".to_owned())
    })?;
    let _ = verify_timestamp_resp(&resp_der, sha256_digest)?;
    Ok(())
}

/// Production-grade offline cryptographic verification of an RFC 3161 [`TimestampToken`]
/// against a pinned trusted TSA X.509 certificate (`trusted_tsa_cert_der`), verifying
/// CMS `SignedData`, `messageDigest`, `signedAttrs`, and RSA/ECDSA signature.
///
/// # Errors
/// Returns [`ProofError`] if decoding, digest matching, or cryptographic verification fails.
pub fn verify_timestamp_token_with_cert(
    sha256_digest: &[u8; 32],
    token: &TimestampToken,
    trusted_tsa_cert_der: &[u8],
) -> Result<VerifiedCmsTimestamp, ProofError> {
    if token.hash_alg != "sha256" {
        return Err(ProofError::UnsupportedAlgorithm(token.hash_alg.clone()));
    }
    let resp_der = hex::decode(&token.der_token_hex).map_err(|_| {
        ProofError::Provider("invalid hex in TimestampToken.der_token_hex".to_owned())
    })?;
    verify_cms_timestamp_resp(&resp_der, sha256_digest, trusted_tsa_cert_der)
}
