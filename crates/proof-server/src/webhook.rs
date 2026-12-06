use hmac::{Hmac, Mac};
use proof_core::ProofError;
use sha2::Sha256;

use crate::auth::constant_time_eq_str;
use crate::store::ProofStore;

type HmacSha256 = Hmac<Sha256>;

/// Default webhook timestamp tolerance window (5 minutes = 300 seconds).
pub const DEFAULT_TIMESTAMP_TOLERANCE_SECS: u64 = 300;

/// Signed outbound webhook delivery produced when a Merkle batch completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookDelivery {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Target webhook URL configured for the tenant.
    pub target_url: String,
    /// Unique event identifier (`X-Maqam-Event-Id`) used for replay deduplication.
    pub event_id: String,
    /// Issuance timestamp (`X-Maqam-Timestamp`) in Unix seconds.
    pub timestamp_unix: u64,
    /// `X-Maqam-Signature` header value (`sha256=<64-char-hex>`).
    pub signature_header: String,
    /// Exact raw JSON body bytes over which the HMAC was computed.
    pub raw_body: Vec<u8>,
}

/// Computes `sha256=<hex>` HMAC-SHA256 over `"{timestamp_unix}.{event_id}.".as_bytes() || raw_body`.
///
/// # Errors
/// Returns [`ProofError::Provider`] if the HMAC key cannot be initialized.
pub fn sign_webhook_payload(
    secret: &str,
    timestamp_unix: u64,
    event_id: &str,
    raw_body: &[u8],
) -> Result<String, ProofError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| ProofError::Provider(format!("invalid hmac secret: {e}")))?;
    mac.update(timestamp_unix.to_string().as_bytes());
    mac.update(b".");
    mac.update(event_id.as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha256={}", hex::encode(tag)))
}

/// Verifies a [`WebhookDelivery`] using:
/// 1. Timestamp tolerance check (`|now_unix - timestamp_unix| <= tolerance_secs`)
/// 2. Timing-safe HMAC-SHA256 verification over the exact raw body bytes
/// 3. Durable `SQLite`-backed `event_id` replay deduplication (`webhook_events` table)
///
/// # Errors
/// Returns [`ProofError::InvalidSignature`] on timestamp drift, bad signature, or replay.
pub fn verify_webhook_delivery(
    store: &dyn ProofStore,
    secret: &str,
    delivery: &WebhookDelivery,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<(), ProofError> {
    let drift = now_unix.abs_diff(delivery.timestamp_unix);
    if drift > tolerance_secs {
        return Err(ProofError::InvalidSignature(format!(
            "webhook timestamp drift {drift}s exceeds tolerance {tolerance_secs}s"
        )));
    }

    let expected = sign_webhook_payload(
        secret,
        delivery.timestamp_unix,
        &delivery.event_id,
        &delivery.raw_body,
    )?;
    if !constant_time_eq_str(&expected, &delivery.signature_header) {
        return Err(ProofError::InvalidSignature(
            "webhook HMAC-SHA256 signature mismatch".to_owned(),
        ));
    }

    let expires_at = delivery.timestamp_unix.saturating_add(tolerance_secs);
    let is_new = store.record_webhook_event_if_new(
        &delivery.tenant_id,
        &delivery.event_id,
        now_unix,
        expires_at,
    )?;
    if !is_new {
        return Err(ProofError::InvalidSignature(format!(
            "replayed webhook event_id: {}",
            delivery.event_id
        )));
    }

    Ok(())
}
