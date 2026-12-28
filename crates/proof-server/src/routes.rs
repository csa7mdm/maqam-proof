use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use proof_core::{
    derive_anchor_state, AnchorReceipt, AnchorState, DualDigest, KeyTrust, ProofError,
    ProofReceipt, ReceiptDraft, TimestampStatus, TrustReport, TrustedKeyRing, CLAIM_SCOPE,
};
use proof_nda::{NdaDraft, NdaReceipt};
use proof_ots::verify_ots_anchor;
use proof_tsa::verify_timestamp_token;
use serde::{Deserialize, Serialize};

use crate::auth::{AdminAuth, TenantAuth};
use crate::metrics::MetricsSnapshot;
use crate::AppState;

/// Request payload for `POST /v1/stamps` (zero-knowledge: accepts only digests, never raw files).
#[derive(Debug, Deserialize)]
pub struct CreateStampRequest {
    /// Client-computed zero-knowledge `SHA-256` + `BLAKE3` dual digest.
    pub digest: DualDigest,
    /// Optional opaque receipt identifier.
    pub receipt_id: Option<String>,
}

/// Allowlisted DTO returned by `POST /v1/stamps` and `GET /v1/stamps/:id`.
#[derive(Debug, Serialize, Deserialize)]
pub struct StampResponseDto {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Self-contained LTV receipt.
    pub receipt: ProofReceipt,
    /// Merkle batch root if anchored, or `null` while awaiting hourly batch flush.
    pub batch_root: Option<String>,
}

/// Request payload for stateless `POST /v1/verify`.
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    /// Self-contained LTV receipt to verify offline.
    pub receipt: ProofReceipt,
    /// Optional expected artifact digest to cross-check.
    pub expected_digest: Option<DualDigest>,
    /// Optional white-label customer trusted keys (`key_id -> 64-hex Ed25519 pubkey`).
    /// Cannot override pinned official Maqam keys or set `issued_by_maqam: true`.
    #[serde(default)]
    pub trusted_keys: Option<BTreeMap<String, String>>,
}

/// Allowlisted DTO returned by stateless `POST /v1/verify`.
#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Explicit JSON DTO flags: valid, intact, issued_by_maqam, issued_by_trusted_key
pub struct VerifyResponseDto {
    /// `true` ONLY when the receipt is cryptographically intact AND signed by a pinned trusted key.
    pub valid: bool,
    /// `true` when schema, digest, Merkle proof, TSA/OTS structure, and self-contained signature are unaltered.
    pub intact: bool,
    /// `true` ONLY when `intact` AND signed by a pinned official Maqam key.
    pub issued_by_maqam: bool,
    /// `true` when `intact` AND signed by either an official Maqam key or a caller-supplied white-label key.
    pub issued_by_trusted_key: bool,
    /// Detailed key-pinning verdict (`official_match`, `trusted_custom_match`, `key_id_forged`, `unknown_key`).
    pub key_trust: KeyTrust,
    /// Honest anchoring lifecycle state (`signed`, `waiting for public anchor`, `calendar pending`, `confirmed in Bitcoin`).
    pub anchor_state: AnchorState,
    /// Honest RFC 3161 TSA certificate verification status (`none`, `not certificate-checked`, `certificate-verified`).
    pub timestamp_status: TimestampStatus,
    /// Explicit scope of what this receipt proves.
    pub claim_scope: String,
    /// Receipt identifier extracted from the supplied receipt.
    pub receipt_id: String,
    /// Failure or trust-warning reason when `valid == false`, omitted when valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request payload for `POST /v1/nda/sign` (strictly zero-PII: salted hashes and digests only).
#[derive(Debug, Deserialize)]
pub struct SignNdaRequest {
    /// Salted 64-char hex hash of the disclosing creator.
    pub creator_hash: String,
    /// Salted 64-char hex hash of the accepting viewer.
    pub viewer_hash: String,
    /// Dual digest of the protected artifact.
    pub artifact_digest: DualDigest,
    /// Dual digest of the canonicalized NDA template.
    pub nda_hash: DualDigest,
    /// Optional opaque receipt identifier.
    pub receipt_id: Option<String>,
}

/// Allowlisted DTO returned by `POST /v1/nda/sign`.
#[derive(Debug, Serialize, Deserialize)]
pub struct NdaResponseDto {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Signed bilateral Click-Wrap NDA receipt.
    pub receipt: NdaReceipt,
}

/// Allowlisted DTO returned by `GET /v1/batches/:root`.
#[derive(Debug, Serialize, Deserialize)]
pub struct BatchResponseDto {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Hex-encoded 32-byte RFC 6962 Merkle root.
    pub merkle_root: String,
    /// Number of leaves in this batch.
    pub leaf_count: usize,
    /// Optional public anchor receipt (e.g. `OpenTimestamps`).
    pub anchor: Option<AnchorReceipt>,
    /// Batch creation timestamp in Unix seconds.
    pub created_at_unix: u64,
    /// Previous batch's Merkle root for tamper-evident append-only chain (`None` for genesis).
    pub prev_batch_root: Option<String>,
}

/// Allowlisted DTO returned by public `GET /health`.
#[derive(Debug, Serialize, Deserialize)]
pub struct HealthDto {
    /// Service status (`"ok"`).
    pub status: String,
    /// Crate version.
    pub version: String,
    /// Server uptime in seconds.
    pub uptime_secs: u64,
}

/// Builds the Axum [`Router`] with explicit public, `TenantAuth`, and `AdminAuth` gates.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/metrics", get(get_metrics))
        .route("/v1/verify", post(post_verify))
        .route("/v1/stamps", post(post_stamp))
        .route("/v1/stamps/:id", get(get_stamp))
        .route("/v1/nda/sign", post(post_nda_sign))
        .route("/v1/batches/:root", get(get_batch))
        .with_state(state)
}

async fn get_health(State(state): State<Arc<AppState>>) -> Json<HealthDto> {
    Json(HealthDto {
        status: "ok".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        uptime_secs: state.metrics.uptime_secs(),
    })
}

async fn get_metrics(
    _admin: AdminAuth,
    State(state): State<Arc<AppState>>,
) -> Json<MetricsSnapshot> {
    Json(state.metrics.snapshot())
}

async fn post_stamp(
    auth: TenantAuth,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateStampRequest>,
) -> Result<(StatusCode, Json<StampResponseDto>), (StatusCode, String)> {
    let t0 = Instant::now();
    req.digest
        .validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let now = state.now_unix();
    let mut timestamps = Vec::new();
    if let Some(ref tsa) = state.tsa_provider {
        if auth.tenant.anchor_policy == "rfc3161_only" || auth.tenant.anchor_policy == "dual_triad"
        {
            let sha = req
                .digest
                .sha256_bytes()
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            let token = tsa
                .stamp_sha256(&sha)
                .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
            timestamps.push(token);
        }
    }

    let receipt_id = req
        .receipt_id
        .unwrap_or_else(|| format!("rcpt_{}_{}", &req.digest.sha256[..12], now));

    let receipt = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id,
            created_at_unix: now,
            digest: req.digest,
            merkle: None,
            anchors: Vec::new(),
            timestamps,
            provenance: Vec::new(),
        },
        state.signer.as_ref(),
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(ref writer) = state.writer {
        writer
            .submit(auth.tenant.tenant_id.clone(), receipt.clone())
            .await
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    } else {
        state
            .store
            .insert_stamp(&auth.tenant.tenant_id, &receipt)
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    }

    state.metrics.record_stamp(elapsed_us(t0));

    Ok((
        StatusCode::CREATED,
        Json(StampResponseDto {
            tenant_id: auth.tenant.tenant_id,
            receipt,
            batch_root: None,
        }),
    ))
}

async fn get_stamp(
    auth: TenantAuth,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<StampResponseDto>, (StatusCode, &'static str)> {
    let stored = state
        .store
        .get_stamp(&auth.tenant.tenant_id, &id)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "store error"))?
        .ok_or((StatusCode::NOT_FOUND, "stamp not found"))?;

    Ok(Json(StampResponseDto {
        tenant_id: stored.tenant_id,
        receipt: stored.receipt,
        batch_root: stored.batch_root,
    }))
}

/// Strictly stateless offline cryptographic & key-pinning verification with ZERO database lookups.
async fn post_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Json<VerifyResponseDto> {
    let t0 = Instant::now();
    let mut ring = TrustedKeyRing::official_maqam();
    // Self-hosted server keys outside OFFICIAL_MAQAM_KEYS are added ONLY as custom trusted keys,
    // never as official Maqam keys (so issued_by_maqam stays false for self-hosted servers).
    if !ring.is_official_key_id(state.signer.key_id()) {
        let _ = ring.add_custom(state.signer.key_id(), &state.signer.public_key_hex());
    }
    if let Some(custom_keys) = req.trusted_keys {
        for (kid, pk_hex) in custom_keys {
            if let Err(err) = ring.add_custom(kid, &pk_hex) {
                state.metrics.record_verify(elapsed_us(t0));
                return Json(VerifyResponseDto {
                    valid: false,
                    intact: false,
                    issued_by_maqam: false,
                    issued_by_trusted_key: false,
                    key_trust: KeyTrust::KeyIdForged,
                    anchor_state: derive_anchor_state(&req.receipt, false, false),
                    timestamp_status: if req.receipt.timestamps.is_empty() {
                        TimestampStatus::None
                    } else {
                        TimestampStatus::NotCertificateChecked
                    },
                    claim_scope: CLAIM_SCOPE.to_owned(),
                    receipt_id: req.receipt.receipt_id,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    let report = verify_stateless(&req.receipt, req.expected_digest.as_ref(), &ring);
    state.metrics.record_verify(elapsed_us(t0));

    Json(VerifyResponseDto {
        valid: report.intact && report.issued_by_trusted_key,
        intact: report.intact,
        issued_by_maqam: report.issued_by_maqam,
        issued_by_trusted_key: report.issued_by_trusted_key,
        key_trust: report.key_trust,
        anchor_state: report.anchor_state,
        timestamp_status: report.timestamp_status,
        claim_scope: report.claim_scope,
        receipt_id: req.receipt.receipt_id,
        error: report.error,
    })
}

async fn post_nda_sign(
    auth: TenantAuth,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SignNdaRequest>,
) -> Result<(StatusCode, Json<NdaResponseDto>), (StatusCode, String)> {
    let t0 = Instant::now();
    req.artifact_digest
        .validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let now = state.now_unix();
    let receipt_id = req
        .receipt_id
        .unwrap_or_else(|| format!("nda_{}_{}", &req.artifact_digest.sha256[..12], now));

    let receipt = NdaReceipt::issue(
        NdaDraft {
            receipt_id,
            creator_hash: req.creator_hash,
            viewer_hash: req.viewer_hash,
            artifact_digest: req.artifact_digest,
            nda_hash: req.nda_hash,
            signed_at_unix: now,
        },
        state.signer.as_ref(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    state
        .store
        .insert_nda(&auth.tenant.tenant_id, &receipt)
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;

    state.metrics.record_nda(elapsed_us(t0));

    Ok((
        StatusCode::CREATED,
        Json(NdaResponseDto {
            tenant_id: auth.tenant.tenant_id,
            receipt,
        }),
    ))
}

async fn get_batch(
    auth: TenantAuth,
    State(state): State<Arc<AppState>>,
    Path(root): Path<String>,
) -> Result<Json<BatchResponseDto>, (StatusCode, &'static str)> {
    let batch = state
        .store
        .get_batch(&auth.tenant.tenant_id, &root)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "store error"))?
        .ok_or((StatusCode::NOT_FOUND, "batch not found"))?;

    Ok(Json(BatchResponseDto {
        tenant_id: batch.tenant_id,
        merkle_root: batch.merkle_root,
        leaf_count: batch.leaf_count,
        anchor: batch.anchor,
        created_at_unix: batch.created_at_unix,
        prev_batch_root: batch.prev_batch_root,
    }))
}

fn verify_stateless(
    receipt: &ProofReceipt,
    expected_digest: Option<&DualDigest>,
    ring: &TrustedKeyRing,
) -> TrustReport {
    let mut report = receipt.verify_with_trust(expected_digest, ring);
    if !report.intact {
        return report;
    }

    if let Err(err) = verify_evidence_attachments(receipt, &mut report) {
        report.intact = false;
        report.issued_by_maqam = false;
        report.issued_by_trusted_key = false;
        report.error = Some(err.to_string());
    }
    report
}

fn verify_evidence_attachments(
    receipt: &ProofReceipt,
    report: &mut TrustReport,
) -> Result<(), ProofError> {
    let sha256_raw = receipt.digest.sha256_bytes()?;
    for token in &receipt.timestamps {
        // Structure + digest match only; no pinned TSA X.509 CA cert is checked in stateless mode.
        verify_timestamp_token(&sha256_raw, token)?;
    }
    report.timestamp_status = if receipt.timestamps.is_empty() {
        TimestampStatus::None
    } else {
        TimestampStatus::NotCertificateChecked
    };

    let mut has_bitcoin_attestation_unchecked = false;
    if let Some(ref merkle) = receipt.merkle {
        let root_bytes: [u8; 32] = hex::decode(&merkle.root)
            .map_err(|_| ProofError::InvalidHexLength {
                field: "merkle.root",
                expected_bytes: 32,
            })?
            .try_into()
            .map_err(|_| ProofError::InvalidHexLength {
                field: "merkle.root",
                expected_bytes: 32,
            })?;
        for anchor in &receipt.anchors {
            if anchor.provider.starts_with("opentimestamps") {
                let verified = verify_ots_anchor(&root_bytes, anchor)?;
                if verified.attestation_kind == "bitcoin-block-header" {
                    // Tag present in .ots proof, but block header Merkle root is not independently checked here.
                    has_bitcoin_attestation_unchecked = true;
                }
            }
        }
    }
    report.anchor_state = derive_anchor_state(receipt, has_bitcoin_attestation_unchecked, false);
    Ok(())
}

fn elapsed_us(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX)
}
