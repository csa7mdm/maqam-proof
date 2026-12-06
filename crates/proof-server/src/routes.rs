use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use proof_core::{AnchorReceipt, DualDigest, ProofError, ProofReceipt, ReceiptDraft};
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
}

/// Allowlisted DTO returned by stateless `POST /v1/verify`.
#[derive(Debug, Serialize, Deserialize)]
pub struct VerifyResponseDto {
    /// Whether all cryptographic checks passed.
    pub valid: bool,
    /// Receipt identifier extracted from the supplied receipt.
    pub receipt_id: String,
    /// Failure reason when `valid == false`, omitted when valid.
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

/// Strictly stateless offline cryptographic verification with ZERO database lookups.
async fn post_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Json<VerifyResponseDto> {
    let t0 = Instant::now();
    let outcome = verify_stateless(&req.receipt, req.expected_digest.as_ref());
    state.metrics.record_verify(elapsed_us(t0));

    match outcome {
        Ok(()) => Json(VerifyResponseDto {
            valid: true,
            receipt_id: req.receipt.receipt_id,
            error: None,
        }),
        Err(err) => Json(VerifyResponseDto {
            valid: false,
            receipt_id: req.receipt.receipt_id,
            error: Some(err.to_string()),
        }),
    }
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
) -> Result<(), ProofError> {
    receipt.verify_offline(expected_digest)?;
    let sha256_raw = receipt.digest.sha256_bytes()?;
    for token in &receipt.timestamps {
        verify_timestamp_token(&sha256_raw, token)?;
    }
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
                let _ = verify_ots_anchor(&root_bytes, anchor)?;
            }
        }
    }
    Ok(())
}

fn elapsed_us(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX)
}
