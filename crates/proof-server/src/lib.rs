#![forbid(unsafe_code)]

//! `proof-server` — Ultra-lean white-label multi-tenant Axum HTTP API,
//! hourly RFC 6962 Merkle batcher, HMAC-SHA256 webhooks, and `SQLite` WAL store
//! for **Maqam Proof (وثيقة)**.

pub mod auth;
pub mod batcher;
pub mod metrics;
pub mod routes;
pub mod store;
pub mod webhook;
pub mod writer;

use std::sync::Arc;

use axum::Router;
use proof_core::{AnchorProvider, Signer, TimestampAuthority};

use crate::auth::RateLimiter;
use crate::metrics::MetricsRegistry;
use crate::store::ProofStore;
use crate::writer::StampWriteCoalescer;

/// Shared application state injected into Axum handlers.
pub struct AppState {
    /// Pluggable multi-tenant storage backend (`SqliteStore` by default).
    pub store: Arc<dyn ProofStore>,
    /// Crypto-agile receipt signer (`Ed25519Signer` in Phase 1).
    pub signer: Arc<dyn Signer>,
    /// Pluggable public anchoring provider (`MockOtsProvider` / `OtsCalendarClient`).
    pub anchor_provider: Arc<dyn AnchorProvider>,
    /// Optional RFC 3161 TSA provider (`MockTsa` / `HttpTsaClient`).
    pub tsa_provider: Option<Arc<dyn TimestampAuthority>>,
    /// Per-tenant rate limiter.
    pub rate_limiter: RateLimiter,
    /// Zero-PII telemetry registry exposed only via `AdminAuth` on `GET /metrics`.
    pub metrics: MetricsRegistry,
    /// Optional SHA-256 hex hash of the operator admin bearer token for `GET /metrics`.
    pub admin_token_hash: Option<String>,
    /// Optional fixed clock override for deterministic testing.
    pub fixed_clock: Option<u64>,
    /// Optional Group-Commit write coalescer for high-throughput cloud disk IOPS resilience.
    pub writer: Option<StampWriteCoalescer>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("signer_key_id", &self.signer.key_id())
            .field("anchor_provider", &self.anchor_provider.provider_id())
            .field(
                "tsa_provider",
                &self.tsa_provider.as_ref().map(|t| t.authority_id()),
            )
            .field("admin_token_configured", &self.admin_token_hash.is_some())
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Returns the current Unix timestamp in seconds (or the fixed test clock if set).
    #[must_use]
    pub fn now_unix(&self) -> u64 {
        if let Some(ts) = self.fixed_clock {
            return ts;
        }
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Constructs the Axum HTTP [`Router`] for `proof-server`.
pub fn build_router(state: Arc<AppState>) -> Router {
    routes::router(state)
}
