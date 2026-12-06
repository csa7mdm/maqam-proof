use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::async_trait;
use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::StatusCode;
use sha2::{Digest as Sha2Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::store::TenantRecord;
use crate::AppState;

/// Computes the lowercase hex `SHA-256` hash of a bearer API key or admin token.
#[must_use]
pub fn hash_bearer_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex::encode(digest)
}

/// Constant-time string comparison for hex hashes or HMAC signatures.
#[must_use]
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Per-tenant fixed-window (60-second) rate limiter.
#[derive(Debug, Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<String, (u64, u32)>>,
}

impl RateLimiter {
    /// Creates an empty [`RateLimiter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks and increments the per-minute quota for `tenant_id`.
    /// Returns `true` if allowed, `false` if the tenant exceeded `limit_per_min`.
    #[must_use]
    pub fn check_and_record(&self, tenant_id: &str, now_unix: u64, limit_per_min: u32) -> bool {
        let window_id = now_unix / 60;
        let Ok(mut guard) = self.windows.lock() else {
            return false;
        };
        let entry = guard.entry(tenant_id.to_owned()).or_insert((window_id, 0));
        if entry.0 != window_id {
            *entry = (window_id, 0);
        }
        if entry.1 >= limit_per_min {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// Axum extractor authenticating a white-label tenant via `Authorization: Bearer <api_key>`,
/// enforcing constant-time hash comparison and per-tenant rate limiting.
#[derive(Debug, Clone)]
pub struct TenantAuth {
    /// Authenticated tenant record.
    pub tenant: TenantRecord,
}

#[async_trait]
impl FromRequestParts<Arc<AppState>> for TenantAuth {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token =
            extract_bearer(parts).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let candidate_hash = hash_bearer_token(token);

        let tenant = state
            .store
            .find_tenant_by_key_hash(&candidate_hash)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "store error"))?
            .ok_or((StatusCode::UNAUTHORIZED, "invalid api key"))?;

        if !constant_time_eq_str(&tenant.api_key_hash, &candidate_hash) {
            return Err((StatusCode::UNAUTHORIZED, "invalid api key"));
        }

        let now = state.now_unix();
        if !state
            .rate_limiter
            .check_and_record(&tenant.tenant_id, now, tenant.rate_limit_per_min)
        {
            state.metrics.record_rate_limited();
            return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"));
        }

        Ok(Self { tenant })
    }
}

/// Axum extractor authenticating an operator for `GET /metrics` via a separate
/// admin bearer token (`admin_token_hash`), isolated from tenant API keys.
#[derive(Debug, Clone, Copy)]
pub struct AdminAuth;

#[async_trait]
impl FromRequestParts<Arc<AppState>> for AdminAuth {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let expected_hash = state
            .admin_token_hash
            .as_deref()
            .ok_or((StatusCode::UNAUTHORIZED, "admin metrics disabled"))?;
        let token =
            extract_bearer(parts).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let candidate_hash = hash_bearer_token(token);

        if !constant_time_eq_str(expected_hash, &candidate_hash) {
            return Err((StatusCode::UNAUTHORIZED, "invalid admin token"));
        }

        Ok(Self)
    }
}

fn extract_bearer(parts: &Parts) -> Option<&str> {
    let header = parts.headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = header.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}
