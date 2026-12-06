#![forbid(unsafe_code)]

//! Reproducible 2,000-request 20-tenant disk-backed `SQLite` WAL + Group-Commit
//! Shark Tank stress benchmark for `proof-server`.
//!
//! Run with: `cargo run --release --example shark_tank -p proof-server`

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use proof_core::{DualDigest, Ed25519Signer};
use proof_ots::MockOtsProvider;
use proof_server::auth::{hash_bearer_token, RateLimiter};
use proof_server::batcher::flush_pending_batches;
use proof_server::metrics::MetricsRegistry;
use proof_server::store::{ProofStore, SqliteStore, TenantRecord};
use proof_server::writer::StampWriteCoalescer;
use proof_server::{build_router, AppState};
use proof_tsa::MockTsa;
use serde_json::json;
use tower::ServiceExt;

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
#[tokio::main]
async fn main() {
    let db_path =
        std::env::temp_dir().join(format!("mproof-shark-tank-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    let store: Arc<dyn ProofStore> = Arc::new(SqliteStore::open(&db_path).expect("disk sqlite"));
    let tenant_count = 20usize;
    for t in 0..tenant_count {
        store
            .create_tenant(&TenantRecord {
                tenant_id: format!("shark-{t}"),
                brand_name: format!("Shark {t}"),
                api_key_hash: hash_bearer_token(&format!("key-shark-{t}")),
                anchor_policy: "dual_triad".to_owned(),
                webhook_url: Some(format!("https://shark-{t}.example/hook")),
                webhook_secret: Some(format!("whsec_shark_{t}")),
                rate_limit_per_min: 100_000,
                created_at_unix: 1_765_060_000,
            })
            .expect("tenant");
    }

    let writer = StampWriteCoalescer::spawn(Arc::clone(&store), 256, Duration::from_millis(2))
        .expect("spawns coalescer");
    let mut seed = [0x66u8; 32];
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        signer: Arc::new(Ed25519Signer::from_seed_bytes("shark-key", &mut seed)),
        anchor_provider: Arc::new(MockOtsProvider::new(1_765_060_000)),
        tsa_provider: Some(Arc::new(MockTsa::new(1_765_060_000))),
        rate_limiter: RateLimiter::new(),
        metrics: MetricsRegistry::new(),
        admin_token_hash: None,
        fixed_clock: Some(1_765_060_000),
        writer: Some(writer),
    });
    let app = build_router(Arc::clone(&state));

    let total = 2_000usize;
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(total);
    for i in 0..total {
        let app_c = app.clone();
        let bearer = format!("Bearer key-shark-{}", i % tenant_count);
        handles.push(tokio::spawn(async move {
            let req_t0 = Instant::now();
            let digest = DualDigest::from_bytes(format!("shark-payload-{i}").as_bytes());
            let body = serde_json::to_string(&json!({
                "digest": digest,
                "receipt_id": format!("rcpt_shark_{i}")
            }))
            .expect("json");
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/stamps")
                        .header("authorization", bearer)
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .expect("req"),
                )
                .await
                .expect("resp");
            (resp.status(), req_t0.elapsed().as_micros())
        }));
    }

    let mut latencies_us = Vec::with_capacity(total);
    let mut errors = 0usize;
    for h in handles {
        let (st, us) = h.await.expect("join");
        if st != StatusCode::CREATED {
            errors += 1;
        }
        latencies_us.push(u64::try_from(us).unwrap_or(u64::MAX));
    }
    let total_s = t0.elapsed().as_secs_f64();
    latencies_us.sort_unstable();
    let p50_ms = latencies_us[total / 2] as f64 / 1000.0;
    let p95_ms = latencies_us[(total * 95) / 100] as f64 / 1000.0;
    let p99_ms = latencies_us[(total * 99) / 100] as f64 / 1000.0;
    let max_ms = latencies_us[total - 1] as f64 / 1000.0;

    let t_batch = Instant::now();
    let flush = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_060_100,
    )
    .expect("flush");
    let batch_ms = t_batch.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "disk_sqlite_concurrent_stamps": total,
            "tenants": tenant_count,
            "group_commit_enabled": true,
            "errors": errors,
            "wall_secs": (total_s * 100.0).round() / 100.0,
            "rps": (total as f64 / total_s).round(),
            "p50_ms": (p50_ms * 100.0).round() / 100.0,
            "p95_ms": (p95_ms * 100.0).round() / 100.0,
            "p99_ms": (p99_ms * 100.0).round() / 100.0,
            "max_ms": (max_ms * 100.0).round() / 100.0,
            "batch_flush_2000_stamps_ms": (batch_ms * 100.0).round() / 100.0,
            "batches_committed": flush.batches.len(),
            "webhooks_signed": flush.webhook_deliveries.len(),
        }))
        .expect("json")
    );

    drop(state);
    drop(store);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
}
