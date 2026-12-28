#![forbid(unsafe_code)]

//! `proof-server` binary entry point — binds Axum HTTP server + hourly Merkle batcher.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use proof_core::AnchorProvider;
use proof_ots::{MockOtsProvider, OtsCalendarClient};
use proof_server::auth::{hash_bearer_token, RateLimiter};
use proof_server::batcher::flush_pending_batches;
use proof_server::metrics::MetricsRegistry;
use proof_server::store::{ProofStore, SqliteStore};
use proof_server::writer::StampWriteCoalescer;
use proof_server::{build_router, load_server_signer_from_seed, AppState};
use proof_tsa::HttpTsaClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = std::env::var("MPROOF_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()?;
    let db_path = PathBuf::from(
        std::env::var("MPROOF_DB_PATH").unwrap_or_else(|_| "maqam-proof.sqlite".to_owned()),
    );
    let batch_interval_secs: u64 = std::env::var("MPROOF_BATCH_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3600);

    let store: Arc<dyn ProofStore> = Arc::new(SqliteStore::open(&db_path)?);
    let writer = StampWriteCoalescer::spawn(Arc::clone(&store), 256, Duration::from_millis(2))?;
    let key_id = std::env::var("MPROOF_KEY_ID").unwrap_or_else(|_| "maqam-server-v1".to_owned());
    let signer = Arc::new(load_server_signer_from_seed(
        key_id,
        std::env::var("MPROOF_SIGNING_KEY_HEX").ok(),
    )?);
    let anchor_provider: Arc<dyn AnchorProvider> = match std::env::var("MPROOF_OTS_MODE").as_deref()
    {
        Ok("calendar") => Arc::new(OtsCalendarClient::default()),
        _ => Arc::new(MockOtsProvider::new(0)),
    };
    let tsa_provider = match std::env::var("MPROOF_TSA_MODE").as_deref() {
        Ok("freetsa") => {
            Some(Arc::new(HttpTsaClient::freetsa()) as Arc<dyn proof_core::TimestampAuthority>)
        }
        _ => None,
    };
    let admin_token_hash = std::env::var("MPROOF_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|raw| hash_bearer_token(raw.trim()));

    let state = Arc::new(AppState {
        store,
        signer,
        anchor_provider,
        tsa_provider,
        rate_limiter: RateLimiter::new(),
        metrics: MetricsRegistry::new(),
        admin_token_hash,
        fixed_clock: None,
        writer: Some(writer),
    });

    // Background hourly Merkle batcher
    let batch_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(batch_interval_secs));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let now = batch_state.now_unix();
            if let Ok(summary) = flush_pending_batches(
                batch_state.store.as_ref(),
                batch_state.signer.as_ref(),
                batch_state.anchor_provider.as_ref(),
                now,
            ) {
                for _ in &summary.batches {
                    batch_state.metrics.record_batch();
                }
            }
        }
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    println!("proof-server listening on http://{bind_addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
