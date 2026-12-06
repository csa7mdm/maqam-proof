use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use proof_core::{DualDigest, Ed25519Signer, ProofError};
use proof_nda::{hash_nda_template, hash_party_id};
use proof_ots::MockOtsProvider;
use proof_server::auth::{hash_bearer_token, RateLimiter};
use proof_server::batcher::flush_pending_batches;
use proof_server::metrics::{MetricsRegistry, MetricsSnapshot};
use proof_server::routes::{
    BatchResponseDto, HealthDto, NdaResponseDto, StampResponseDto, VerifyResponseDto,
};
use proof_server::store::{ProofStore, SqliteStore, StoredBatch, TenantRecord};
use proof_server::webhook::{verify_webhook_delivery, DEFAULT_TIMESTAMP_TOLERANCE_SECS};
use proof_server::{build_router, AppState};
use proof_tsa::MockTsa;
use serde_json::{json, Value};
use tower::ServiceExt;

fn test_state(store: Arc<SqliteStore>, admin_token: Option<&str>) -> Arc<AppState> {
    let mut seed = [0x77u8; 32];
    let signer = Arc::new(Ed25519Signer::from_seed_bytes("srv-test-key", &mut seed));
    Arc::new(AppState {
        store,
        signer,
        anchor_provider: Arc::new(MockOtsProvider::new(1_765_030_000)),
        tsa_provider: Some(Arc::new(MockTsa::new(1_765_030_000))),
        rate_limiter: RateLimiter::new(),
        metrics: MetricsRegistry::new(),
        admin_token_hash: admin_token.map(hash_bearer_token),
        fixed_clock: Some(1_765_030_000),
        writer: None,
    })
}

fn seed_tenant(store: &SqliteStore, id: &str, raw_key: &str, policy: &str, rate_limit: u32) {
    store
        .create_tenant(&TenantRecord {
            tenant_id: id.to_owned(),
            brand_name: format!("Brand {id}"),
            api_key_hash: hash_bearer_token(raw_key),
            anchor_policy: policy.to_owned(),
            webhook_url: Some(format!("https://{id}.example/webhooks/maqam")),
            webhook_secret: Some(format!("whsec_{id}_secret")),
            rate_limit_per_min: rate_limit,
            created_at_unix: 1_765_000_000,
        })
        .expect("creates tenant");
}

async fn send_json(
    app: &Router,
    uri: &str,
    bearer: Option<&str>,
    body: &Value,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let resp = app
        .clone()
        .oneshot(
            builder
                .body(Body::from(serde_json::to_string(body).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, bytes)
}

async fn send_get(app: &Router, uri: &str, bearer: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn authz_tenant_isolation_and_admin_metrics_gate() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("in-memory sqlite"));
    seed_tenant(&store, "warsha", "key-warsha-1", "dual_triad", 60);
    seed_tenant(&store, "bank-eg", "key-bank-2", "ots_only", 60);

    let app = build_router(test_state(store, Some("ops-admin-secret")));

    // 1. Missing bearer token -> 401
    let (status, _) = send_json(&app, "/v1/stamps", None, &json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Tenant A issues a stamp
    let digest = DualDigest::from_bytes(b"warsha-private-script");
    let (status, _) = send_json(
        &app,
        "/v1/stamps",
        Some("key-warsha-1"),
        &json!({ "digest": digest, "receipt_id": "rcpt_warsha_001" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 3. Tenant B cannot read Tenant A's stamp -> 404 (zero cross-tenant leak)
    let (status, _) = send_get(&app, "/v1/stamps/rcpt_warsha_001", Some("key-bank-2")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 4. Tenant key rejected on operator-only GET /metrics -> 401
    let (status, _) = send_get(&app, "/metrics", Some("key-warsha-1")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Admin token succeeds on GET /metrics -> 200
    let (status, bytes) = send_get(&app, "/metrics", Some("ops-admin-secret")).await;
    assert_eq!(status, StatusCode::OK);
    let snap: MetricsSnapshot = serde_json::from_slice(&bytes).expect("metrics json");
    assert_eq!(snap.stamps_total, 1);
}

#[tokio::test]
async fn rate_limiting_enforces_429_per_tenant() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("sqlite"));
    seed_tenant(&store, "tight-tenant", "key-tight", "ots_only", 2);
    let app = build_router(test_state(store, None));

    for expected in [
        StatusCode::NOT_FOUND,
        StatusCode::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (status, _) = send_get(&app, "/v1/stamps/missing", Some("key-tight")).await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn full_stamp_batch_verify_nda_and_health() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("sqlite"));
    seed_tenant(&store, "warsha", "key-warsha", "dual_triad", 120);
    let state = test_state(store, Some("admin-tok"));
    let app = build_router(Arc::clone(&state));

    let (status, bytes) = send_get(&app, "/health", None).await;
    assert_eq!(status, StatusCode::OK);
    let health: HealthDto = serde_json::from_slice(&bytes).expect("health json");
    assert_eq!(health.status, "ok");

    let d1 = DualDigest::from_bytes(b"artifact-1");
    let d2 = DualDigest::from_bytes(b"artifact-2");
    for (rid, d) in [("rcpt_1", &d1), ("rcpt_2", &d2)] {
        let (st, _) = send_json(
            &app,
            "/v1/stamps",
            Some("key-warsha"),
            &json!({ "digest": d, "receipt_id": rid }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    let flush = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_030_050,
    )
    .expect("batch flushes");
    assert_eq!(flush.batches.len(), 1);
    let root_hex = flush.batches[0].merkle_root.clone();

    let (st, bytes) = send_get(&app, &format!("/v1/batches/{root_hex}"), Some("key-warsha")).await;
    assert_eq!(st, StatusCode::OK);
    let batch_dto: BatchResponseDto = serde_json::from_slice(&bytes).expect("batch json");
    assert_eq!(batch_dto.leaf_count, 2);

    let (st, bytes) = send_get(&app, "/v1/stamps/rcpt_1", Some("key-warsha")).await;
    assert_eq!(st, StatusCode::OK);
    let stamp_dto: StampResponseDto = serde_json::from_slice(&bytes).expect("stamp json");
    assert_eq!(stamp_dto.batch_root.as_deref(), Some(root_hex.as_str()));

    let (st, bytes) = send_json(
        &app,
        "/v1/verify",
        None,
        &json!({ "receipt": stamp_dto.receipt, "expected_digest": d1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let verified: VerifyResponseDto = serde_json::from_slice(&bytes).expect("verify json");
    assert!(
        verified.valid,
        "stateless verify error: {:?}",
        verified.error
    );

    let (st, bytes) = send_json(
        &app,
        "/v1/nda/sign",
        Some("key-warsha"),
        &json!({
            "creator_hash": hash_party_id("s", "alice"),
            "viewer_hash": hash_party_id("s", "bob"),
            "artifact_digest": d1,
            "nda_hash": hash_nda_template("Mutual NDA v1"),
            "receipt_id": "nda_warsha_1"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let nda_dto: NdaResponseDto = serde_json::from_slice(&bytes).expect("nda json");
    nda_dto
        .receipt
        .verify_offline(Some(&d1), Some("Mutual NDA v1"))
        .expect("NDA verifies offline");
}

#[tokio::test]
async fn webhook_hmac_timestamp_and_restart_replay_dedupe() {
    let db_path = std::env::temp_dir().join(format!(
        "maqam-proof-webhook-test-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);

    let store = Arc::new(SqliteStore::open(&db_path).expect("file sqlite"));
    seed_tenant(&store, "warsha", "key-warsha", "ots_only", 120);
    let state = test_state(Arc::clone(&store), None);
    let app = build_router(Arc::clone(&state));

    let d1 = DualDigest::from_bytes(b"webhook-artifact");
    let (st, _) = send_json(
        &app,
        "/v1/stamps",
        Some("key-warsha"),
        &json!({ "digest": d1, "receipt_id": "rcpt_wh_1" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let flush = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_030_050,
    )
    .expect("batch flushes");
    let delivery = &flush.webhook_deliveries[0];

    let mut tampered = delivery.clone();
    tampered.raw_body.push(b' ');
    assert!(matches!(
        verify_webhook_delivery(
            store.as_ref(),
            "whsec_warsha_secret",
            &tampered,
            1_765_030_060,
            DEFAULT_TIMESTAMP_TOLERANCE_SECS
        ),
        Err(ProofError::InvalidSignature(_))
    ));
    assert!(matches!(
        verify_webhook_delivery(
            store.as_ref(),
            "whsec_warsha_secret",
            delivery,
            1_765_030_050 + 600,
            DEFAULT_TIMESTAMP_TOLERANCE_SECS
        ),
        Err(ProofError::InvalidSignature(_))
    ));
    verify_webhook_delivery(
        store.as_ref(),
        "whsec_warsha_secret",
        delivery,
        1_765_030_060,
        DEFAULT_TIMESTAMP_TOLERANCE_SECS,
    )
    .expect("first webhook delivery verifies");

    // Re-open SQLite from disk to prove replay dedupe survives restarts
    let reopened = SqliteStore::open(&db_path).expect("reopens sqlite");
    assert!(matches!(
        verify_webhook_delivery(
            &reopened,
            "whsec_warsha_secret",
            delivery,
            1_765_030_065,
            DEFAULT_TIMESTAMP_TOLERANCE_SECS
        ),
        Err(ProofError::InvalidSignature(_))
    ));

    drop(reopened);
    drop(store);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
}

#[test]
fn migration_0001_up_and_down_reversibility() {
    let store = SqliteStore::open_in_memory().expect("applies 0001_init.sql");
    assert_eq!(store.table_count().expect("counts tables"), 5);
    store
        .rollback_0002()
        .expect("applies 0002_batch_chain_down.sql");
    store.rollback_0001().expect("applies 0001_init_down.sql");
    assert_eq!(store.table_count().expect("counts tables"), 0);
}

#[tokio::test]
async fn tamper_evident_batch_chain_links_sequential_roots() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("sqlite"));
    seed_tenant(&store, "chain-co", "key-chain", "ots_only", 60);
    let state = test_state(Arc::clone(&store), None);
    let app = build_router(Arc::clone(&state));

    // Batch 1 (genesis)
    let (st, _) = send_json(
        &app,
        "/v1/stamps",
        Some("key-chain"),
        &json!({ "digest": DualDigest::from_bytes(b"hour-1"), "receipt_id": "rcpt_h1" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let f1 = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_040_000,
    )
    .expect("flush 1");
    assert_eq!(f1.batches[0].prev_batch_root, None);

    // Batch 2 links to Batch 1's merkle_root
    let (st, _) = send_json(
        &app,
        "/v1/stamps",
        Some("key-chain"),
        &json!({ "digest": DualDigest::from_bytes(b"hour-2"), "receipt_id": "rcpt_h2" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let f2 = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_043_600,
    )
    .expect("flush 2");
    assert_eq!(
        f2.batches[0].prev_batch_root.as_deref(),
        Some(f1.batches[0].merkle_root.as_str())
    );

    let verified_len = store
        .verify_tenant_batch_chain("chain-co")
        .expect("batch chain intact");
    assert_eq!(verified_len, 2);

    // Negative tamper test: forged batch with mismatched prev_batch_root MUST fail chain verification
    store
        .commit_batch(
            &StoredBatch {
                merkle_root: "aa".repeat(32),
                tenant_id: "chain-co".to_owned(),
                leaf_count: 1,
                anchor: None,
                created_at_unix: 1_765_047_200,
                prev_batch_root: Some("00".repeat(32)),
            },
            &[],
        )
        .expect("commits forged batch row for tamper test");
    assert!(matches!(
        store.verify_tenant_batch_chain("chain-co"),
        Err(ProofError::InvalidMerkleProof(_))
    ));
}

#[tokio::test]
async fn group_commit_coalescer_batches_writes_and_isolates_duplicates() {
    let store: Arc<dyn ProofStore> = Arc::new(SqliteStore::open_in_memory().expect("sqlite"));
    store
        .create_tenant(&TenantRecord {
            tenant_id: "gc-tenant".to_owned(),
            brand_name: "GC".to_owned(),
            api_key_hash: hash_bearer_token("key-gc"),
            anchor_policy: "ots_only".to_owned(),
            webhook_url: None,
            webhook_secret: None,
            rate_limit_per_min: 1000,
            created_at_unix: 1_765_000_000,
        })
        .expect("tenant");

    let writer = proof_server::writer::StampWriteCoalescer::spawn(
        Arc::clone(&store),
        64,
        std::time::Duration::from_millis(2),
    )
    .expect("spawns writer");
    let mut seed = [0x44u8; 32];
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        signer: Arc::new(Ed25519Signer::from_seed_bytes("gc-key", &mut seed)),
        anchor_provider: Arc::new(MockOtsProvider::new(1_765_090_000)),
        tsa_provider: None,
        rate_limiter: RateLimiter::new(),
        metrics: MetricsRegistry::new(),
        admin_token_hash: None,
        fixed_clock: Some(1_765_090_000),
        writer: Some(writer),
    });
    let app = build_router(state);

    // Pre-seed one receipt_id so a duplicate in the concurrent burst gets 409 without poisoning others
    let (st, _) = send_json(
        &app,
        "/v1/stamps",
        Some("key-gc"),
        &json!({ "digest": DualDigest::from_bytes(b"dup-seed"), "receipt_id": "rcpt_dup" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let mut handles = Vec::new();
    for i in 0..50usize {
        let app_c = app.clone();
        handles.push(tokio::spawn(async move {
            let rid = if i == 25 {
                "rcpt_dup".to_owned()
            } else {
                format!("rcpt_gc_{i}")
            };
            let (code, _) = send_json(
                &app_c,
                "/v1/stamps",
                Some("key-gc"),
                &json!({ "digest": DualDigest::from_bytes(rid.as_bytes()), "receipt_id": rid }),
            )
            .await;
            code
        }));
    }

    let mut created = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        match h.await.expect("join") {
            StatusCode::CREATED => created += 1,
            StatusCode::CONFLICT => conflicts += 1,
            other => panic!("unexpected status: {other}"),
        }
    }
    assert_eq!(created, 49);
    assert_eq!(conflicts, 1);
}

#[tokio::test]
async fn cross_tenant_same_digest_and_receipt_id_and_invalid_nda_digest() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("sqlite"));
    seed_tenant(&store, "tenant-a", "key-a", "ots_only", 60);
    seed_tenant(&store, "tenant-b", "key-b", "ots_only", 60);
    let state = test_state(store, None);
    let app = build_router(Arc::clone(&state));

    // Both tenants stamp identical digest with identical receipt_id -> zero collision
    let shared_digest = DualDigest::from_bytes(b"identical-public-whitepaper");
    for key in ["key-a", "key-b"] {
        let (st, _) = send_json(
            &app,
            "/v1/stamps",
            Some(key),
            &json!({ "digest": shared_digest, "receipt_id": "rcpt_shared_01" }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Both tenants flush identical Merkle roots without PK collision
    let flush = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_030_100,
    )
    .expect("both tenants flush cleanly");
    assert_eq!(flush.batches.len(), 2);
    assert_eq!(flush.batches[0].merkle_root, flush.batches[1].merkle_root);

    // Malformed short artifact_digest with omitted receipt_id returns 400 (no slice panic)
    let (st, _) = send_json(
        &app,
        "/v1/nda/sign",
        Some("key-a"),
        &json!({
            "creator_hash": hash_party_id("s", "alice"),
            "viewer_hash": hash_party_id("s", "bob"),
            "artifact_digest": { "sha256": "abc", "blake3": "def" },
            "nda_hash": hash_nda_template("NDA")
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}
