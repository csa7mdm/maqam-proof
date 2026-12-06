use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use proof_core::{DualDigest, Ed25519Signer};
use proof_ots::MockOtsProvider;
use proof_server::auth::{hash_bearer_token, RateLimiter};
use proof_server::batcher::flush_pending_batches;
use proof_server::metrics::MetricsRegistry;
use proof_server::routes::{StampResponseDto, VerifyResponseDto};
use proof_server::store::{ProofStore, SqliteStore, TenantRecord};
use proof_server::{build_router, AppState};
use proof_tsa::{verify_timestamp_resp, MockTsa};
use serde_json::json;
use tower::ServiceExt;

fn build_test_app(tenants: &[(&str, &str, u32)]) -> (Arc<AppState>, axum::Router) {
    let store = Arc::new(SqliteStore::open_in_memory().expect("in-memory sqlite"));
    for &(id, key, limit) in tenants {
        store
            .create_tenant(&TenantRecord {
                tenant_id: id.to_owned(),
                brand_name: format!("Brand {id}"),
                api_key_hash: hash_bearer_token(key),
                anchor_policy: "dual_triad".to_owned(),
                webhook_url: Some(format!("https://{id}.example/hook")),
                webhook_secret: Some(format!("whsec_{id}")),
                rate_limit_per_min: limit,
                created_at_unix: 1_765_000_000,
            })
            .expect("creates tenant");
    }
    let mut seed = [0x88u8; 32];
    let state = Arc::new(AppState {
        store,
        signer: Arc::new(Ed25519Signer::from_seed_bytes("squad-key", &mut seed)),
        anchor_provider: Arc::new(MockOtsProvider::new(1_765_050_000)),
        tsa_provider: Some(Arc::new(MockTsa::new(1_765_050_000))),
        rate_limiter: RateLimiter::new(),
        metrics: MetricsRegistry::new(),
        admin_token_hash: Some(hash_bearer_token("squad-admin")),
        fixed_clock: Some(1_765_050_000),
        writer: None,
    });
    let app = build_router(Arc::clone(&state));
    (state, app)
}

#[tokio::test]
async fn testing_squad_concurrent_500_multi_tenant_load_test() {
    let tenants = [
        ("t0", "key-t0", 1_000),
        ("t1", "key-t1", 1_000),
        ("t2", "key-t2", 1_000),
        ("t3", "key-t3", 1_000),
        ("t4", "key-t4", 1_000),
    ];
    let (state, app) = build_test_app(&tenants);

    let total_requests: usize = 500;
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(total_requests);

    for i in 0..total_requests {
        let app_clone = app.clone();
        let tenant_idx = i % tenants.len();
        let bearer = format!("Bearer {}", tenants[tenant_idx].1);
        handles.push(tokio::spawn(async move {
            let digest = DualDigest::from_bytes(format!("load-payload-{i}").as_bytes());
            let body = serde_json::to_string(&json!({
                "digest": digest,
                "receipt_id": format!("rcpt_load_{i}")
            }))
            .expect("json");
            let req = Request::builder()
                .method("POST")
                .uri("/v1/stamps")
                .header("authorization", bearer)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("req");
            let resp = app_clone.oneshot(req).await.expect("resp");
            resp.status()
        }));
    }

    let mut created_count = 0usize;
    for h in handles {
        let status = h.await.expect("task joins");
        assert_eq!(status, StatusCode::CREATED, "zero 5xx or 4xx under load");
        created_count += 1;
    }
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(created_count, total_requests);
    assert!(elapsed_ms < 30_000, "500 stamps took {elapsed_ms} ms");

    // Flush all 5 tenants' Merkle batches and verify 100 leaves per tenant
    let flush = flush_pending_batches(
        state.store.as_ref(),
        state.signer.as_ref(),
        state.anchor_provider.as_ref(),
        1_765_050_100,
    )
    .expect("all 5 tenant batches flush");
    assert_eq!(flush.batches.len(), 5);
    assert_eq!(flush.webhook_deliveries.len(), 5);
    for batch in &flush.batches {
        assert_eq!(batch.leaf_count, 100);
    }

    // Spot-check stateless /v1/verify on a post-batch stamped receipt
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/stamps/rcpt_load_0")
                .header("authorization", "Bearer key-t0")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(get_resp.status(), StatusCode::OK);
    let dto: StampResponseDto = serde_json::from_slice(
        &get_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("dto");
    assert!(dto.batch_root.is_some());

    let verify_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/verify")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({ "receipt": dto.receipt })).expect("json"),
                ))
                .expect("req"),
        )
        .await
        .expect("resp");
    let verdict: VerifyResponseDto = serde_json::from_slice(
        &verify_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("verdict");
    assert!(verdict.valid);
}

#[tokio::test]
async fn testing_squad_adversarial_security_audit() {
    let (_state, app) = build_test_app(&[("alpha", "key-alpha", 100), ("beta", "key-beta", 100)]);

    // 1. SQL injection payload in path parameter must be safely parameterized -> 404
    let sqli_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/stamps/'%20OR%201=1--")
                .header("authorization", "Bearer key-alpha")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(sqli_resp.status(), StatusCode::NOT_FOUND);

    // 2. Malformed JSON body -> 400/422 (zero panic)
    let bad_json = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/stamps")
                .header("authorization", "Bearer key-alpha")
                .header("content-type", "application/json")
                .body(Body::from("{not valid json"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert!(bad_json.status().is_client_error());

    // 3. Invalid DER inputs rejected cleanly without panic
    for malformed in [
        &[][..],
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff][..],
        &[0x30, 0x03, 0x02, 0x01, 0x00][..],
    ] {
        assert!(verify_timestamp_resp(malformed, &[0x11u8; 32]).is_err());
    }

    // 4. Real ephemeral TCP loopback bind check (127.0.0.1:0)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let raw_resp = tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(addr).expect("connects to loopback server");
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("writes http request");
        let mut buf = String::new();
        stream
            .read_to_string(&mut buf)
            .expect("reads http response");
        buf
    })
    .await
    .expect("blocking tcp join");
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(raw_resp.contains("\"status\":\"ok\""));

    server_handle.abort();
}
