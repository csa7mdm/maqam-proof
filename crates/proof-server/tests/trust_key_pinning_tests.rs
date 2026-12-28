#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use proof_core::{
    AnchorReceipt, AnchorState, DualDigest, Ed25519Signer, KeyTrust, MerkleTree, ProofReceipt,
    ReceiptDraft, Signer, TimestampStatus, CLAIM_SCOPE,
};
use proof_ots::{wrap_ots_file, MockOtsProvider, ATTESTATION_BITCOIN, TAG_ATTESTATION};
use proof_server::auth::{hash_bearer_token, RateLimiter};
use proof_server::batcher::flush_pending_batches;
use proof_server::metrics::MetricsRegistry;
use proof_server::routes::{StampResponseDto, VerifyResponseDto};
use proof_server::store::{ProofStore, SqliteStore, TenantRecord};
use proof_server::{build_router, load_server_signer_from_seed, AppState};
use proof_tsa::MockTsa;
use serde_json::json;
use tower::ServiceExt;

const FIXED_SEED_HEX: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

fn build_state(store: Arc<SqliteStore>, signer: Arc<dyn Signer>) -> Arc<AppState> {
    Arc::new(AppState {
        store,
        signer,
        anchor_provider: Arc::new(MockOtsProvider::new(1_765_040_000)),
        tsa_provider: Some(Arc::new(MockTsa::new(1_765_040_000))),
        rate_limiter: RateLimiter::new(),
        metrics: MetricsRegistry::new(),
        admin_token_hash: None,
        fixed_clock: Some(1_765_040_000),
        writer: None,
    })
}

fn seed_tenant(store: &SqliteStore, id: &str, api_key: &str) {
    store
        .create_tenant(&TenantRecord {
            tenant_id: id.to_owned(),
            brand_name: format!("Brand {id}"),
            api_key_hash: hash_bearer_token(api_key),
            anchor_policy: "dual_triad".to_owned(),
            webhook_url: None,
            webhook_secret: None,
            rate_limit_per_min: 120,
            created_at_unix: 1_765_000_000,
        })
        .expect("seed tenant");
}

async fn post_json(
    app: &axum::Router,
    uri: &str,
    bearer: Option<&str>,
    body: &serde_json::Value,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder
        .body(Body::from(body.to_string()))
        .expect("build req");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test]
async fn forged_receipt_with_official_key_id_is_rejected_and_separated_from_intact() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("mem sqlite"));
    let server_signer = Arc::new(
        load_server_signer_from_seed(
            "maqam-server-v1".to_owned(),
            Some(FIXED_SEED_HEX.to_owned()),
        )
        .expect("fixed key"),
    );
    let app = build_router(build_state(store, server_signer));

    // Attacker signs locally with a fresh key claiming the server's key_id (reproduces the reported bug)
    let mut attacker_seed = [0x99u8; 32];
    let attacker_signer = Ed25519Signer::from_seed_bytes("maqam-server-v1", &mut attacker_seed);
    let forged = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_forged_server_kid".to_owned(),
            created_at_unix: 1_765_040_000,
            digest: DualDigest::from_bytes(b"fictional-forged-file"),
            merkle: None,
            anchors: Vec::new(),
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        &attacker_signer,
    )
    .expect("issues forged local receipt");

    let (st, bytes) = post_json(&app, "/v1/verify", None, &json!({ "receipt": forged })).await;
    assert_eq!(st, StatusCode::OK);
    let v: VerifyResponseDto = serde_json::from_slice(&bytes).expect("verify dto");
    assert!(
        !v.valid,
        "forged official key_id MUST NOT return valid=true"
    );
    assert!(v.intact, "contents are self-consistent / intact");
    assert!(!v.issued_by_maqam, "MUST NOT claim issued_by_maqam");
    assert!(!v.issued_by_trusted_key);
    assert_eq!(v.key_trust, KeyTrust::KeyIdForged);
    assert_eq!(v.claim_scope, CLAIM_SCOPE);

    // Attacker also cannot override official key_id via white-label trusted_keys
    let mut hijack = BTreeMap::new();
    hijack.insert(
        "maqam-cloud-prod-v1".to_owned(),
        attacker_signer.public_key_hex(),
    );
    let (st2, bytes2) = post_json(
        &app,
        "/v1/verify",
        None,
        &json!({ "receipt": forged, "trusted_keys": hijack }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let v2: VerifyResponseDto = serde_json::from_slice(&bytes2).expect("verify dto 2");
    assert!(!v2.valid);
    assert!(!v2.issued_by_maqam);
    assert_eq!(v2.key_trust, KeyTrust::KeyIdForged);
}

#[tokio::test]
async fn unknown_key_is_intact_but_not_issued_by_maqam_and_whitelabel_keys_work() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("mem sqlite"));
    let server_signer = Arc::new(
        load_server_signer_from_seed(
            "maqam-server-v1".to_owned(),
            Some(FIXED_SEED_HEX.to_owned()),
        )
        .expect("fixed key"),
    );
    let app = build_router(build_state(store, server_signer));

    let mut wl_seed = [0x42u8; 32];
    let wl_signer = Ed25519Signer::from_seed_bytes("acme-bank-key-v1", &mut wl_seed);
    let receipt = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_unknown_key".to_owned(),
            created_at_unix: 1_765_040_000,
            digest: DualDigest::from_bytes(b"whitelabel-doc"),
            merkle: None,
            anchors: Vec::new(),
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        &wl_signer,
    )
    .expect("issues wl receipt");

    // Without custom trusted_keys -> intact=true, issued_by_maqam=false, valid=false
    let (st, bytes) = post_json(&app, "/v1/verify", None, &json!({ "receipt": receipt })).await;
    assert_eq!(st, StatusCode::OK);
    let v: VerifyResponseDto = serde_json::from_slice(&bytes).expect("dto");
    assert!(!v.valid);
    assert!(v.intact);
    assert!(!v.issued_by_maqam);
    assert!(!v.issued_by_trusted_key);
    assert_eq!(v.key_trust, KeyTrust::UnknownKey);

    // With white-label trusted_keys -> valid=true, issued_by_trusted_key=true, issued_by_maqam=false
    let mut custom = BTreeMap::new();
    custom.insert("acme-bank-key-v1".to_owned(), wl_signer.public_key_hex());
    let (st2, bytes2) = post_json(
        &app,
        "/v1/verify",
        None,
        &json!({ "receipt": receipt, "trusted_keys": custom }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let v2: VerifyResponseDto = serde_json::from_slice(&bytes2).expect("dto 2");
    assert!(v2.valid);
    assert!(v2.intact);
    assert!(
        !v2.issued_by_maqam,
        "custom key must never set issued_by_maqam"
    );
    assert!(v2.issued_by_trusted_key);
    assert_eq!(v2.key_trust, KeyTrust::TrustedCustomMatch);
}

#[tokio::test]
async fn altered_receipt_fails_both_intact_and_issued_by_maqam() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("mem sqlite"));
    seed_tenant(&store, "warsha", "key-warsha");
    let server_signer = Arc::new(
        load_server_signer_from_seed(
            "maqam-server-v1".to_owned(),
            Some(FIXED_SEED_HEX.to_owned()),
        )
        .expect("fixed key"),
    );
    let app = build_router(build_state(store, server_signer));

    let d1 = DualDigest::from_bytes(b"original-content");
    let (st, bytes) = post_json(
        &app,
        "/v1/stamps",
        Some("key-warsha"),
        &json!({ "digest": d1, "receipt_id": "rcpt_tamper_1" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mut stamped: StampResponseDto = serde_json::from_slice(&bytes).expect("stamp dto");
    stamped.receipt.created_at_unix += 1; // Alter signed field

    let (vst, vbytes) = post_json(
        &app,
        "/v1/verify",
        None,
        &json!({ "receipt": stamped.receipt }),
    )
    .await;
    assert_eq!(vst, StatusCode::OK);
    let v: VerifyResponseDto = serde_json::from_slice(&vbytes).expect("verify dto");
    assert!(!v.valid);
    assert!(!v.intact);
    assert!(!v.issued_by_maqam);
}

#[tokio::test]
async fn genuine_receipt_honest_states_and_persists_across_server_restart() {
    let db_path = std::env::temp_dir().join(format!(
        "maqam-proof-restart-trust-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);

    // Boot #1: issue stamp with fixed MPROOF_SIGNING_KEY_HEX
    let store1 = Arc::new(SqliteStore::open(&db_path).expect("sqlite1"));
    seed_tenant(&store1, "warsha", "key-warsha");
    let signer1 = Arc::new(
        load_server_signer_from_seed(
            "maqam-server-v1".to_owned(),
            Some(FIXED_SEED_HEX.to_owned()),
        )
        .expect("fixed key 1"),
    );
    let state1 = build_state(Arc::clone(&store1), signer1);
    let app1 = build_router(Arc::clone(&state1));

    let d1 = DualDigest::from_bytes(b"genuine-warsha-script");
    let (st, bytes) = post_json(
        &app1,
        "/v1/stamps",
        Some("key-warsha"),
        &json!({ "digest": d1, "receipt_id": "rcpt_genuine_1" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let stamped: StampResponseDto = serde_json::from_slice(&bytes).expect("stamp dto");

    // Pre-batch honest state: waiting for public anchor + TSA not certificate-checked.
    // Self-hosted key_id ("maqam-server-v1") is NOT in OFFICIAL_MAQAM_KEYS -> issued_by_maqam=false, issued_by_trusted_key=true.
    let (vst1, vbytes1) = post_json(
        &app1,
        "/v1/verify",
        None,
        &json!({ "receipt": stamped.receipt, "expected_digest": d1 }),
    )
    .await;
    assert_eq!(vst1, StatusCode::OK);
    let v1: VerifyResponseDto = serde_json::from_slice(&vbytes1).expect("v1");
    assert!(v1.valid);
    assert!(v1.intact);
    assert!(
        !v1.issued_by_maqam,
        "self-hosted server key must not set issued_by_maqam"
    );
    assert!(v1.issued_by_trusted_key);
    assert_eq!(v1.key_trust, KeyTrust::TrustedCustomMatch);
    assert_eq!(v1.anchor_state, AnchorState::WaitingForPublicAnchor);
    assert_eq!(v1.timestamp_status, TimestampStatus::NotCertificateChecked);

    // Flush batch -> OTS calendar pending (MUST NOT report confirmed in Bitcoin)
    let _ = flush_pending_batches(
        state1.store.as_ref(),
        state1.signer.as_ref(),
        state1.anchor_provider.as_ref(),
        1_765_040_060,
    )
    .expect("flush batch");
    let anchored = store1
        .get_stamp("warsha", "rcpt_genuine_1")
        .expect("get")
        .expect("exists");

    // Simulate full server restart: drop state1/store1, reload signer from same seed + reopen SQLite
    drop(app1);
    drop(state1);
    drop(store1);

    let store2 = Arc::new(SqliteStore::open(&db_path).expect("sqlite2"));
    let signer2 = Arc::new(
        load_server_signer_from_seed(
            "maqam-server-v1".to_owned(),
            Some(FIXED_SEED_HEX.to_owned()),
        )
        .expect("fixed key 2"),
    );
    let app2 = build_router(build_state(Arc::clone(&store2), signer2));

    let (vst2, vbytes2) = post_json(
        &app2,
        "/v1/verify",
        None,
        &json!({ "receipt": anchored.receipt, "expected_digest": d1 }),
    )
    .await;
    assert_eq!(vst2, StatusCode::OK);
    let v2: VerifyResponseDto = serde_json::from_slice(&vbytes2).expect("v2");
    assert!(v2.valid, "receipt must still verify after server restart");
    assert!(v2.intact);
    assert!(!v2.issued_by_maqam);
    assert!(v2.issued_by_trusted_key);
    assert_eq!(v2.anchor_state, AnchorState::CalendarPending);
    assert_eq!(v2.timestamp_status, TimestampStatus::NotCertificateChecked);

    drop(app2);
    drop(store2);
    let _ = std::fs::remove_file(&db_path);
}

#[tokio::test]
async fn invented_bitcoin_attestation_is_never_reported_as_confirmed() {
    let store = Arc::new(SqliteStore::open_in_memory().expect("mem sqlite"));
    let server_signer: Arc<dyn Signer> = Arc::new(
        load_server_signer_from_seed("some-bank-v1".to_owned(), Some(FIXED_SEED_HEX.to_owned()))
            .expect("self-hosted bank key"),
    );
    let app = build_router(build_state(store, Arc::clone(&server_signer)));

    let d1 = DualDigest::from_bytes(b"invented-btc-block-1-attack");
    let leaf = d1.canonical_leaf_bytes().expect("leaf");
    let tree = MerkleTree::from_leaves(&[leaf]).expect("tree");
    let merkle = tree.prove(0).expect("proof");
    let root_bytes = tree.root();

    // Invent an .ots proof with ATTESTATION_BITCOIN + made-up block height 1
    let mut fake_att = Vec::new();
    fake_att.push(TAG_ATTESTATION);
    fake_att.extend_from_slice(&ATTESTATION_BITCOIN);
    fake_att.push(0x01); // payload_len = 1
    fake_att.push(0x01); // block height = 1
    let ots_bytes = wrap_ots_file(&root_bytes, &fake_att);

    let receipt = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_fake_btc_1".to_owned(),
            created_at_unix: 1_765_040_000,
            digest: d1,
            merkle: Some(merkle),
            anchors: vec![AnchorReceipt {
                provider: "opentimestamps".to_owned(),
                merkle_root_hex: hex::encode(root_bytes),
                proof_hex: hex::encode(&ots_bytes),
                external_ref: "btc:height:1".to_owned(),
                anchored_at_unix: 1_765_040_000,
            }],
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        server_signer.as_ref(),
    )
    .expect("issues receipt");

    let (st, bytes) = post_json(&app, "/v1/verify", None, &json!({ "receipt": receipt })).await;
    assert_eq!(st, StatusCode::OK);
    let v: VerifyResponseDto = serde_json::from_slice(&bytes).expect("verify dto");
    assert!(v.valid);
    assert!(v.intact);
    assert!(
        !v.issued_by_maqam,
        "some-bank-v1 must never claim issued_by_maqam"
    );
    assert!(v.issued_by_trusted_key);
    assert_eq!(v.key_trust, KeyTrust::TrustedCustomMatch);
    assert_eq!(v.anchor_state, AnchorState::BitcoinAttestationNotChecked);
    assert_eq!(
        v.anchor_state.as_str(),
        "Bitcoin attestation present, not checked"
    );
}

#[test]
fn server_refuses_to_start_without_signing_key_or_with_wrong_official_key() {
    let missing = load_server_signer_from_seed("maqam-server-v1".to_owned(), None);
    assert!(missing.is_err(), "server must refuse to start without key");

    let empty = load_server_signer_from_seed("maqam-server-v1".to_owned(), Some("   ".to_owned()));
    assert!(empty.is_err(), "server must refuse empty key");

    let secret_bad = "deadbeef_secret_value_not_64_hex";
    let malformed =
        load_server_signer_from_seed("maqam-server-v1".to_owned(), Some(secret_bad.to_owned()));
    let err = malformed.expect_err("malformed key must fail");
    assert!(
        !err.contains(secret_bad),
        "startup error must never echo secret key material"
    );

    // Official key_id with wrong signing key MUST refuse to start
    let wrong_official = load_server_signer_from_seed(
        "maqam-cloud-prod-v1".to_owned(),
        Some(FIXED_SEED_HEX.to_owned()),
    );
    let official_err = wrong_official.expect_err("official key_id with wrong key must fail");
    assert!(
        !official_err.contains(FIXED_SEED_HEX),
        "error must never echo signing key hex"
    );
}
