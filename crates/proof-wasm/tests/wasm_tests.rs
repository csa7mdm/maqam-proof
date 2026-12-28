use proof_core::{DualDigest, Ed25519Signer, ProofReceipt, ReceiptDraft, Signer};
use proof_nda::{hash_nda_template, hash_party_id, NdaDraft, NdaReceipt};
use proof_wasm::{
    hash_bytes_json, hash_nda_template_json, hash_party_id_wasm, verify_nda_receipt_json,
    verify_receipt_json, WasmDigestHasher,
};
use serde_json::Value;

#[test]
fn wasm_streaming_hasher_matches_oneshot() {
    let data = b"Warsha browser zero-upload streaming file test";
    let oneshot = hash_bytes_json(data).expect("oneshot json");

    let mut hasher = WasmDigestHasher::new();
    hasher.update(&data[..15]);
    hasher.update(&data[15..]);
    let streamed = hasher.finalize_json().expect("streamed json");

    assert_eq!(oneshot, streamed);
    let parsed: DualDigest = serde_json::from_str(&streamed).expect("valid DualDigest");
    assert_eq!(parsed.sha256.len(), 64);
    assert_eq!(parsed.blake3.len(), 64);
}

#[test]
fn wasm_offline_receipt_and_nda_verification() {
    let mut seed = [0x99u8; 32];
    let signer = Ed25519Signer::from_seed_bytes("wasm-key", &mut seed);
    let digest = DualDigest::from_bytes(b"indie-film-script");
    let digest_json = serde_json::to_string(&digest).expect("digest json");

    let receipt = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_wasm_1".to_owned(),
            created_at_unix: 1_765_040_000,
            digest: digest.clone(),
            merkle: None,
            anchors: Vec::new(),
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        &signer,
    )
    .expect("receipt issues");
    let receipt_json = receipt.to_canonical_json().expect("receipt json");

    // Unknown key: intact=true, issued_by_maqam=false, valid=false
    let unknown_verdict: Value = serde_json::from_str(
        &verify_receipt_json(&receipt_json, Some(digest_json.clone()), None).expect("verifies"),
    )
    .expect("json");
    assert_eq!(unknown_verdict["valid"], Value::Bool(false));
    assert_eq!(unknown_verdict["intact"], Value::Bool(true));
    assert_eq!(unknown_verdict["issued_by_maqam"], Value::Bool(false));
    assert_eq!(
        unknown_verdict["key_trust"],
        Value::String("unknown_key".to_owned())
    );

    // White-label custom trusted key: valid=true, intact=true, issued_by_trusted_key=true, issued_by_maqam=false
    let custom_keys = serde_json::json!({ "wasm-key": signer.public_key_hex() }).to_string();
    let ok_verdict: Value = serde_json::from_str(
        &verify_receipt_json(&receipt_json, Some(digest_json.clone()), Some(custom_keys))
            .expect("verifies"),
    )
    .expect("json");
    assert_eq!(ok_verdict["valid"], Value::Bool(true));
    assert_eq!(ok_verdict["intact"], Value::Bool(true));
    assert_eq!(ok_verdict["issued_by_trusted_key"], Value::Bool(true));
    assert_eq!(ok_verdict["issued_by_maqam"], Value::Bool(false));

    // Tampered receipt returns valid=false & intact=false
    let mut tampered = receipt;
    tampered.created_at_unix += 1;
    let bad_verdict: Value = serde_json::from_str(
        &verify_receipt_json(&tampered.to_canonical_json().expect("json"), None, None)
            .expect("verifies"),
    )
    .expect("json");
    assert_eq!(bad_verdict["valid"], Value::Bool(false));
    assert_eq!(bad_verdict["intact"], Value::Bool(false));

    // NDA verification via WASM API
    let nda_text = "Mutual NDA v1\nZero leaks.";
    let nda_digest_json = hash_nda_template_json(nda_text).expect("nda hash json");
    assert_eq!(
        serde_json::from_str::<DualDigest>(&nda_digest_json).expect("digest"),
        hash_nda_template(nda_text)
    );
    let c_hash = hash_party_id_wasm("warsha", "creator");
    let v_hash = hash_party_id_wasm("warsha", "viewer");
    assert_eq!(c_hash, hash_party_id("warsha", "creator"));

    let nda = NdaReceipt::issue(
        NdaDraft {
            receipt_id: "nda_wasm_1".to_owned(),
            creator_hash: c_hash,
            viewer_hash: v_hash,
            artifact_digest: digest,
            nda_hash: hash_nda_template(nda_text),
            signed_at_unix: 1_765_040_001,
        },
        &signer,
    )
    .expect("nda issues");
    let nda_verdict: Value = serde_json::from_str(
        &verify_nda_receipt_json(
            &nda.to_canonical_json().expect("json"),
            Some(digest_json),
            Some(nda_text.to_owned()),
        )
        .expect("verifies"),
    )
    .expect("json");
    assert_eq!(nda_verdict["valid"], Value::Bool(true));
}
