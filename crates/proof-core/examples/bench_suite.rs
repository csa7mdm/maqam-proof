#![forbid(unsafe_code)]

//! Deterministic release-mode benchmark suite for `proof-core`.
//!
//! Run with: `cargo run --release --example bench_suite -p proof-core`

use std::hint::black_box;
use std::time::Instant;

use proof_core::{DualDigest, Ed25519Signer, MerkleTree, ProofReceipt, ReceiptDraft};
use serde::Serialize;

#[derive(Serialize)]
struct BenchReport {
    dual_digest_1kb_ops_sec: u64,
    dual_digest_1mb_mb_sec: u64,
    merkle_10k_build_ms: f64,
    merkle_10k_prove_verify_us: f64,
    receipt_issue_ops_sec: u64,
    receipt_verify_ops_sec: u64,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn main() {
    // 1. DualDigest (SHA-256 + BLAKE3) throughput on 1 KiB payloads (50,000 ops)
    let small_payload = vec![0x42u8; 1024];
    let ops_small: u64 = 50_000;
    let t0 = Instant::now();
    for _ in 0..ops_small {
        let d = DualDigest::from_bytes(black_box(&small_payload));
        black_box(d);
    }
    let small_elapsed_s = t0.elapsed().as_secs_f64();
    let dual_digest_1kb_ops_sec = (ops_small as f64 / small_elapsed_s) as u64;

    // 2. DualDigest throughput on 1 MiB payloads (128 MiB total)
    let large_payload = vec![0x5Au8; 1024 * 1024];
    let chunks_large: u64 = 128;
    let t1 = Instant::now();
    for _ in 0..chunks_large {
        let d = DualDigest::from_bytes(black_box(&large_payload));
        black_box(d);
    }
    let large_elapsed_s = t1.elapsed().as_secs_f64();
    let dual_digest_1mb_mb_sec = (chunks_large as f64 / large_elapsed_s) as u64;

    // 3. RFC 6962 MerkleTree build for 10,000 leaves (averaged over 10 runs)
    let leaves: Vec<[u8; 32]> = (0..10_000u32)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            b
        })
        .collect();
    let t2 = Instant::now();
    let mut last_tree = None;
    for _ in 0..10 {
        let tree = MerkleTree::from_leaves(black_box(&leaves)).expect("tree builds");
        last_tree = Some(tree);
    }
    let merkle_10k_build_ms = (t2.elapsed().as_secs_f64() * 1000.0) / 10.0;

    // 4. Merkle 10k prove + offline verify (1,000 proofs)
    let tree = last_tree.expect("tree present");
    let t3 = Instant::now();
    for i in 0..1_000usize {
        let idx = (i * 9) % 10_000;
        let proof = tree.prove(idx).expect("proves");
        proof.verify_leaf_bytes(&leaves[idx]).expect("verifies");
    }
    let merkle_10k_prove_verify_us = (t3.elapsed().as_secs_f64() * 1_000_000.0) / 1_000.0;

    // 5. LTV ProofReceipt v1 Ed25519 issuance & offline verification (2,000 ops each)
    let mut seed = [0x33u8; 32];
    let signer = Ed25519Signer::from_seed_bytes("bench-key", &mut seed);
    let digest = DualDigest::from_bytes(&small_payload);
    let receipt_ops: u64 = 2_000;

    let t4 = Instant::now();
    let mut sample_receipt = None;
    for i in 0..receipt_ops {
        let r = ProofReceipt::issue(
            ReceiptDraft {
                receipt_id: format!("rcpt_bench_{i}"),
                created_at_unix: 1_765_050_000,
                digest: digest.clone(),
                merkle: None,
                anchors: Vec::new(),
                timestamps: Vec::new(),
                provenance: Vec::new(),
            },
            &signer,
        )
        .expect("issues");
        sample_receipt = Some(r);
    }
    let receipt_issue_ops_sec = (receipt_ops as f64 / t4.elapsed().as_secs_f64()) as u64;

    let receipt = sample_receipt.expect("sample receipt");
    let t5 = Instant::now();
    for _ in 0..receipt_ops {
        receipt
            .verify_offline(Some(&digest))
            .expect("verifies offline");
    }
    let receipt_verify_ops_sec = (receipt_ops as f64 / t5.elapsed().as_secs_f64()) as u64;

    let report = BenchReport {
        dual_digest_1kb_ops_sec,
        dual_digest_1mb_mb_sec,
        merkle_10k_build_ms: (merkle_10k_build_ms * 100.0).round() / 100.0,
        merkle_10k_prove_verify_us: (merkle_10k_prove_verify_us * 100.0).round() / 100.0,
        receipt_issue_ops_sec,
        receipt_verify_ops_sec,
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("json report")
    );
}
