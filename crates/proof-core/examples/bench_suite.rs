#![forbid(unsafe_code)]

//! Deterministic release-mode single-thread & multi-core benchmark suite for `proof-core`.
//!
//! Run with: `cargo run --release --example bench_suite -p maqam-proof-core`

use std::hint::black_box;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use proof_core::{
    verify_receipts_batch, DualDigest, Ed25519Signer, MerkleTree, ProofReceipt, ReceiptDraft,
};
use serde::Serialize;

#[derive(Serialize)]
struct BenchReport {
    logical_threads: usize,
    dual_digest_1kb_1t_ops_sec: u64,
    dual_digest_1kb_mt_ops_sec: u64,
    dual_digest_1mb_1t_mb_sec: u64,
    dual_digest_1mb_mt_mb_sec: u64,
    merkle_10k_build_ms: f64,
    merkle_10k_prove_verify_us: f64,
    receipt_issue_1t_ops_sec: u64,
    receipt_verify_1t_ops_sec: u64,
    receipt_verify_batch_1t_ops_sec: u64,
    receipt_verify_batch_mt_ops_sec: u64,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::too_many_lines
)]
fn main() {
    let threads = thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);

    // 1. DualDigest (1 KiB) — Single-thread & Multi-core
    let small_payload = Arc::new(vec![0x42u8; 1024]);
    let ops_small: u64 = 50_000;
    let t0 = Instant::now();
    for _ in 0..ops_small {
        black_box(DualDigest::from_bytes(black_box(small_payload.as_slice())));
    }
    let dual_digest_1kb_1t_ops_sec = (ops_small as f64 / t0.elapsed().as_secs_f64()) as u64;

    let t0_mt = Instant::now();
    let per_thread_small = 25_000u64;
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = Arc::clone(&small_payload);
        handles.push(thread::spawn(move || {
            for _ in 0..per_thread_small {
                black_box(DualDigest::from_bytes(black_box(p.as_slice())));
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let dual_digest_1kb_mt_ops_sec =
        ((per_thread_small * threads as u64) as f64 / t0_mt.elapsed().as_secs_f64()) as u64;

    // 2. DualDigest (1 MiB) — Single-thread & Multi-core
    let large_payload = Arc::new(vec![0x5Au8; 1024 * 1024]);
    let chunks_large: u64 = 128;
    let t1 = Instant::now();
    for _ in 0..chunks_large {
        black_box(DualDigest::from_bytes(black_box(large_payload.as_slice())));
    }
    let dual_digest_1mb_1t_mb_sec = (chunks_large as f64 / t1.elapsed().as_secs_f64()) as u64;

    let t1_mt = Instant::now();
    let per_thread_mb = 48u64;
    let mut mb_handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = Arc::clone(&large_payload);
        mb_handles.push(thread::spawn(move || {
            for _ in 0..per_thread_mb {
                black_box(DualDigest::from_bytes(black_box(p.as_slice())));
            }
        }));
    }
    for h in mb_handles {
        h.join().expect("join");
    }
    let dual_digest_1mb_mt_mb_sec =
        ((per_thread_mb * threads as u64) as f64 / t1_mt.elapsed().as_secs_f64()) as u64;

    // 3. RFC 6962 MerkleTree 10,000 leaves build + prove/verify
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
        last_tree = Some(MerkleTree::from_leaves(black_box(&leaves)).expect("tree builds"));
    }
    let merkle_10k_build_ms = (t2.elapsed().as_secs_f64() * 1000.0) / 10.0;

    let tree = last_tree.expect("tree present");
    let t3 = Instant::now();
    for i in 0..1_000usize {
        let idx = (i * 9) % 10_000;
        let proof = tree.prove(idx).expect("proves");
        proof.verify_leaf_bytes(&leaves[idx]).expect("verifies");
    }
    let merkle_10k_prove_verify_us = (t3.elapsed().as_secs_f64() * 1_000_000.0) / 1_000.0;

    // 4. LTV ProofReceipt v1 Ed25519 issue + 1T verify + 1T batch verify + MT batch verify
    let mut seed = [0x33u8; 32];
    let signer = Ed25519Signer::from_seed_bytes("bench-key", &mut seed);
    let digest = DualDigest::from_bytes(small_payload.as_slice());
    let receipt_ops: u64 = 2_000;

    let t4 = Instant::now();
    let mut batch_64 = Vec::with_capacity(64);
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
        if batch_64.len() < 64 {
            batch_64.push(r);
        }
    }
    let receipt_issue_1t_ops_sec = (receipt_ops as f64 / t4.elapsed().as_secs_f64()) as u64;

    let sample = &batch_64[0];
    let t5 = Instant::now();
    for _ in 0..receipt_ops {
        sample
            .verify_offline(Some(&digest))
            .expect("verifies offline");
    }
    let receipt_verify_1t_ops_sec = (receipt_ops as f64 / t5.elapsed().as_secs_f64()) as u64;

    let batch_arc = Arc::new(batch_64);
    let batch_rounds = 40u64;
    let t6 = Instant::now();
    for _ in 0..batch_rounds {
        verify_receipts_batch(black_box(batch_arc.as_slice())).expect("batch verifies");
    }
    let receipt_verify_batch_1t_ops_sec =
        ((batch_rounds * 64) as f64 / t6.elapsed().as_secs_f64()) as u64;

    let t6_mt = Instant::now();
    let per_thread_batches = 25u64;
    let mut v_handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let b = Arc::clone(&batch_arc);
        v_handles.push(thread::spawn(move || {
            for _ in 0..per_thread_batches {
                verify_receipts_batch(black_box(b.as_slice())).expect("batch verifies");
            }
        }));
    }
    for h in v_handles {
        h.join().expect("join");
    }
    let receipt_verify_batch_mt_ops_sec =
        ((per_thread_batches * 64 * threads as u64) as f64 / t6_mt.elapsed().as_secs_f64()) as u64;

    let report = BenchReport {
        logical_threads: threads,
        dual_digest_1kb_1t_ops_sec,
        dual_digest_1kb_mt_ops_sec,
        dual_digest_1mb_1t_mb_sec,
        dual_digest_1mb_mt_mb_sec,
        merkle_10k_build_ms: (merkle_10k_build_ms * 100.0).round() / 100.0,
        merkle_10k_prove_verify_us: (merkle_10k_prove_verify_us * 100.0).round() / 100.0,
        receipt_issue_1t_ops_sec,
        receipt_verify_1t_ops_sec,
        receipt_verify_batch_1t_ops_sec,
        receipt_verify_batch_mt_ops_sec,
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("json report")
    );
}
