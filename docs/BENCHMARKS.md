# Maqam Proof (وثيقة) — Benchmarks & Mizan Testing Squad Report

> **Measured on:** Windows 11 (`x86_64-pc-windows-msvc`), `rustc 1.100.1`, `--release` (`lto = "thin"`, `strip = true`) and `--profile wasm-release` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`).
> **Telemetry Ledger:** Appended automatically on every run to `docs/verify-metrics.jsonl`.

---

## 1. Cryptographic & Core Throughput (`proof-core`)

Reproduce: `cargo run --release --example bench_suite -p proof-core`

| Benchmark | Target (`SPEC.md`) | Measured Result | Margin |
|---|---:|---:|---|
| Dual Digest (`SHA-256 + BLAKE3`, 1 KiB) | `> 100,000` ops/sec | **178,123 ops/sec** | **+78% above target** |
| Dual Digest Streaming (1 MiB chunks) | High throughput | **233 MB/sec** | Single-thread zero-alloc |
| RFC 6962 Merkle Tree Build (10,000 leaves) | Fast hourly batch | **8.47 ms** | `< 10 ms` for 10k proofs |
| RFC 6962 Proof Generate + Offline Verify (10k tree) | Sub-millisecond | **18.82 µs** | `~53,100` proofs/sec |
| LTV `ProofReceipt` v1 Issue (`Ed25519` + JSON) | Enterprise scale | **46,789 receipts/sec** | Pure RustCrypto |
| LTV `ProofReceipt` v1 Offline Verify (`verify_strict`) | Enterprise scale | **20,595 verifies/sec** | Zero network calls |

---

## 2. Shark Tank Disk-SQLite Stress Test (Before vs After Breakthrough Hardening)

Workload: **2,000 concurrent authenticated `POST /v1/stamps`** across **20 isolated tenants** on **disk-backed `SQLite` WAL** (`dual_triad` policy + Ed25519 signing + Mock TSA + SHA-256 Auth + Rate Limiter) followed by flushing all 20 Merkle batches + 20 HMAC-SHA256 webhooks.

| Metric | Before (M5 Baseline) | After (M6 WAL Tuning + `prepare_cached`) | Improvement |
|---|---:|---:|---|
| Disk Concurrent Throughput | 1,995 req/sec | **8,046 req/sec** | **+4.03× faster** |
| Median Latency (`p50`) | 5.58 ms | **1.20 ms** | **-78% latency** |
| Tail Latency (`p95`) | 10.84 ms | **2.55 ms** | **-76% latency** |
| Tail Latency (`p99`) | 15.10 ms | **7.31 ms** | **-52% latency** |
| Worst-Case Latency (`max`) | 29.32 ms | **10.06 ms** | **-66% latency** |
| 2,000-Stamp Batch Flush + 20 Webhooks | 376.19 ms | **355.32 ms** | `0` errors |

---

## 3. Footprint & `$0 OPEX` Hosting Readiness

Reproduce: `cargo build --release --bins && cargo build --profile wasm-release -p proof-wasm --target wasm32-unknown-unknown`

| Artifact | Target | Raw Size | Gzipped Size | Notes |
|---|---:|---:|---:|---|
| `mproof` CLI (`target/release/mproof.exe`) | `~5 MB` | **3,206.0 KB (3.13 MB)** | **1,481.1 KB** | Static Rust CLI + TLS + DER + OTS |
| `proof-server` (`target/release/proof-server.exe`) | `~5 MB` | **5,526.5 KB (5.40 MB)** | **2,666.0 KB** | Axum + Tokio + bundled `SQLite` WAL |
| `proof_wasm.wasm` (`wasm-release` profile) | Lean browser bundle | **623.9 KB** (-17%) | **171.5 KB** (-15%) | Pre-`wasm-opt` (`opt-level = "z"`, `lto = true`) |
| `proof-server` Live Idle RAM (`WorkingSet64`) | `< 16 MB` | **11.88 MB** | — | Fits GCP Always Free `e2-micro` (`1 GB` RAM) |

---

## 4. Mizan Testing Squad Scorecard (`node ops/verify.mjs` — 8/8 PASS)

| Dimension | Coverage | Status |
|---|---|---|
| **1. Core Crypto & RFC 6962** | `1..=10,000` leaves, `0x00`/`0x01` second-preimage resistance, tamper & PQC stub rejection | PASS |
| **2. Click-Wrap NDA, RFC 3161 DER & OTS** | Canonical NDA hashing, zero-PII party hashes, DER `PKIStatus` rejection, `.ots` op-chain verification | PASS |
| **3. Concurrent Multi-Tenant Load Test** | 500-req unit load + 2,000-req disk-SQLite Shark Tank stress (**8,046 RPS**, **0 errors**) | PASS |
| **4. Tamper-Evident Batch Chain & Security Audit** | `prev_batch_root` append-only chain (`0002_batch_chain.sql` + rollback), cross-tenant `404` isolation, composite PKs, `AdminAuth` `/metrics` `401`, durable SQLite webhook replay dedupe, SQLi & malformed DER/JSON zero-panic | PASS |
| **5. CLI E2E & XSS Escaping** | `mproof` `hash`/`stamp`/`verify`/`nda-sign`/`cert-html` AR/EN RTL/LTR + `<script>` XSS escape verification | PASS |
| **6. Browser WASM, TS SDK & Dual-Hash Offline Verifier** | `wasm32-unknown-unknown` build, `@maqam/proof` zero-upload/zero-PII tests, `verifier/index.html` Dual `SHA-256 + BLAKE3` (bit-for-bit verified against Rust `blake3`) + zero-CDN/zero-`innerHTML` | PASS |
