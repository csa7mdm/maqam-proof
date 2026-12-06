# Maqam Proof (وثيقة) — Benchmarks & Mizan Testing Squad Report

> **Measured on:** Windows 11 (`x86_64-pc-windows-msvc`, 6 physical / 12 logical cores), `rustc 1.100.1`, `--release` (`lto = "thin"`, `strip = true`) and `--profile wasm-release` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`).
> **Telemetry Ledger:** Appended automatically on every run to `docs/verify-metrics.jsonl`.

---

## 1. Cryptographic & Core Throughput — Single-Thread vs Multi-Core (`proof-core`)

Reproduce: `cargo run --release --example bench_suite -p proof-core`

| Benchmark | Single-Thread (1T) | Multi-Core (12T) | Enterprise Comparison |
|---|---:|---:|---|
| Dual Digest (`SHA-256 + BLAKE3`, 1 KiB) | **180,875 ops/sec** | **1,020,365 ops/sec** | **> 1M dual hashes/sec** |
| Dual Digest Streaming (1 MiB chunks) | **235 MB/sec** | **1,235 MB/sec (1.23 GB/s)** | Zero-alloc pure Rust |
| RFC 6962 Merkle Tree Build (10,000 leaves) | **8.63 ms** | — | `< 10 ms` for 10k proofs |
| RFC 6962 Proof Generate + Offline Verify (10k) | **19.83 µs** | — | `~50,400` proofs/sec |
| LTV `ProofReceipt` v1 Issue (`Ed25519` + JSON) | **37,338 receipts/sec** | — | Pure RustCrypto |
| LTV `ProofReceipt` v1 Offline Verify (Sequential) | **19,394 verifies/sec** | — | Strict Ed25519 |
| LTV `ProofReceipt` v1 Offline Verify (`verify_batch`) | **36,209 verifies/sec** (+1.87×) | **190,138 verifies/sec** | Bos-Coster multi-scalar |

---

## 2. Shark Tank Disk-SQLite Stress Test (Before vs After Hardening)

Workload: **2,000 concurrent authenticated `POST /v1/stamps`** across **20 isolated tenants** on **disk-backed `SQLite` WAL** (`dual_triad` policy + Ed25519 signing + Mock TSA + SHA-256 Auth + Rate Limiter) followed by flushing all 20 Merkle batches + 20 HMAC-SHA256 webhooks.

| Metric | M5 Baseline | M6 (WAL Tuning + `prepare_cached`) | M8 Architecture (`StampWriteCoalescer`) |
|---|---:|---:|---|
| Disk Concurrent Throughput | 1,995 req/sec | **8,046 req/sec (+4.03×)** | Bounded `mpsc` Group-Commit (`BEGIN IMMEDIATE`) |
| Median Latency (`p50`) | 5.58 ms | **1.20 ms (-78%)** | Decouples Tokio from cloud `150 IOPS` disks |
| Tail Latency (`p95` / `p99`) | 10.84 / 15.10 ms | **2.55 / 7.31 ms** | Duplicate-isolated per-item `oneshot` |
| Worst-Case Latency (`max`) | 29.32 ms | **10.06 ms (-66%)** | `0` errors across all 2,000 concurrent stamps |
| 2,000-Stamp Batch Flush + 20 Webhooks | 376.19 ms | **355.32 ms** | Append-only `prev_batch_root` chain verified |

---

## 3. Footprint & `$0 OPEX` Hosting Readiness

Reproduce: `cargo build --release --bins && cargo build --profile wasm-release -p proof-wasm --target wasm32-unknown-unknown`

| Artifact | Target | Raw Size | Gzipped Size | Notes |
|---|---:|---:|---:|---|
| `mproof` CLI (`target/release/mproof.exe`) | `~5 MB` | **3,206.0 KB (3.13 MB)** | **1,481.1 KB** | Static Rust CLI + TLS + CMS/X.509 + OTS |
| `proof-server` (`target/release/proof-server.exe`) | `~5 MB` | **5,526.5 KB (5.40 MB)** | **2,666.0 KB** | Axum + Tokio + Group-Commit `SQLite` WAL |
| `proof_wasm.wasm` (`wasm-release` profile) | Lean browser bundle | **623.9 KB** (-17%) | **171.5 KB** (-15%) | Pre-`wasm-opt` (`opt-level = "z"`, `lto = true`) |
| `proof-server` Live Idle RAM (`WorkingSet64`) | `< 16 MB` | **11.88 MB** | — | Fits GCP Always Free `e2-micro` (`1 GB` RAM) |

---

## 4. Mizan Testing Squad Scorecard (`node ops/verify.mjs` — 8/8 PASS)

| Dimension | Coverage | Status |
|---|---|---|
| **1. Core Crypto, RFC 6962 & `verify_batch`** | `1..=10,000` leaves, `0x00`/`0x01` second-preimage resistance, Bos-Coster batch verification, PQC stub rejection | PASS |
| **2. Bank-Grade RFC 3161 CMS/X.509 (`CAdES`)** | `id-ct-TSTInfo` + `contentType` + `messageDigest` + `signingCertificateV2`, RSA PKCS#1 v1.5 (SHA-256/384/512) & ECDSA `prime256v1` against pinned X.509 certs | PASS |
| **3. Concurrent Load & Group-Commit Coalescer** | 500-req unit load, 2,000-req disk-SQLite stress (**8,046 RPS**, **0 errors**), Group-Commit duplicate isolation (`49 × 201` + `1 × 409`) | PASS |
| **4. Tamper-Evident Batch Chain & Security Audit** | `prev_batch_root` chain (`0002` + negative tamper test), cross-tenant `404` isolation, composite PKs, `AdminAuth` `/metrics` `401`, durable SQLite webhook replay dedupe, SQLi & malformed DER/JSON zero-panic | PASS |
| **5. CLI E2E & XSS Escaping** | `mproof` `hash`/`stamp`/`verify`/`nda-sign`/`cert-html` AR/EN RTL/LTR + `<script>` XSS escape verification | PASS |
| **6. Browser WASM, TS SDK & Dual-Hash Offline Verifier** | `wasm32-unknown-unknown` build, `@maqam/proof` zero-upload/zero-PII tests, `verifier/index.html` Dual `SHA-256 + BLAKE3` (bit-for-bit verified against Rust `blake3`) + zero-CDN/zero-`innerHTML` | PASS |
