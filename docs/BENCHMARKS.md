# Maqam Proof (وثيقة) — Benchmarks & Mizan Testing Squad Report

> **Measured on:** Windows 11 (`x86_64-pc-windows-msvc`), `rustc 1.100.1`, `--release` (`lto = "thin"`, `strip = true`), single-threaded crypto benchmarks & multi-tenant Tokio runtime load test.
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

## 2. Footprint & `$0 OPEX` Hosting Readiness

Reproduce: `cargo build --release --bins && cargo build --release -p proof-wasm --target wasm32-unknown-unknown`

| Artifact | Target | Raw Size | Gzipped Size | Notes |
|---|---:|---:|---:|---|
| `mproof` CLI (`target/release/mproof.exe`) | `~5 MB` | **3,206.0 KB (3.13 MB)** | **1,481.1 KB** | Static Rust CLI + TLS + DER + OTS |
| `proof-server` (`target/release/proof-server.exe`) | `~5 MB` | **5,526.5 KB (5.40 MB)** | **2,666.0 KB** | Axum + Tokio + bundled `SQLite` WAL |
| `proof_wasm.wasm` (`wasm32-unknown-unknown`) | Lean browser bundle | **748.8 KB** | **200.9 KB** | Unoptimized raw `.wasm` (pre-`wasm-opt`) |
| `proof-server` Live Idle RAM (`WorkingSet64`) | `< 16 MB` | **11.88 MB** | — | Fits GCP Always Free `e2-micro` (`1 GB` RAM) |

---

## 3. Mizan Testing Squad Scorecard (`node ops/verify.mjs` — 8/8 PASS)

| Dimension | Coverage | Status |
|---|---|---|
| **1. Core Crypto & RFC 6962** | `1..=10,000` leaves, `0x00`/`0x01` second-preimage resistance, tamper & PQC stub rejection | PASS |
| **2. Click-Wrap NDA, RFC 3161 DER & OTS** | Canonical NDA hashing, zero-PII party hashes, DER `PKIStatus` rejection, `.ots` op-chain verification | PASS |
| **3. Concurrent Multi-Tenant Load Test** | **500 concurrent** `POST /v1/stamps` across 5 isolated tenants -> 5 Merkle batches (100 leaves each) + 5 HMAC webhooks + stateless verify (**0 5xx/4xx**) | PASS |
| **4. Adversarial Security Audit** | Cross-tenant `404` isolation, same-digest/same-ID composite PK isolation, `AdminAuth` `/metrics` `401` gate, durable SQLite webhook replay dedupe across restarts, SQLi path parameterization, malformed JSON/DER zero-panic | PASS |
| **5. CLI E2E & XSS Escaping** | `mproof` `hash`/`stamp`/`verify`/`nda-sign`/`cert-html` AR/EN RTL/LTR + `<script>` XSS escape verification | PASS |
| **6. Browser WASM, TS SDK & Offline Verifier** | `wasm32-unknown-unknown` build, `@maqam/proof` zero-upload/zero-PII tests, `verifier/index.html` zero-CDN/zero-`innerHTML` hygiene | PASS |
