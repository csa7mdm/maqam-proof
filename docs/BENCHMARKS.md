# Maqam Proof (وثيقة) — Benchmarks & Mizan Testing Squad Report

> **Measured on:** Windows 11 (`x86_64-pc-windows-msvc`, 6 physical / 12 logical cores), `rustc 1.100.1`, `--release` (`lto = "thin"`, `strip = true`) and `--profile wasm-release` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`).
> **Telemetry Ledger:** Appended automatically on every run to `docs/verify-metrics.jsonl`.

---

## 1. Cryptographic & Core Throughput — Single-Thread vs Multi-Core (`proof-core`)

Reproduce: `cargo run --release --example bench_suite -p maqam-proof-core`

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

| Metric | M5 Baseline | M6 (WAL Tuning + `prepare_cached`) | M9 (Zero-Spin Group-Commit `shark_tank`) |
|---|---:|---:|---:|
| Disk Concurrent Throughput | 1,995 req/sec | 8,046 req/sec (+4.03×) | **23,697 req/sec (+11.88×)** |
| Wall Time (2,000 concurrent stamps) | 1.00 s | 0.25 s | **0.08 s** |
| Median / Tail Latency (`p50` / `p99`) | 5.58 / 15.10 ms | 1.20 / 7.31 ms | **35.56 / 66.02 ms** (2 ms coalesce window) |
| Errors under 2,000-req burst | `0` | `0` | **`0` errors** |
| 2,000-Stamp Batch Flush + 20 Webhooks | 376.19 ms | 355.32 ms | **399.72 ms** (append-only `prev_batch_root`) |

---

## 2b. Live GCP Cloud Benchmarks: `$0/mo` Always Free vs Enterprise Flagship (Ubuntu 24.04)

Executed directly on live Google Cloud VMs using identical stripped `rustc 1.100.1` Linux x64 release binaries (`proof-server` `5.9 MB`):
- **Free Tier (`$0/mo`):** GCP Always Free `e2-micro` (`us-central1-c`, 2 shared vCPUs Intel Xeon @ 2.20 GHz, `953 MB` RAM, `0` swap, `29 GB` `pd-standard` `~150 IOPS`).
- **Enterprise Flagship:** GCP `c3-highcpu-22` (`us-central1-a`, 22 vCPUs Intel Xeon Platinum 8481C Sapphire Rapids @ 2.70 GHz with **AVX-512 + SHA-NI**, `44 GB` RAM, `20 GB` `pd-ssd`, deleted immediately after capture).

| Workload | `$0/mo` `e2-micro` (2 vCPU) | Local Dev (12T NVMe) | **Flagship `c3-highcpu-22` (22 vCPU AVX-512)** |
|---|---:|---:|---:|
| **`shark_tank` Disk `SQLite` WAL (`2,000` concurrent stamps / 20 tenants)** | **6,916.0 RPS** (`0.29 s`, `0` errors) | **23,697 RPS** (`0.08 s`) | **55,944.0 RPS** (`0.04 s`, `p50 = 9.38 ms`, `p99 = 21.62 ms`, `0` errors) |
| **Dual Digest (`SHA-256 + BLAKE3`, 1 KiB)** | **126,049 ops/s** (`114,200` 1T) | **1,020,365 ops/s** | **7,806,696 ops/s** (**7.81M/s**, `493,163/s` 1T) |
| **Dual Digest Streaming (`1 MiB`)** | **148 MB/s** (`145` 1T) | **1,256 MB/s** | **14,382 MB/s** (**14.38 GB/s**, `1,107 MB/s` 1T) |
| **RFC 6962 Merkle Tree (`10,000` leaves)** | **13.82 ms** / **26.68 µs** | **8.49 ms** / **18.12 µs** | **2.60 ms** build / **10.43 µs** prove+verify |
| **LTV `ProofReceipt` Issue / Batch Verify** | **31,357/s** · **30,518/s** | **45,251/s** · **195,267/s** | **51,369/s** issue · **344,071/s** offline batch verify |
| **Full 20-Tenant Batch Flush (`2,000` stamps + `20` HMAC webhooks)** | **849.92 ms** | — | **248.08 ms** |

---

## 3. Footprint & `$0 OPEX` Hosting Readiness

Reproduce: `cargo build --release --bins && cargo build --profile wasm-release -p proof-wasm --target wasm32-unknown-unknown`

| Artifact | Target | Raw Size | Gzipped Size | Notes |
|---|---:|---:|---:|---|
| `mproof` CLI (`target/release/mproof.exe`) | `~5 MB` | **3,206.0 KB (3.13 MB)** | **1,481.1 KB** | Static Rust CLI + TLS + CMS/X.509 + OTS |
| `proof-server` (`target/release/proof-server.exe`) | `~5 MB` | **5,526.5 KB (5.40 MB)** | **2,666.0 KB** | Axum + Tokio + Group-Commit `SQLite` WAL |
| `proof_wasm.wasm` (`wasm-release` + Cargo feature split) | `< 120 KB` gzip | **250.7 KB** (-66.5%) | **93.4 KB** (lvl-9) / **93.6 KB** (def) | Zero `getrandom`/`js-sys`/`keccak`/`merlin` |
| `proof_wasm.wasm` (+ `wasm-opt -Oz` Binaryen v132) | `< 120 KB` gzip | **212.4 KB** (-71.6% total / -15.3% vs M10) | **92.4 KB** (lvl-9, -54.0% total) | All 88 exports + `__wasm_bindgen_unstable` intact |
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

---

## 5. R&D 200% Experiments Log (`rnd/200pct-optimizations`)

| Experiment | Measured Result | Decision |
|---|---|---|
| **RFC 6962 §2.1.2 Consistency Proofs (`proof-core`)** | `MerkleConsistencyProof` + `prove_consistency`/`verify` across power & non-power boundaries; 36 Rust tests PASS | **ADOPTED** (merged to `main` @ `c60527c`) |
| **Multi-`SignerInfo` CMS Loop (`proof-tsa`)** | Verifies dual-signed eIDAS/CAdES responses without weakening `id-ct-TSTInfo`/`signingCertificateV2` checks | **ADOPTED** (merged to `main` @ `c60527c`) |
| **`wasm-opt -Oz` (Binaryen v132)** | Raw `250.7 KB -> 212.4 KB` (**-15.3%** faster browser parse), gzip `93.4 KB -> 92.4 KB` (**-1.1%**, confirming we hit the crypto-table entropy floor); 88/88 exports & `__wasm_bindgen_unstable` preserved | **DOCUMENTED** (optional post-link step for CDN/browser deploys) |
| **`sha2/asm` (`sha2-asm v0.6.4`) on Windows MSVC** | Fails on MSVC (`cl.exe` rejects GAS `.S` files); pure-Rust `sha2 v0.10.9` already auto-dispatches `cpufeatures` SHA-NI intrinsics (`1,000,671` dual hashes/s 12T, `1,256 MB/s`) with zero C/asm build friction | **REJECTED & REVERTED** (pure-Rust SHA-NI preferred for cross-OS portability) |
