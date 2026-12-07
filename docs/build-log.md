# Build Log — Maqam Proof (وثيقة)

Factual milestone log only (zero marketing copy). Consumed by Mizan Social Hub.

## M0 — 2026-12-06 — Repository & Mizan Pack Bootstrap
- **Decision:** Created standalone Rust+WASM white-label repository `maqam-proof` (instead of embedding inside `Mizan Demo`) so it can serve both Warsha (`warsha.maqam.dev`) and external MENA/Egypt enterprises.
- **Architecture:** Defined 2-of-3 Evidence Triad (`SHA-256/BLAKE3` client digest + hourly OpenTimestamps Merkle Root + RFC 3161 ITIDA/eIDAS TSA) + Click-Wrap NDA + Crypto-Agile traits in `docs/SPEC.md`.
- **Harness:** Added deterministic `ops/verify.mjs` (`venture-docs`, `secret-hygiene`, `cargo fmt`, `cargo clippy -D warnings`, `cargo test`).
- **Next:** Slice 0 (`proof-core` Cargo workspace, RFC 6962 Merkle tree, Ed25519 signer, LTV receipt schema).

## M1 — 2026-12-06 — Slice 0 (`proof-core`) Complete
- **Execution Mode:** Mode 1 (Solo + fresh read-only `staff-reviewer` subagent for Dual-Plan & Diff Audit).
- **Delivered:** Rust Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`) and `crates/proof-core` (`DualDigest` SHA-256 + BLAKE3, `O(n)` RFC 6962 `MerkleTree`/`MerkleProof` with `0x00`/`0x01` domain separation, crypto-agile `Signer`/`Ed25519Signer` + `MlDsa65` slot, Phase 2/3 `AnchorProvider`/`TimestampAuthority`/`ProvenanceHook` traits, and offline-verifiable LTV `ProofReceipt` v1).
- **Verified:** `node ops/verify.mjs` 5/5 PASS (`venture-docs`, `secret-hygiene`, `cargo fmt`, `cargo clippy -D warnings`, `cargo test` 8/8 passing including `1..=10,000` leaves in 0.26s); `staff-reviewer` Diff Audit `APPROVED`.
- **Next:** Slice 1 (`proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`).

## M2 — 2026-12-06 — Slice 1 (`proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`) Complete
- **Delivered:** 4 new crates under `unsafe_code = "forbid"` + `clippy::pedantic`: `proof-nda` (canonical NDA hashing, zero-PII salted `hash_party_id`, offline `NdaReceipt` v1), `proof-tsa` (pure-Rust RFC 3161 DER `TimeStampReq`/`TimeStampResp` + `MockTsa` + `HttpTsaClient` for FreeTSA/ITIDA/eIDAS), `proof-ots` (`.ots` binary header & op-chain offline verifier + `MockOtsProvider` + `OtsCalendarClient`), and `proof-cli` (`mproof` binary: `hash`, `stamp`, `verify`, `nda-sign`, `cert-html` AR/EN RTL/LTR with strict XSS escaping).
- **Review Catch:** `staff-reviewer` caught hardcoded English `"None"` in AR certificate empty-state; localized to `"لا يوجد"` (AR) / `"None"` (EN) with regression test before `APPROVED`.
- **Verified:** `node ops/verify.mjs` 5/5 PASS (`cargo clippy -D warnings` 0 warnings, 19/19 deterministic tests + 1 opt-in `#[ignore]` live FreeTSA test).
- **Next:** Slice 2 (`proof-server` white-label multi-tenant Axum API + hourly Merkle batcher + SQLite/Postgres store + minimal Dockerfile).

## M3 — 2026-12-06 — Slice 2 (`proof-server`, `Dockerfile`, Mizan Telemetry) Complete
- **Delivered:** Multi-tenant white-label Axum server (`crates/proof-server`) with `SQLite` WAL `ProofStore` trait (`0001_init.sql` + `0001_init_down.sql` rollback), composite `(tenant_id, ...)` PKs, SHA-256 + `ConstantTimeEq` bearer auth (`TenantAuth` + operator-only `AdminAuth` on `GET /metrics`), per-tenant rate limiter (`429`), stateless `POST /v1/verify`, hourly RFC 6962 Merkle batcher with raw-body HMAC-SHA256 webhooks & durable `webhook_events` replay dedupe, zero-PII `p50/p95` metrics, `< 15 MB` distroless `Dockerfile`, and Mizan telemetry upgrade in `ops/verify.mjs`.
- **Review Catches:** `staff-reviewer` hardened `GET /metrics` (`AdminAuth`), durable `webhook_events`, composite tenant PKs, and pre-slice `artifact_digest` validation in `post_nda_sign` before `APPROVED`.
- **Verified:** `node ops/verify.mjs` 5/5 PASS (`cargo clippy -D warnings` 0 warnings, 25/25 deterministic tests + 1 opt-in `#[ignore]` live FreeTSA test).
- **Next:** Slice 3 (`crates/proof-wasm` browser client-side hashing & offline verifier + `sdk/ts` `@maqam/proof`).

## M4 — 2026-12-06 — Slice 3 (`proof-wasm` + `@maqam/proof` TypeScript SDK) Complete
- **Delivered:** `crates/proof-wasm` (`#![forbid(unsafe_code)]`, `wasm-bindgen` streaming `WasmDigestHasher`, `hash_bytes_json`, `verify_receipt_json`, `verify_nda_receipt_json`, `hash_nda_template_json`, `hash_party_id_wasm` compiling cleanly to `wasm32-unknown-unknown`) + zero-dependency ESM/TypeScript SDK `sdk/ts` (`@maqam/proof`: `createMaqamProof`, `stampFile`, `verifyReceipt`, `signNda`, `hashPartyId`, `canonicalizeNdaText`) ready for Warsha (`warsha.maqam.dev`).
- **Harness:** Upgraded `ops/verify.mjs` with `wasm32-check` (`wasm32-unknown-unknown`) and `sdk-ts-test` (`node --test`).
- **Verified:** `node ops/verify.mjs` 7/7 PASS (`cargo clippy -D warnings` 0 warnings, 27 Rust tests + 3 SDK tests, `wasm32-unknown-unknown ok`); `staff-reviewer` Dual-Plan & Diff Audit both `APPROVED` on first pass.
- **Next:** Slice 4 (Benchmarks published in `docs/BENCHMARKS.md` + Security Audit + Standalone AR/EN Offline White-Label Verifier HTML).

## M5 — 2026-12-06 — Slice 4 Complete (Phase 1 Done — Benchmarks, Testing Squad & Offline Verifier)
- **Benchmarks (`docs/BENCHMARKS.md`):** Measured release numbers on Windows x64 (`rustc 1.100.1`, `lto = "thin"`, `strip = true`): **178,123** dual hashes/sec (`SHA-256 + BLAKE3`, 1 KiB), **233 MB/s** streaming, **8.47 ms** for 10,000-leaf RFC 6962 Merkle tree build (**18.82 µs** prove+verify), **46,789** LTV receipts issued/sec, **20,595** offline Ed25519 verifies/sec, **3.13 MB** `mproof`, **5.40 MB** `proof-server`, **200.9 KB** gzipped `proof_wasm.wasm`, and **11.88 MB** live idle server RAM RSS.
- **Testing Squad:** Added 500-request concurrent 5-tenant HTTP load test + adversarial security audit (`load_and_security_tests.rs`) + standalone offline AR/EN RTL/LTR White-Label Verifier (`verifier/index.html`, zero-CDN, `textContent`-only, `Intl` formatting).
- **Verified:** `node ops/verify.mjs` 8/8 PASS (29 Rust tests + 3 SDK tests + `wasm32-check` + `verifier-html-check`, 0 clippy warnings); `staff-reviewer` Dual-Plan & Diff Audit both `APPROVED`.
- **Next:** Phase 1 complete — ready for Warsha (`warsha.maqam.dev`) integration, GCP Always Free deployment, or Phase 2 (ITIDA HSM / EVM / ML-DSA-65).

## M6 — 2026-12-06 — Breakthrough Hardening (4.03× Disk RPS, Batch Chain, Dual-Hash Verifier, WASM Profile)
- **Performance Leap:** Tuned `SQLite` WAL (`synchronous = NORMAL`, `temp_store = MEMORY`, `cache_size = -16000`, `mmap_size = 64MB`) + `prepare_cached` on hot paths; 2,000-req concurrent 20-tenant disk stress jumped from **1,995 -> 8,046 RPS (+4.03×)**, `p50` **5.58 -> 1.20 ms (-78%)**, `p99` **15.10 -> 7.31 ms (-52%)**, `0` errors.
- **WASM & Integrity:** Added `[profile.wasm-release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`) cutting `proof_wasm.wasm` to **623.9 KB raw / 171.5 KB gzip** (-15%); added tamper-evident append-only `prev_batch_root` chain (`0002_batch_chain.sql` + `0002_batch_chain_down.sql` + negative tamper test); embedded spec-exact pure-JS **BLAKE3** in `verifier/index.html` (cross-verified bit-for-bit against Rust `blake3`).
- **Verified:** `node ops/verify.mjs` 8/8 PASS (30 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings); `staff-reviewer` Dual-Plan & Diff Audit `APPROVED`.
- **Next:** Ready for Warsha (`warsha.maqam.dev`) integration, GCP Always Free `$0` deploy, or Phase 2 (CMS SignedData X.509 pinning / ITIDA HSM / EVM / ML-DSA-65).

## M7 — 2026-12-06 — P0 Hardening: RFC 3161 CMS `SignedData` + X.509 (`CAdES`) Cryptographic Verification
- **Delivered:** `crates/proof-tsa/src/cms_verify.rs` (`verify_cms_timestamp_resp` & `verify_timestamp_token_with_cert`) using audited pure-Rust RustCrypto (`cms`, `x509-cert`, `rsa`, `p256`, `der`, `sha2`): validates `eContentType == id-ct-TSTInfo`, RFC 5652 `contentType` + `messageDigest` signed attributes, CAdES `signingCertificateV2` cert-hash pinning, canonical `0x31` `SET OF` re-encoding, and cryptographic RSA PKCS#1 v1.5 (SHA-256/384/512) + ECDSA `prime256v1` (SHA-256) verification against pinned TSA X.509 certificates.
- **Review Catches:** `staff-reviewer` caught cross-protocol CMS confusion (`eContentType`/`contentType`), P-256 curve/digest OID strictness, and CAdES `signingCertificateV2` test coverage before `APPROVED`.
- **Verified:** `node ops/verify.mjs` 8/8 PASS (32 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings, `#![forbid(unsafe_code)]`).
- **Next:** P1 (Group-Commit SQLite WAL Write Coalescer + Multi-Core / `verify_batch` Benchmarks) + Live GCP Cloud Benchmark.

## M8 — 2026-12-06 — P1 Group-Commit WAL Coalescer + P2 Multi-Core `verify_batch` + Social Campaign Pack
- **Multi-Core & Batch Verify (`proof-core`):** Added `verify_receipts_batch` (Bos-Coster `ed25519_dalek::verify_batch` + `vk.is_weak()` guard) and upgraded `bench_suite.rs`: **1,020,365 dual hashes/sec** (`1.235 GB/s` streaming) and **190,138 LTV receipt verifies/sec** across 12 logical threads (`36,209/s` single-thread, +1.87×).
- **Group-Commit WAL Coalescer (`proof-server`):** Added zero-spin `StampWriteCoalescer` (`writer.rs`) + `ProofStore::insert_stamps_batch` (`BEGIN IMMEDIATE` single-tx coalescing with per-item duplicate isolation) to sustain high RPS even on `$0` `150 IOPS` cloud disks.
- **Mizan Social Campaign Pack:** Created `docs/social/CAMPAIGN-PACK-PHASE1.md` (drafts only, 0 em-dashes, Collision Guard verified against `GLOBAL-PUBLISH-CALENDAR.json`, cross-linked HN/`r/rust`/Dev.to/LinkedIn AR+EN/X + 5 pre-launch blind spots).
- **Verified:** `node ops/verify.mjs` 8/8 PASS (34 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings); `staff-reviewer` Dual-Plan & Diff Audit `APPROVED`.
- **Next:** Fix the 5 pre-launch blind spots (align License, add `SECURITY.md` + GitHub Actions CI + `shark_tank.rs` example), run live GCP Cloud Benchmark, and publish campaign on Collision-Guard window (`2026-12-15`).

## M9 — 2026-12-06 — Pre-Launch Polish & 23,697 RPS Disk-SQLite Breakthrough
- **Breakthrough Benchmark (`shark_tank`):** 2,000 concurrent authenticated `POST /v1/stamps` across 20 tenants on disk `SQLite` WAL with zero-spin `StampWriteCoalescer` reached **23,697 RPS** in **0.08 s** (`0` errors) — a **+11.88×** speedup over M5 baseline (`1,995 RPS`).
- **Closed All 5 Pre-Launch Blind Spots:** Unified **Apache-2.0** OSI license across `LICENSE`, `Cargo.toml`, `sdk/ts/package.json` (with commercial Enterprise SLA path in `README.md`); upgraded `README.md` with Mermaid visual flow & real numbers; added `SECURITY.md`, `.github/workflows/ci.yml` (public reproducible Linux CI + benchmarks), and 1-line reproducible `crates/proof-server/examples/shark_tank.rs`.
- **Verified:** `node ops/verify.mjs` **8/8 PASS** (`cargo-clippy` 0 warnings, 34 Rust tests + 4 SDK/BLAKE3 tests, `wasm32-check`, `verifier-html-check`).
- **Next:** Push to public GitHub (`csa7mdm/maqam-proof`), run live GCP Always Free (`e2-micro`) cloud benchmark to fill `[FINAL_CLOUD_BENCH_SLOT]`, and launch campaign on Collision-Guard window (`2026-12-15`).

## M10 — 2026-12-06 — Sub-100 KB WASM Breakthrough (93.6 KB gzip) + Live Local Red-Team + Maqam Knowledge Sharing Station
- **WASM Structural Fix:** Split `proof-core` Cargo features (`signing`, `batch`) with `default-features = false` in workspace so `proof-wasm` drops `getrandom`, `js-sys`, `keccak`, and `merlin`. `proof_wasm.wasm` fell from **748.8 KB raw / 200.9 KB gzip** -> **250.7 KB raw / 93.6 KB gzip** (**90.9 KB** stripped, **-66.5% raw / -53.4% gzip**, beating `< 120 KB` target by 22% even before `wasm-opt`).
- **Live Local Red-Team (`huihui_ai/qwen3-abliterated:4b` on RTX 2060):** Ran at **41.4 tok/s** (`5,446` prompt tokens, `3,423` eval tokens, `keep_alive: 0` freeing VRAM immediately) on `cms_verify.rs`, `auth.rs`, and `webhook.rs`; surfaced multi-`SignerInfo` CMS edge case for Phase 2 hardening.
- **Maqam Knowledge Sharing Station (`docs/knowledge-station/`):** Organized `INDEX.md` (4 categories + cross-reference matrix) and 4 reproducible deep-dive articles (0 em-dashes, 0 broken links) linked to `docs/social/CAMPAIGN-PACK-PHASE1.md`.
- **Verified:** `node ops/verify.mjs` **8/8 PASS** (34 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings).


## M11 — 2026-12-07 — Parallel Launch Sync (`main @ c60527c`) + R&D 200% Experiments (`wasm-opt -Oz`, `sha2/asm`)
- **Promoted to `main` (`c60527c`, pushed to `origin/main`):** RFC 6962 §2.1.2 / RFC 9162 `MerkleConsistencyProof` (`proof-core`) and Multi-`SignerInfo` CMS verification loop (`proof-tsa`, supporting dual-signed RSA+ECDSA eIDAS/CAdES responses), verified 8/8 PASS (36 Rust + 4 TS tests) and `staff-reviewer` `APPROVED`.
- **Launch Track (`GLOBAL-PUBLISH-CALENDAR.json`):** Verified all 5 reserved launch slots (`MP-001-HN`, `MP-001-ARTICLE`, `MP-001-REDDIT-RUST`, `MP-001-X`, `MP-001-LI`) for **`2026-12-21`** via 0-token `mizan-publisher preflight` (`ok: true`, `0` Collision Guard conflicts); awaiting `[FINAL_CLOUD_BENCH_SLOT]` + Founder approval to flip `RESERVED -> FOUNDER_APPROVED`.
- **R&D 200% Experiments (`rnd/200pct-optimizations`):**
  - `wasm-opt -Oz` (Binaryen v132): cut raw WASM `-15.3%` (`250.7 KB -> 212.4 KB`), gzip `-1.1%` (`93.4 KB -> 92.4 KB`, proving the remaining ~92 KB is irreducible Ed25519/SHA256/BLAKE3/JSON entropy) with 88/88 exports and `__wasm_bindgen_unstable` intact.
  - `sha2/asm` (`sha2-asm v0.6.4`): rejected & reverted cleanly because Windows MSVC `cl.exe` rejects GAS `.S` files while pure-Rust `sha2 v0.10.9` already uses `cpufeatures` SHA-NI intrinsics (`1,000,671` dual hashes/s 12T, `1,256 MB/s`).


## M12 — 2026-12-07 — Live `$0/mo` GCP Always Free `e2-micro` Cloud Benchmark (`[FINAL_CLOUD_BENCH_SLOT]` Filled)
- **Live Cloud Hardware:** `mizan-cloud-prod` (`us-central1`, GCP Always Free `e2-micro`, Ubuntu 24.04, 2 shared vCPUs Intel Xeon @ 2.20 GHz, `953 MB` RAM, `0` swap, `29 GB` `pd-standard` 150-IOPS disk). Built Linux x64 release binaries locally in WSL Ubuntu 24.04 (`rustc 1.100.1`, `proof-server` `5.9 MB`) to avoid OOM risk on the 953 MB VM, ran benchmarks in `/tmp/mp-bench`, and cleaned `/tmp/mp-bench` immediately after.
- **Verified Live `e2-micro` Numbers:** `shark_tank` (`2,000` concurrent disk-SQLite WAL stamps / 20 tenants) hit **6,916.0 RPS** in **0.29 s** (`0` errors, `p50 = 202.92 ms`, `p99 = 281.16 ms`, `20` Merkle batches + `20` HMAC webhooks in `849.92 ms` — **46×** the raw `150 IOPS` disk limit); `bench_suite` hit **126,049** dual hashes/s (`148 MB/s`), **13.82 ms** 10k Merkle build, **31,357** issues/s, and **30,518** batch verifies/s.
- **Launch Campaign Ready:** Injected real `e2-micro` numbers into `docs/BENCHMARKS.md` and `docs/social/CAMPAIGN-PACK-PHASE1.md` (`[FINAL_CLOUD_BENCH_SLOT]` filled across HN, r/rust, Dev.to, LinkedIn EN/AR, and X).


## M13 — 2026-12-07 — Enterprise Flagship Cloud Benchmark (`c3-highcpu-22`: 55,944 RPS, 7.81M hashes/s, 14.38 GB/s)
- **Hardware & Zero-Leak Execution:** Spawned ephemeral Spot `c3-highcpu-22` (`us-central1-a`, Intel Xeon Platinum 8481C Sapphire Rapids @ 2.70 GHz, 22 vCPUs with AVX-512 + SHA-NI, `pd-ssd`, `--max-run-duration=600s --instance-termination-action=DELETE`), ran `bench_suite` + `shark_tank`, and immediately deleted `mp-flagship-bench` (verified via `gcloud compute instances list` + `gcloud compute disks list`: only `$0/mo` `mizan-cloud-prod` remains; total spend `~$0.01` from GCP credits).
- **Verified Flagship Numbers:** **55,944.0 RPS** on 2,000 concurrent disk-SQLite WAL stamps across 20 tenants (`0.04 s`, `p50 = 9.38 ms`, `p99 = 21.62 ms`, `0` errors; 20 Merkle batches + 20 HMAC webhooks in `248.08 ms`), **7,806,696** dual hashes/s (**14.38 GB/s** streaming), **2.60 ms** 10,000-leaf RFC 6962 Merkle build (**10.43 µs** prove+verify), **51,369/s** receipt issues, and **344,071/s** offline batch verifies.
