# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done (M0–M7)
- **M0–M5 (Phase 1 Complete):** Workspace (`proof-core`, `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`, `proof-server`, `proof-wasm`, `sdk/ts`, `Dockerfile`, `verifier/index.html`, `docs/BENCHMARKS.md`).
- **M6 (`0024d79`, Breakthrough Hardening):** `SQLite` WAL tuning + `prepare_cached` (**8,046 RPS**, `p50 = 1.20 ms`, `11.88 MB` RAM), `[profile.wasm-release]` (**171.5 KB** gzip), tamper-evident `prev_batch_root` chain (`0002_batch_chain.sql`), Dual `SHA-256 + BLAKE3` offline verification in `verifier/index.html`.
- **M7 (P0 — Bank-Grade RFC 3161 CMS `SignedData` + X.509 / `CAdES`):**
  - Full cryptographic verification in `crates/proof-tsa/src/cms_verify.rs` (`verify_cms_timestamp_resp`, `verify_timestamp_token_with_cert`) for RSA PKCS#1 v1.5 (SHA-256/384/512) and ECDSA `prime256v1` (SHA-256) against pinned TSA X.509 certificates, enforcing `id-ct-TSTInfo`, `contentType`, `messageDigest`, and CAdES `signingCertificateV2`.
  - `node ops/verify.mjs` **8/8 PASS** (32 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings), `staff-reviewer` `APPROVED`.

## Next
1. **P1 + P2 (Group-Commit Write Coalescer + Multi-Core / `verify_batch` Benchmarks):** Decouple `proof-server` SQLite writes from cloud disk IOPS (`10 ms` group-commit -> `20k RPS` on `150 IOPS` disks) and add apples-to-apples multi-core + `ed25519_dalek::verify_batch` benchmarks.
2. **Live Cloud Benchmark:** Run on GCP Always Free (`mizan-cloud-prod` `e2-micro`, `$0`) and/or 15-min GCP multi-core VM (`~$0.18` from `$145.43` credits) + publish in `docs/BENCHMARKS.md`.
3. **WASM `< 120 KB` gzipped:** Split `hash-only` vs `full` feature + `wasm-opt -Oz`.

## Verify Command
`node ops/verify.mjs`
