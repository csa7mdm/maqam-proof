# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done (M0–M8)
- **M0–M5 (Phase 1 Complete):** 7 Rust crates (`proof-core`, `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`, `proof-server`, `proof-wasm`), zero-dep `@maqam/proof` TypeScript SDK (`sdk/ts`), `< 15 MB` distroless `Dockerfile`, standalone offline AR/EN verifier (`verifier/index.html`).
- **M6 (`0024d79`):** `SQLite` WAL tuning + `prepare_cached` (**8,046 RPS**, `p50 = 1.20 ms`, `11.88 MB` RAM), `[profile.wasm-release]` (**171.5 KB** gzip), tamper-evident `prev_batch_root` batch chain (`0002_batch_chain.sql`), Dual `SHA-256 + BLAKE3` offline verification in `verifier/index.html`.
- **M7 (`a729178`, P0):** Bank-grade RFC 3161 CMS `SignedData` + X.509 (`CAdES`) cryptographic verification (`cms_verify.rs`: RSA PKCS#1 v1.5 + ECDSA `prime256v1`, `id-ct-TSTInfo`, `contentType`, `messageDigest`, `signingCertificateV2`).
- **M8 (P1 + P2 + Social Campaign Pack):**
  - `verify_receipts_batch` (`ed25519_dalek::verify_batch` + `vk.is_weak()`): **1,020,365 dual hashes/s**, **1.235 GB/s**, **190,138 verifies/s** (12T).
  - Zero-spin `StampWriteCoalescer` (`writer.rs`) + `insert_stamps_batch` (Group-Commit WAL for `$0` cloud disks).
  - `docs/social/CAMPAIGN-PACK-PHASE1.md` (drafts only, Collision-Guard aligned to `2026-12-15`, 5 pre-launch blind spots flagged).
  - `node ops/verify.mjs` **8/8 PASS** (34 Rust tests + 4 SDK tests, 0 clippy warnings), `staff-reviewer` `APPROVED`.

## Next (Pre-Launch & Cloud Benchmark)
1. **Resolve 5 Pre-Launch Blind Spots:** Align `Cargo.toml` vs `LICENSE`/`README.md` license, update `README.md` with real M8 numbers, add `SECURITY.md`, add `.github/workflows/ci.yml` (public reproducible Linux benchmarks), and add `crates/proof-server/examples/shark_tank.rs`.
2. **Live Cloud Benchmark:** Run on GCP Always Free (`mizan-cloud-prod` `e2-micro`, `$0`) and optional 15-min GCP multi-core VM (`~$0.18` from `$145.43` credits) -> fill `[FINAL_CLOUD_BENCH_SLOT]` in `docs/social/CAMPAIGN-PACK-PHASE1.md`.
3. **WASM `< 120 KB` gzipped:** Split `hash-only` vs `full` feature + `wasm-opt -Oz`.

## Verify Command
`node ops/verify.mjs`
