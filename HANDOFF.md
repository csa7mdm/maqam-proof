# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done (M0–M9 — Launch-Ready)
- **7 Rust Crates + Zero-Dep TS SDK + Offline Verifier:** `proof-core`, `proof-nda`, `proof-tsa` (full RFC 3161 CMS `SignedData` + X.509 `CAdES` RSA/ECDSA verification), `proof-ots`, `proof-cli`, `proof-server` (Axum + Group-Commit `SQLite` WAL + tamper-evident `prev_batch_root` chain + `AdminAuth` `/metrics` + HMAC webhooks), `proof-wasm` (`wasm32-unknown-unknown`), `sdk/ts` (`@maqam/proof`), `verifier/index.html` (AR/EN RTL/LTR Dual `SHA-256 + BLAKE3` offline).
- **Verified Top-Achiever Benchmarks (`docs/BENCHMARKS.md`):**
  - **1,020,365** dual hashes/s (`1.235 GB/s` streaming) · **190,138** batch verifies/s (`verify_batch` + `vk.is_weak()`).
  - **23,697 RPS** (`0.08 s` for 2,000 concurrent disk-`SQLite` stamps across 20 tenants, `0` errors, **+11.88×** over M5) · **11.88 MB** live idle RAM.
  - **3.13 MB** `mproof` CLI · **5.40 MB** `proof-server` · **171.5 KB** gzip `proof_wasm.wasm`.
- **Pre-Launch Polish (M9):** Unified **Apache-2.0** license (`LICENSE`, `Cargo.toml`, `sdk/ts/package.json`), Top-100 visual `README.md`, `SECURITY.md`, `.github/workflows/ci.yml`, `crates/proof-server/examples/shark_tank.rs`, and `docs/social/CAMPAIGN-PACK-PHASE1.md` (Collision-Guard aligned to `2026-12-15`).
- **Verify:** `node ops/verify.mjs` **8/8 PASS** (34 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings).

## Next
1. **Push to GitHub (`maqam-lab/maqam-proof`)** so `.github/workflows/ci.yml` produces public Linux verification & benchmark logs + GitHub Pages URL for `verifier/index.html`.
2. **Live Cloud Benchmark:** Run `shark_tank` + `bench_suite` on GCP Always Free (`mizan-cloud-prod` `e2-micro`, `$0`) to fill `[FINAL_CLOUD_BENCH_SLOT]` in `docs/social/CAMPAIGN-PACK-PHASE1.md`.
3. **Warsha Integration:** Plug `@maqam/proof` + `proof-wasm` into `warsha.maqam.dev` (`/artifacts/new` and `/collabs` NDA flow).

## Verify Command
`node ops/verify.mjs`
