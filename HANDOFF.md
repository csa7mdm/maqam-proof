# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done (M0–M10 — Launch & Knowledge-Station Ready)
- **7 Rust Crates + Zero-Dep TS SDK + Offline Verifier:** `proof-core`, `proof-nda`, `proof-tsa` (full RFC 3161 CMS `SignedData` + X.509 `CAdES`), `proof-ots`, `proof-cli`, `proof-server` (Axum + Group-Commit `SQLite` WAL + `prev_batch_root` chain + `AdminAuth` `/metrics` + HMAC webhooks), `proof-wasm`, `sdk/ts` (`@maqam/proof`), `verifier/index.html` (AR/EN Dual `SHA-256 + BLAKE3`).
- **All Super-Standard Targets Beaten (`docs/BENCHMARKS.md`):**
  - **1,020,365** dual hashes/s (`1.235 GB/s`) · **190,138** batch verifies/s (`verify_batch` + `vk.is_weak()`).
  - **23,697 RPS** (`0.08 s` for 2,000 concurrent disk-`SQLite` stamps, `0` errors, **+11.88×**) · **11.88 MB** live idle RAM.
  - **93.6 KB gzip** `proof_wasm.wasm` (`250.7 KB` raw, **-53.4% gzip** via Cargo feature split, beating `< 120 KB` without `wasm-opt`).
- **Pre-Launch & Content Hub (M9–M10):** Unified **Apache-2.0**, Top-100 `README.md`, `SECURITY.md`, `.github/workflows/ci.yml`, `shark_tank.rs`, live Ollama `huihui_ai/qwen3-abliterated:4b` red-team (`41.4 tok/s`), `docs/social/CAMPAIGN-PACK-PHASE1.md`, and **Maqam Knowledge Sharing Station** (`docs/knowledge-station/INDEX.md` + 4 cross-referenced deep-dive articles).
- **Verify:** `node ops/verify.mjs` **8/8 PASS** (34 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings).

## Next
1. Push to public GitHub (`maqam-lab/maqam-proof`) so `.github/workflows/ci.yml` produces public Linux verification & benchmark logs.
2. Run live `$0` cloud benchmark on GCP Always Free (`mizan-cloud-prod` `e2-micro`) to fill `[FINAL_CLOUD_BENCH_SLOT]` in `docs/social/CAMPAIGN-PACK-PHASE1.md`.
3. Plug `@maqam/proof` + `proof-wasm` (`93.6 KB gzip`) into **Warsha (`warsha.maqam.dev`)**.

## Verify Command
`node ops/verify.mjs`
