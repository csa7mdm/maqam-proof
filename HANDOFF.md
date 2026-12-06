# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done
- **M0 (Bootstrap):** Repo initialized (`E:\workspace\maqam-proof`), Mizan pack, `docs/SPEC.md`, `ops/verify.mjs`, Venture-Ready docs.
- **M1 (Slice 0 — `proof-core`, `21e23b8`):** Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`), `DualDigest` (`SHA-256`+`BLAKE3`), `O(n)` RFC 6962 `MerkleTree`/`MerkleProof` (`1..=10,000` leaves), crypto-agile `Signer`/`Ed25519Signer` + `MlDsa65` slot, Phase 2/3 traits, LTV `ProofReceipt` v1.
- **M2 (Slice 1 — `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`, `9072750`):** Click-Wrap NDA receipts, pure-Rust RFC 3161 DER TSA, OpenTimestamps `.ots` verifier, and `mproof` CLI (`hash`, `stamp`, `verify`, `nda-sign`, `cert-html` AR/EN RTL/LTR).
- **M3 (Slice 2 — `proof-server`, `Dockerfile`, Mizan Telemetry, `5601636`):** Multi-tenant Axum API, `SQLite` WAL `ProofStore` with composite `(tenant_id, ...)` PKs + rollback, `AdminAuth` `/metrics`, hourly Merkle batcher, HMAC-SHA256 webhooks with durable `webhook_events` dedupe, `< 15 MB` distroless `Dockerfile`.
- **M4 (Slice 3 — `proof-wasm` + `sdk/ts` `@maqam/proof`):**
  - `crates/proof-wasm`: Thin `wasm-bindgen` streaming hasher & offline `ProofReceipt`/`NdaReceipt` verifier (`wasm32-unknown-unknown` verified).
  - `sdk/ts`: Zero-dep `@maqam/proof` ESM + TypeScript `.d.ts` (`stampFile`, `verifyReceipt`, `signNda`, `hashPartyId`, `canonicalizeNdaText`) with zero-upload & zero-PII tests.
  - `ops/verify.mjs`: 7/7 PASS (`cargo-clippy` 0 warnings, 27 Rust tests + 3 SDK tests + `wasm32-check`), `staff-reviewer` `APPROVED`.

## Next (Slice 4 — Final Phase 1 Slice)
1. Run Dual-Plan for **Slice 4** (Real Benchmarks -> `docs/BENCHMARKS.md` + Mizan telemetry evidence, Security Audit pass, and Standalone AR/EN RTL/LTR Offline White-Label Verifier HTML page).
2. Run release builds & benchmark runner to capture real `hashes/sec`, `merkle_10k_ms`, `binary_size_kb` (`mproof`, `proof-server`, `proof_wasm.wasm`), and `ram_rss_mb` into `docs/BENCHMARKS.md` & `docs/verify-metrics.jsonl`.
3. Build standalone `verifier/index.html` (drop any `.mproof.json` + file to verify offline in browser, AR/EN RTL/LTR, zero external CDNs).
4. Verify `node ops/verify.mjs` green, diff-audit, commit, and mark Phase 1 complete.

## Verify Command
`node ops/verify.mjs`
