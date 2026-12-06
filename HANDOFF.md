# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done
- **M0 (Bootstrap):** Repo initialized (`E:\workspace\maqam-proof`), Mizan pack, `docs/SPEC.md`, `ops/verify.mjs`, Venture-Ready docs.
- **M1 (Slice 0 — `proof-core`, `21e23b8`):** Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`), `DualDigest` (`SHA-256`+`BLAKE3`), `O(n)` RFC 6962 `MerkleTree`/`MerkleProof` (`1..=10,000` leaves), crypto-agile `Signer`/`Ed25519Signer` + `MlDsa65` slot, Phase 2/3 traits, LTV `ProofReceipt` v1.
- **M2 (Slice 1 — `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`, `9072750`):** Click-Wrap NDA receipts, pure-Rust RFC 3161 DER TSA, OpenTimestamps `.ots` verifier, and `mproof` CLI (`hash`, `stamp`, `verify`, `nda-sign`, `cert-html` AR/EN RTL/LTR).
- **M3 (Slice 2 — `proof-server`, `Dockerfile`, Mizan Telemetry):**
  - Multi-tenant Axum API (`POST /v1/stamps`, `GET /v1/stamps/:id`, stateless `POST /v1/verify`, `POST /v1/nda/sign`, `GET /v1/batches/:root`, `GET /health`, `AdminAuth` `GET /metrics`).
  - `SQLite` WAL `ProofStore` with composite `(tenant_id, ...)` PKs, `0001_init_down.sql` rollback, per-tenant `429` rate limiter, hourly Merkle batcher, raw-body HMAC-SHA256 webhooks with durable `webhook_events` replay dedupe.
  - Multi-stage distroless `Dockerfile` (`< 15 MB`) + upgraded `ops/verify.mjs` telemetry ledger (`docs/verify-metrics.jsonl`).
  - Dual-Plan `PLAN APPROVED`, `node ops/verify.mjs` 5/5 PASS (25/25 tests, 0 clippy warnings), `staff-reviewer` Diff Audit `APPROVED`.

## Next (Slice 3)
1. Run Dual-Plan for **Slice 3 (`crates/proof-wasm` + `sdk/ts`)** -> get `PLAN APPROVED` from `staff-reviewer`.
2. Build `crates/proof-wasm` (zero-upload client-side `SHA-256`/`BLAKE3` streaming hash + offline `ProofReceipt` verifier targeting `wasm32-unknown-unknown`) and `sdk/ts` (`@maqam/proof` 3-line TypeScript SDK: `stampFile`, `verifyReceipt`, `signNda`).
3. Verify `node ops/verify.mjs` + TypeScript tests green, diff-audit, commit, and update `docs/build-log.md`.

## Decisions
- Continuous Mizan Telemetry enabled in `ops/verify.mjs` and `proof-server` (`/metrics` behind `AdminAuth`) to produce verifiable performance & social-proof evidence.
- Composite `(tenant_id, ...)` PKs prevent cross-tenant Merkle root or `receipt_id` collisions and probing.

## Verify Command
`node ops/verify.mjs`
