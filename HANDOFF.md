# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done
- **M0 (Bootstrap):** Repo initialized (`E:\workspace\maqam-proof`), Mizan pack, `docs/SPEC.md`, `ops/verify.mjs`, Venture-Ready docs.
- **M1 (Slice 0 — `proof-core`, `21e23b8`):** Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`), `DualDigest` (`SHA-256`+`BLAKE3`), `O(n)` RFC 6962 `MerkleTree`/`MerkleProof` (`1..=10,000` leaves), crypto-agile `Signer`/`Ed25519Signer` + `MlDsa65` slot, Phase 2/3 traits, LTV `ProofReceipt` v1.
- **M2 (Slice 1 — `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`):**
  - `proof-nda`: Canonical NDA hashing, salted zero-PII party hashes, offline `NdaReceipt` v1.
  - `proof-tsa`: Pure-Rust RFC 3161 DER `TimeStampReq`/`TimeStampResp`, `MockTsa`, `HttpTsaClient` (FreeTSA/ITIDA/eIDAS) + `#[ignore]` live smoke test.
  - `proof-ots`: `.ots` binary commitment verifier, `MockOtsProvider`, `OtsCalendarClient`.
  - `proof-cli` (`mproof`): `hash`, `stamp`, `verify`, `nda-sign`, `cert-html` (bilingual AR/EN RTL/LTR logical CSS, localized empty states, strict XSS escaping).
  - Dual-Plan `PLAN APPROVED`, `node ops/verify.mjs` 5/5 PASS (19/19 tests, 0 clippy warnings), `staff-reviewer` Diff Audit `APPROVED`.

## Next (Slice 2)
1. Run Dual-Plan for **Slice 2 (`crates/proof-server`)** -> get `PLAN APPROVED` from `staff-reviewer`.
2. Implement ultra-lean Axum multi-tenant server (`tenant_id` isolation, hashed API keys, rate limiting, HMAC-SHA256 webhooks with timing-safe verify & replay dedupe, `POST /v1/stamps`, `GET /v1/stamps/:id`, `POST /v1/verify`, `POST /v1/nda/sign`, `GET /v1/batches/:root`, `GET /health`, background hourly Merkle batcher, SQLite default + pluggable storage trait, `< 15 MB` Dockerfile).
3. Run `node ops/verify.mjs` until 5/5 green, diff-audit, commit, and update `docs/build-log.md`.

## Decisions
- Pure-Rust ASN.1/DER in `proof-tsa` + `ureq` (`rustls`) to avoid OpenSSL/C toolchain bloat and keep builds portable across Windows/Linux/macOS.
- All default tests run 100% offline/deterministic; live FreeTSA smoke test is opt-in (`#[ignore]`).

## Verify Command
`node ops/verify.mjs`
