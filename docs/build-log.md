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
