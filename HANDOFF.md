# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done
- **M0 (Bootstrap):** Repo initialized at `E:\workspace\maqam-proof`, Mizan pack (`.claude/skills/dual-plan`, `.claude/agents/staff-reviewer.md`), `docs/SPEC.md`, `ops/verify.mjs`, Venture-Ready docs.
- **M1 (Slice 0 — `proof-core`):** Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`) + `crates/proof-core`:
  - `DualDigest` (`SHA-256` + `BLAKE3`) & streaming `DigestHasher`.
  - RFC 6962 `MerkleTree` (`0x00` leaf / `0x01` node domain separation) & `MerkleProof` (`1..=10,000` leaves verified).
  - Crypto-agile `Signer` (`Ed25519Signer` with key redaction & seed zeroization, `MlDsa65` PQC enum slot) + Phase 2/3 traits (`AnchorProvider`, `TimestampAuthority`, `ProvenanceHook`).
  - LTV `ProofReceipt` v1 (`mproof.v1`) deterministic JSON & offline verification (`verify_offline`).
  - Dual-Plan `PLAN APPROVED`, `node ops/verify.mjs` 5/5 PASS (8/8 tests in 0.26s), `staff-reviewer` Diff Audit `APPROVED`.

## Next (Slice 1)
1. Run Dual-Plan for **Slice 1** (`crates/proof-nda`, `crates/proof-tsa`, `crates/proof-ots`, `crates/proof-cli`) -> get `PLAN APPROVED` from `staff-reviewer`.
2. Implement Click-Wrap NDA canonical receipt, RFC 3161 TSA builder/verifier (mock TSA + opt-in FreeTSA smoke test), OpenTimestamps calendar client, and `mproof` CLI (`hash`, `stamp`, `verify`, `nda-sign`, `cert-html` AR/EN).
3. Run `node ops/verify.mjs` until 5/5 green, diff-audit, commit, and update `docs/build-log.md`.

## Decisions
- Selected **Mode 1 (Solo + Own Subagents)** for Slice 0 (single cohesive Rust core crate + fresh read-only `staff-reviewer`).
- Kept `Cargo.lock` committed? (Workspace crate — binary/workspace lockfile tracked for reproducible builds).
- Used `ReceiptDraft` struct for `ProofReceipt::issue` to keep API clean and satisfy `clippy::pedantic` (`0` warnings, zero `#[allow]` overrides).

## Verify Command
`node ops/verify.mjs`
