# Build Log — Maqam Proof (وثيقة)

Factual milestone log only (zero marketing copy). Consumed by Mizan Social Hub.

## M0 — 2026-12-06 — Repository & Mizan Pack Bootstrap
- **Decision:** Created standalone Rust+WASM white-label repository `maqam-proof` (instead of embedding inside `Mizan Demo`) so it can serve both Warsha (`warsha.maqam.dev`) and external MENA/Egypt enterprises.
- **Architecture:** Defined 2-of-3 Evidence Triad (`SHA-256/BLAKE3` client digest + hourly OpenTimestamps Merkle Root + RFC 3161 ITIDA/eIDAS TSA) + Click-Wrap NDA + Crypto-Agile traits in `docs/SPEC.md`.
- **Harness:** Added deterministic `ops/verify.mjs` (`venture-docs`, `secret-hygiene`, `cargo fmt`, `cargo clippy -D warnings`, `cargo test`).
- **Next:** Slice 0 (`proof-core` Cargo workspace, RFC 6962 Merkle tree, Ed25519 signer, LTV receipt schema).
