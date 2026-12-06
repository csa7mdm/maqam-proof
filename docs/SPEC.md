# Maqam Proof (وثيقة) — Technical Specification

> **Tagline:** Zero-Knowledge, White-Label Proof-of-Creation & Legal Evidence Engine in Rust + WASM.
> **Ecosystem:** Maqam Lab (`maqam.dev`) — First consumer: **Warsha (`warsha.maqam.dev`)**; Enterprise target: MENA/Egypt Banks, LegalTech, Studios, R&D Labs, and Creator Platforms.

---

## 1. Problem & Strategic Wedge
Builders, creators, filmmakers, and enterprises hesitate to share early ideas, code, screenplays, or designs because proving *prior art* and *authorship* is slow, expensive, or requires uploading confidential files to third parties.

**Maqam Proof** solves this with a **2-of-3 Cryptographic Evidence Triad** without ever touching the user's raw file:
1. **Local Zero-Knowledge Digest (`SHA-256` + `BLAKE3`):** Computed client-side (WASM or CLI). Raw IP never leaves the owner's device.
2. **Public Immutable Anchoring (Merkle Root + OpenTimestamps `$0`):** Thousands of digests are batched hourly into a single Merkle Root anchored to Bitcoin via OpenTimestamps at `$0` gas cost, with pluggable `AnchorProvider` hooks for EVM/Polygon/Hyperledger Besu.
3. **Legally Recognized Timestamping (`RFC 3161` TSA — ITIDA Egypt Law 15/2004 & EU eIDAS ready):** Pluggable `TimestampAuthority` trait supporting FreeTSA (dev/free tier), eIDAS QTSPs, and Egyptian ITIDA-licensed CAs (MCDR / Egypt Trust / SNS / Fixed) for enterprise court-admissible evidence.

Plus two enterprise differentiators:
- **Click-Wrap Mutual NDA Receipt:** Cryptographically binds `(viewer_id_hash, artifact_digest, nda_template_hash, timestamp)` into a verifiable receipt before viewing protected work.
- **C2PA Media Provenance Hook (Phase 2 interface):** Prepares Warsha and indie cinema/documentary workflows for Coalition for Content Provenance and Authenticity manifests.

---

## 2. Target Workspace Architecture (Rust Cargo Workspace)
```text
maqam-proof/
├── crates/
│   ├── proof-core/       # Pure Rust, no_std-friendly core: hashing, Merkle tree, proofs, traits (Signer, AnchorProvider, TimestampAuthority), LTV receipt schema
│   ├── proof-tsa/        # RFC 3161 ASN.1/DER request builder & response verifier (FreeTSA + ITIDA/eIDAS pluggable endpoints)
│   ├── proof-ots/        # OpenTimestamps calendar submission & proof verification ($0 Bitcoin anchoring)
│   ├── proof-nda/        # Click-Wrap NDA canonicalization, bilateral hash binding, and verifiable receipt generator
│   ├── proof-wasm/       # Thin wasm-bindgen wrapper for browser client-side hashing & offline receipt verification (< 120 KB gzipped)
│   ├── proof-cli/        # Developer & enterprise CLI (`mproof stamp`, `mproof verify`, `mproof batch`, `mproof nda`)
│   └── proof-server/     # Ultra-lean Axum HTTP API (multi-tenant white-label, API-key auth, hourly Merkle batcher, SQLite/Postgres pluggable store)
├── sdk/
│   └── ts/               # 1-line TypeScript SDK (`@maqam/proof`) for Warsha and web apps
├── docs/                 # SPEC, ONE-PAGER, GRANT-AND-INVESTOR-PACK, wiki/, social/, build-log.md
└── ops/                  # Deterministic verify.mjs harness
```

---

## 3. Non-Negotiable Engineering & Security Standards
- **Crypto-Agility:** Every signature carries an explicit `alg` identifier (`ed25519` today; `ml-dsa-65` / FIPS 204 trait slot ready for PQC migration).
- **LTV (Long-Term Validation) Evidence Bundle:** Every proof exports as a self-contained `.mproof.json` (plus optional standalone printable HTML/PDF certificate) verifiable **offline forever** even if Maqam servers disappear.
- **White-Label Multi-Tenancy:** Every API tenant has isolated `tenant_id`, custom branding metadata in certificates, configurable anchor policy (`ots_only`, `rfc3161_only`, `dual_triad`), and webhook callbacks with HMAC-SHA256 signatures.
- **Zero-OPEX First:** Default deployment runs on a single static binary (`~5 MB`, `< 16 MB` RAM) with SQLite WAL or Postgres, fitting easily on GCP Always Free (`e2-micro`) or Fly/Render/Docker.
- **Enterprise Readiness (Egypt 5-Year Horizon):**
  - Egypt Law No. 15 of 2004 (E-Signature & ITIDA) compatibility via RFC 3161 DER tokens.
  - Egypt Personal Data Protection Law (Law 151/2020) compliance by design (zero PII stored; only salted hashes).
  - Air-gapped / On-Premise Docker mode for banks and government entities.

---

## 4. Phase 1 Vertical Slices (Scope Lock)

### Slice 0 — Workspace Skeleton, Traits & Core Primitives (`proof-core`)
- Initialize Cargo workspace with strict lints (`unsafe_code = "forbid"`, `clippy::pedantic`).
- Implement `Digest` (`SHA-256` + `BLAKE3`), deterministic `MerkleTree` (RFC 6962 domain separation `0x00` leaf / `0x01` node to prevent second-preimage attacks), `MerkleProof` generation & offline verification.
- Define core traits: `Signer` (with `Ed25519Signer`), `AnchorProvider`, `TimestampAuthority`, `ProvenanceHook` (C2PA Phase 2 stub).
- Define canonical `ProofReceipt` v1 schema (LTV self-contained JSON).
- **Done criteria:** `node ops/verify.mjs` green, property/unit tests covering 1..10,000 leaves, tamper detection, and serialization determinism.

### Slice 1 — CLI + Click-Wrap NDA + Free Anchoring (`proof-cli`, `proof-nda`, `proof-ots`, `proof-tsa`)
- `proof-nda`: Canonical NDA template hashing + bilateral acceptance receipt (`creator_hash`, `viewer_hash`, `artifact_digest`, `nda_hash`, `signed_at`).
- `proof-tsa`: RFC 3161 TimeStampReq/TimeStampResp builder & verifier (tested against mock TSA in unit tests + opt-in live FreeTSA smoke test).
- `proof-ots`: OpenTimestamps Merkle root calendar client + offline proof verification hook.
- `proof-cli`: `mproof hash`, `mproof stamp`, `mproof verify`, `mproof nda-sign`, `mproof cert-html` (bilingual AR/EN printable legal evidence certificate).

### Slice 2 — White-Label Multi-Tenant Server (`proof-server`)
- Ultra-lean Axum server with `tenant_id` isolation, hashed API keys, rate limiting, and HMAC-SHA256 webhooks.
- Endpoints: `POST /v1/stamps`, `GET /v1/stamps/:id`, `POST /v1/verify`, `POST /v1/nda/sign`, `GET /v1/batches/:root`, `GET /health`.
- Background hourly Merkle batcher + SQLite (default) / Postgres storage trait.
- Dockerfile (`FROM scratch` or `distroless`, `< 15 MB` image).

### Slice 3 — Browser WASM + 1-Line TypeScript SDK (`proof-wasm`, `sdk/ts`)
- `proof-wasm`: Zero-upload client-side `SHA-256`/`BLAKE3` streaming hash + offline `ProofReceipt` verifier compiled to `wasm32-unknown-unknown`.
- `sdk/ts`: `@maqam/proof` — 3-line integration (`stampFile(file)`, `verifyReceipt(receipt)`, `signNda(...)`).
- Ready to plug directly into **Warsha (`warsha.maqam.dev`)** on `/artifacts/new` and `/collabs`.

### Slice 4 — Benchmarks, Hardening & White-Label Demo
- Criterion benchmarks (`hashes/sec`, `merkle_10k_ms`, `ram_rss_mb`, `binary_size_kb`) published in `docs/BENCHMARKS.md`.
- Security audit pass (tampered proofs, replay attacks, cross-tenant isolation, invalid DER tokens).
- Standalone static HTML White-Label Verifier page (drop any `.mproof.json` + file to verify offline in browser, AR/EN RTL/LTR).

---

## 5. Phase 2 / 3 (Interfaces & Events ONLY in Phase 1)
- **ITIDA Accredited HSM / PKCS#11 TSA Adapter** (interface only).
- **EVM / Polygon / Hyperledger Besu On-Chain Merkle Anchor** (`AnchorProvider` trait only).
- **Post-Quantum ML-DSA (FIPS 204) Signer** (`Signer` trait + `alg` field only).
- **C2PA Media Manifest Embedder** (`ProvenanceHook` trait only, for Warsha Cinema/Documentary expansion).
