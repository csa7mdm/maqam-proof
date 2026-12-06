# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done — Phase 1 + Breakthrough Hardening Complete (M0–M6)
- **M0 (`90390b2`):** Repo bootstrap, Mizan pack, `docs/SPEC.md`, `ops/verify.mjs`, Venture-Ready docs.
- **M1 (`21e23b8`, Slice 0 — `proof-core`):** Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`), `DualDigest`, `O(n)` RFC 6962 `MerkleTree`/`MerkleProof`, crypto-agile `Signer`/`Ed25519Signer` + `MlDsa65` slot, Phase 2/3 traits, LTV `ProofReceipt` v1.
- **M2 (`9072750`, Slice 1 — `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`):** Click-Wrap NDA, pure-Rust RFC 3161 DER TSA, OpenTimestamps `.ots` verifier, `mproof` CLI (`hash`, `stamp`, `verify`, `nda-sign`, `cert-html` AR/EN).
- **M3 (`5601636`, Slice 2 — `proof-server`, `Dockerfile`, Mizan Telemetry):** Multi-tenant Axum API, `SQLite` WAL `ProofStore` with composite `(tenant_id, ...)` PKs + rollback, `AdminAuth` `/metrics`, hourly Merkle batcher, HMAC-SHA256 webhooks with durable replay dedupe, `< 15 MB` distroless `Dockerfile`.
- **M4 (`f46cca4`, Slice 3 — `proof-wasm`, `sdk/ts`):** `wasm32-unknown-unknown` streaming hasher & offline verifier + zero-dep `@maqam/proof` TypeScript SDK.
- **M5 (`41cc444`, Slice 4 — Benchmarks, Testing Squad & Offline Verifier):** Published `docs/BENCHMARKS.md`, 500-req load + adversarial security suite, standalone AR/EN offline verifier `verifier/index.html`.
- **M6 (Breakthrough Hardening):**
  - `SQLite` WAL tuning + `prepare_cached`: **8,046 RPS (+4.03×)** on 2,000-req disk stress, **`p50 = 1.20 ms`**, **`11.88 MB`** idle RAM, `0` errors.
  - `[profile.wasm-release]`: `proof_wasm.wasm` down to **171.5 KB gzip** (-15%).
  - Tamper-evident `prev_batch_root` batch chain (`0002_batch_chain.sql` + rollback + negative tamper test).
  - Dual `SHA-256 + BLAKE3` offline verification in `verifier/index.html` (bit-for-bit verified against Rust `blake3`).
  - `node ops/verify.mjs` **8/8 PASS** (30 Rust tests + 4 SDK/BLAKE3 tests, 0 clippy warnings), `staff-reviewer` `APPROVED`.

## Next (Post-Phase 1 Options)
1. **Warsha Integration:** Plug `sdk/ts` (`@maqam/proof`) + `proof-wasm` into `warsha.maqam.dev` (`/artifacts/new` and `/collabs` NDA flow).
2. **Live `$0` Deployment:** Deploy `proof-server` via `Dockerfile` to GCP Always Free (`e2-micro`).
3. **Phase 2 Enterprise Adapters:** CMS `SignedData` X.509 pinning for RFC 3161 (ITIDA/eIDAS), EVM/Besu `AnchorProvider`, FIPS 204 `ML-DSA-65`, C2PA provenance.

## Verify Command
`node ops/verify.mjs`
