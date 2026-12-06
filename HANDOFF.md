# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done — Phase 1 Complete (M0–M5)
- **M0 (`90390b2`):** Repo bootstrap, Mizan pack, `docs/SPEC.md`, `ops/verify.mjs`, Venture-Ready docs.
- **M1 (`21e23b8`, Slice 0 — `proof-core`):** Cargo workspace (`unsafe_code = "forbid"`, `clippy::pedantic`), `DualDigest`, `O(n)` RFC 6962 `MerkleTree`/`MerkleProof`, crypto-agile `Signer`/`Ed25519Signer` + `MlDsa65` slot, Phase 2/3 traits, LTV `ProofReceipt` v1.
- **M2 (`9072750`, Slice 1 — `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`):** Click-Wrap NDA, pure-Rust RFC 3161 DER TSA, OpenTimestamps `.ots` verifier, `mproof` CLI (`hash`, `stamp`, `verify`, `nda-sign`, `cert-html` AR/EN).
- **M3 (`5601636`, Slice 2 — `proof-server`, `Dockerfile`, Mizan Telemetry):** Multi-tenant Axum API, `SQLite` WAL `ProofStore` with composite `(tenant_id, ...)` PKs + rollback, `AdminAuth` `/metrics`, hourly Merkle batcher, HMAC-SHA256 webhooks with durable replay dedupe, `< 15 MB` distroless `Dockerfile`.
- **M4 (`f46cca4`, Slice 3 — `proof-wasm`, `sdk/ts`):** `wasm32-unknown-unknown` streaming hasher & offline verifier + zero-dep `@maqam/proof` TypeScript SDK.
- **M5 (Slice 4 — Benchmarks, Testing Squad & Offline Verifier):**
  - Published real release metrics in `docs/BENCHMARKS.md`: **178,123** dual hashes/s, **8.47 ms** 10k Merkle build, **46,789** receipts/s, **11.88 MB** live server RAM RSS, **3.13 MB** CLI, **5.40 MB** server, **200.9 KB** gzipped WASM.
  - Testing Squad 500-req concurrent 5-tenant load test + adversarial security suite (`load_and_security_tests.rs`).
  - Standalone offline AR/EN RTL/LTR White-Label Verifier (`verifier/index.html`, zero-CDN, `textContent`-only).
  - `node ops/verify.mjs` **8/8 PASS** (29 Rust tests + 3 SDK tests, 0 clippy warnings), `staff-reviewer` `APPROVED`.

## Next (Post-Phase 1 Options)
1. **Warsha Integration:** Plug `sdk/ts` (`@maqam/proof`) + `proof-wasm` into `warsha.maqam.dev` (`/artifacts/new` and `/collabs` NDA flow).
2. **Live `$0` Deployment:** Deploy `proof-server` via `Dockerfile` to GCP Always Free (`e2-micro`) with live OpenTimestamps + FreeTSA smoke verification.
3. **Phase 2 Enterprise Adapters:** Implement concrete ITIDA RFC 3161 HSM, EVM/Besu `AnchorProvider`, FIPS 204 `ML-DSA-65` signer, or C2PA media provenance.

## Verify Command
`node ops/verify.mjs`
