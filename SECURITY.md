# Security Policy — Maqam Proof (وثيقة)

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (Phase 1 `main`) | Yes |

## Reporting a Vulnerability

If you discover a cryptographic, authentication, tenant-isolation, or memory-safety vulnerability in **Maqam Proof**, please report it privately to **`security@maqam.dev`** (do not open a public GitHub issue for unpatched security bugs).

We aim to acknowledge reports within **48 hours** and provide a fix or mitigation plan within **7 days**.

## Security Architecture & Non-Negotiables

1. **Memory Safety:** `#![forbid(unsafe_code)]` is enforced across the entire Cargo workspace.
2. **Audited Primitives Only:** Zero custom cryptography. All primitives come from audited RustCrypto crates (`sha2`, `blake3`, `ed25519-dalek` with `zeroize` & `verify_strict` / `vk.is_weak()`, `cms`, `x509-cert`, `rsa`, `p256`, `hmac`, `subtle`).
3. **Zero-Knowledge & Zero-PII by Design:**
   - Raw artifacts never leave client devices (`mproof` CLI, `proof-wasm`, `@maqam/proof`).
   - Party identifiers in `proof-nda` are salted `SHA-256` hashes (`hash_party_id`).
   - API keys are stored as `SHA-256` hashes and verified with `subtle::ConstantTimeEq`.
   - HTTP responses use strictly allowlisted DTOs.
4. **RFC 6962 Second-Preimage Defense:** Leaf nodes are prefixed with `0x00` and interior nodes with `0x01`; proof geometry is strictly validated against canonical tree splits.
5. **RFC 3161 CMS `SignedData` + X.509 (`CAdES`) Hardening:**
   - `verify_cms_timestamp_resp` enforces `eContentType == id-ct-TSTInfo`, RFC 5652 `contentType` + `messageDigest` signed attributes, optional CAdES `signingCertificateV2` cert-hash pinning, and cryptographic verification (RSA PKCS#1 v1.5 SHA-256/384/512 and ECDSA `prime256v1` SHA-256) against a pinned trusted TSA X.509 certificate.
6. **Multi-Tenant Isolation & Webhook Security:**
   - Composite `(tenant_id, ...)` primary keys prevent cross-tenant Merkle root or `receipt_id` collisions and probing.
   - `GET /metrics` is isolated behind operator-only `AdminAuth`; `POST /v1/verify` is 100% stateless with zero DB lookups.
   - Webhooks use raw-body HMAC-SHA256, `ConstantTimeEq`, 300s timestamp tolerance, and durable `SQLite` `webhook_events` replay deduplication.
7. **Crypto-Agility:** Every signature carries an explicit `alg` tag (`ed25519` today; `ml-dsa-65` FIPS 204 slot reserved for Post-Quantum migration).

## Explicit Phase 1 Trust Boundaries

- `verify_timestamp_resp` (without a pinned certificate) validates DER structure, `PKIStatus`, and `MessageImprint` only; stateless verification labels such timestamps `"not certificate-checked"`. Production/legal deployments MUST call `verify_cms_timestamp_resp` / `verify_timestamp_token_with_cert` with a pinned TSA X.509 certificate.
- `proof-ots` verifies `.ots` operation chains and attestation tags offline; without comparing the commitment against an independent Bitcoin block header Merkle root, Bitcoin attestations are reported as `"Bitcoin attestation present, not checked"` (never `"confirmed in Bitcoin"`). Full independent block-header verification is scheduled for Phase 2.
- **NDA receipts (`verify_nda_receipt_json` / `NdaReceipt::verify_offline`) do NOT yet have issuer key pinning.** They verify self-contained signature integrity only and **MUST NOT** be presented as issued by Maqam until NDA key pinning is implemented.
