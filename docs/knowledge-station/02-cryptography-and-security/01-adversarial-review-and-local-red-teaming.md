---
category: 02-cryptography-and-security
cross_refs:
  - ../04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md
  - ../01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md
  - ../03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md
tags:
  - security
  - cryptography
  - cms-x509
  - cades
  - red-teaming
  - ollama
  - adversarial-review
reproduce_cmd: "node ops/verify.mjs"
---

# Adversarial Review & Local RTX 2060 Red-Teaming

Cryptographic code rarely fails on the happy path. It fails on malformed DER tags, cross-protocol CMS payloads, weak curve points, multi-tenant primary key collisions, and replayable webhooks.

Instead of relying solely on self-review, we gated every slice of **Maqam Proof (وثيقة)** behind two independent adversarial layers: a **fresh-context `staff-reviewer`** (catching **11 real security and correctness issues** prior to merge) and a **`$0` local GPU red-team run** on an RTX 2060 (`6 GB` VRAM).

---

## 1. The 11 Real Catches from Fresh-Context `staff-reviewer`

| # | Area | Catch & Risk | Verified Fix |
|---|---|---|---|
| 1 | Server Telemetry | `GET /metrics` lacked operator isolation | Gated behind `AdminAuth` (`401` on missing/non-admin bearer token) |
| 2 | Multi-Tenant SQLite | Single-column PKs risked cross-tenant ID collisions | Enforced composite `(tenant_id, ...)` PKs + cross-tenant `404` isolation |
| 3 | Webhook Replay | In-memory webhook dedupe lost state across restarts | Added durable `webhook_events` replay deduplication table in SQLite |
| 4 | CMS Cross-Protocol | Missing `eContentType` / `contentType` checks allowed CMS confusion | Enforced `id-ct-TSTInfo` + RFC 5652 `contentType` + `messageDigest` signed attrs |
| 5 | CAdES Pinning | Missing explicit cert-binding verification in CMS tokens | Validated CAdES `signingCertificateV2` cert-hash pinning + test coverage |
| 6 | ECDSA Curve OID | P-256 verification needed strict curve OID validation | Enforced `OID_PRIME256V1` (`1.2.840.10045.3.1.7`) on SPKI parameters |
| 7 | Ed25519 Batch Verify | `ed25519_dalek::verify_batch` without weak-key rejection | Added explicit `vk.is_weak()` guard inside `verify_receipts_batch` |
| 8 | SQLite Coalescer | Polling or unisolated errors in batch write coalescing | Built zero-spin `StampWriteCoalescer` with `BEGIN IMMEDIATE` + per-item outcome isolation |
| 9 | NDA Validation | `post_nda_sign` checked `artifact_digest` too late in flow | Added pre-slice `artifact_digest` validation before persistence |
| 10 | Batch Integrity | Unchained Merkle batches could hide silent history truncation | Added append-only `prev_batch_root` chain (`0002_batch_chain.sql`) + negative tamper test |
| 11 | AR Localization | Hardcoded English `"None"` leaked into Arabic HTML certificates | Localized AR empty-state to `"لا يوجد"` with XSS-escaped regression test |

---

## 2. Local `$0` Red-Team Test on RTX 2060 (`qwen3-abliterated:4b`)

To test whether a lightweight local model can find real cryptographic bugs with **zero cloud API spend**, we ran an adversarial audit directly against `crates/proof-tsa/src/cms_verify.rs` using local Ollama on an RTX 2060 (`6 GB` VRAM, `3.35 GB` free):

- **Model:** `huihui_ai/qwen3-abliterated:4b` (`2.5 GB` footprint)
- **Measured Throughput:** **`41.4 tok/s`**
- **Token Accounting:** `5,446` prompt tokens, `3,423` eval tokens, **`100.28 s`** total wall time
- **VRAM Hygiene:** Executed with `keep_alive: 0` so VRAM was released immediately upon completion

### Real Edge Case Caught in `cms_verify.rs`
The local red-team model inspected lines 110-113 of `crates/proof-tsa/src/cms_verify.rs`:

```rust
let signer_info = signed_data.signer_infos.0.iter().next().ok_or_else(|| {
    ProofError::InvalidSignature("CMS SignedData has no SignerInfo".to_owned())
})?;
```

**Finding:** `cms_verify.rs` iterated only the **first** `SignerInfo` (`.iter().next()`) rather than scanning all `SignerInfo` entries in a multi-signer RFC 3161 CMS `SignedData` token to locate the signer matching the pinned TSA X.509 certificate. If an upstream TSA or gateway attaches an auxiliary or cross-signed `SignerInfo` first, verification rejects a valid timestamp token unnecessarily.

---

## 3. Why Dual-Layer Review Works

1. **Automated Deterministic Gates (`ops/verify.mjs`):** Catch regressions, `unsafe` code (`#![forbid(unsafe_code)]`), clippy pedantic warnings, and malformed DER/JSON fuzz cases on every run.
2. **Fresh-Context & Local Red-Team Passes:** Catch protocol-level assumptions (like `.iter().next()` on `SignerInfo` or `vk.is_weak()` in batch mode) that pass unit tests written by the same author.

---

## Cross-Links

- Overall engineering loop: [Root-Cause Engineering in Boring Foundations](../04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md)
- How `vk.is_weak()` pairs with `190,138 verifies/sec`: [From 1,995 to 23,697 RPS on $0 SQLite WAL](../01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md)
- Reducing WASM FFI attack surface: [Dissecting proof_wasm.wasm from 200.9 KB to 93.6 KB Gzip](../03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md)
