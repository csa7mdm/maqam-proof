---
category: index
cross_refs:
  - 01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md
  - 02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md
  - 03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md
  - 04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md
tags:
  - knowledge-station
  - maqam-proof
  - rust
  - wasm
  - sqlite
  - cryptography
  - red-teaming
reproduce_cmd: "node ops/verify.mjs"
---

# Maqam Knowledge Sharing Station

Builder-grade engineering notes from building **Maqam Proof (وثيقة / Watheeqa)**: a white-label, zero-knowledge proof-of-creation, RFC 3161 / OpenTimestamps cryptographic timestamping, and legal evidence engine in Rust and WebAssembly.

Every number in this station is empirically measured on real hardware (`rustc 1.100.1`, Windows 11 x64, 6 physical / 12 logical cores, plus local RTX 2060 red-team runs) and reproducible from the repository.

---

## Directory by Category

| Category | Article | Core Metric / Outcome |
|---|---|---|
| `01-performance-engineering` | [From 1,995 to 23,697 RPS on $0 SQLite WAL](01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md) | **+11.88x** disk RPS (`23,697 RPS`, `0.08 s`), `11.88 MB` idle RAM, `1.02M` dual hashes/s, `190k` batch verifies/s |
| `02-cryptography-and-security` | [Adversarial Review & Local RTX 2060 Red-Teaming](02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md) | **11** `staff-reviewer` security catches + **`41.4 tok/s`** local `qwen3-abliterated:4b` catch in `cms_verify.rs` |
| `03-wasm-and-zero-knowledge` | [Dissecting proof_wasm.wasm from 200.9 KB to 93.6 KB Gzip](03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md) | **-66.5% raw / -53.4% gzip** (`250.7 KB` raw / `93.6 KB` gzip) via 4-line Cargo feature split without `wasm-opt` |
| `04-architecture-and-methodology` | [Root-Cause Engineering in Boring Foundations](04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md) | Binary section parsing, M/D/1 queueing math, fresh-context review, and zero-trust measurement |

---

## Cross-Reference Matrix

| Source Article | Connects To | Shared Principle / Artifact | Tags |
|---|---|---|---|
| [04: Root-Cause Engineering](04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md) | [01: SQLite 23,697 RPS](01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md) | Queueing math (`StampWriteCoalescer`) replaces per-request `fsync` serialization | `methodology`, `queueing`, `sqlite` |
| [04: Root-Cause Engineering](04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md) | [03: WASM 200.9 -> 93.6 KB](03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md) | Section byte-accounting beats blind compiler flag tuning | `methodology`, `wasm`, `cargo` |
| [04: Root-Cause Engineering](04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md) | [02: Adversarial & Local Red-Team](02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md) | Fresh-context review + `$0` local model triage catch protocol blind spots | `methodology`, `security`, `red-team` |
| [01: SQLite 23,697 RPS](01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md) | [02: Adversarial & Local Red-Team](02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md) | Zero-spin `StampWriteCoalescer` durability + `vk.is_weak()` in `verify_batch` | `performance`, `ed25519`, `durability` |
| [03: WASM 200.9 -> 93.6 KB](03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md) | [01: SQLite 23,697 RPS](01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md) | Feature-splitting `proof-core` preserves `1.02M` hashes/s and `190k` verifies/s natively | `wasm`, `feature-flags`, `throughput` |
| [03: WASM 200.9 -> 93.6 KB](03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md) | [02: Adversarial & Local Red-Team](02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md) | Stripping `getrandom/js` removes ambient entropy surfaces from pure-verify WASM | `wasm`, `zero-knowledge`, `attack-surface` |

---

## Companion Repository Assets

- **Verified Benchmarks Ledger:** [docs/BENCHMARKS.md](../BENCHMARKS.md) (full single-thread, 12-thread, disk SQLite, and binary footprint tables)
- **Phase 1 Campaign Pack (Drafted):** [docs/social/CAMPAIGN-PACK-PHASE1.md](../social/CAMPAIGN-PACK-PHASE1.md) (Collision-Guard verified channel drafts)
- **Zero-CDN Offline Browser Verifier:** [verifier/index.html](../../verifier/index.html) (Dual `SHA-256 + BLAKE3` client-side verification, AR/EN RTL/LTR)
