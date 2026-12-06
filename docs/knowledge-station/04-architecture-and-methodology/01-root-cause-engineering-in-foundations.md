---
category: 04-architecture-and-methodology
cross_refs:
  - ../01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md
  - ../03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md
  - ../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md
tags:
  - methodology
  - root-cause-engineering
  - queueing-theory
  - binary-analysis
  - adversarial-review
reproduce_cmd: "node ops/verify.mjs"
---

# Root-Cause Engineering in Boring Foundations

Most 10x breakthroughs do not come from exotic algorithms or expensive cloud clusters. They hide inside boring, unexamined foundations: how a database transaction is serialized onto disk, which transitive dependency sneaks into a WebAssembly feature flag, and what happens when a cryptographic verifier inspects a multi-signer token it did not expect.

While building **Maqam Proof (وثيقة)**, we enforced a strict engineering loop across every subsystem: **measure first, dissect the bottleneck at the byte or syscall level, apply the smallest structural fix, and try to break it with an adversarial reviewer.**

---

## 1. The Four Rules of Root-Cause Engineering

### Rule 1: Dissect Binary Bytes Before Tuning Compiler Flags
When `proof_wasm.wasm` compiled to `748.8 KB raw` (`200.9 KB gzip`), adding `[profile.wasm-release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`) only brought it down to `623.9 KB raw` (`171.5 KB gzip`). Compiler flags could not reach `< 120 KB` gzipped because the compiler was faithfully optimizing code we never should have compiled.

Parsing the WASM binary sections and running `cargo tree` exposed the real culprit: `proof-wasm` inherited `ed25519-dalek`'s `rand_core` + `batch` features (`keccak`, `merlin`, `getrandom/js`, `js-sys`), inflating `Export` (`87.2 KB`) and `Custom` (`200.0 KB`) with `wasm-bindgen` descriptors. A 4-line Cargo feature split cut the artifact to **`250.7 KB raw / 93.6 KB gzip`** (`-66.5% raw / -53.4% gzipped`) without even running `wasm-opt`.

-> Deep dive: [Dissecting proof_wasm.wasm from 200.9 KB to 93.6 KB Gzip](../03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md)

### Rule 2: Model Queueing Physics Instead of Buying Bigger Disks
Our target `$0/mo` host (GCP Always Free `e2-micro`, `1 GB` RAM, `~150 IOPS` persistent disk) cannot afford one `fsync` per HTTP request. Under `M5`, 2,000 concurrent stamps across 20 tenants on disk SQLite WAL ran at `1,995 RPS` (`1.00 s`, `p50 5.58 ms`).

Tuning WAL pragmas + `prepare_cached` lifted throughput to `8,046 RPS` (`+4.03x`), yet per-request transaction commits still scaled linearly with concurrency. By modeling the writer as a single bounded Group-Commit queue (`StampWriteCoalescer`, `2 ms` window, `0%` CPU spin), 256 concurrent stamps coalesce into a single `BEGIN IMMEDIATE ... COMMIT` transaction. Result: **`23,697 RPS`** (`0.08 s`, `0` errors, **`+11.88x`** over baseline) while keeping live `proof-server` idle RAM at **`11.88 MB`**.

-> Deep dive: [From 1,995 to 23,697 RPS on $0 SQLite WAL](../01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md)

### Rule 3: Separate Author Context from Reviewer Context
Builders develop blind spots for the invariants they just wrote. Every slice in Maqam Proof passed through a fresh read-only `staff-reviewer` gate before merge, catching **11 real security and correctness issues** (from `/metrics` missing `AdminAuth` to CMS `id-ct-TSTInfo` cross-protocol confusion and `vk.is_weak()` in batch verification).

We then added a second, `$0`-cost adversarial pass using a local uncensored model (`huihui_ai/qwen3-abliterated:4b` on a `6 GB` RTX 2060 at `41.4 tok/s`), which surfaced an additional edge case in `crates/proof-tsa/src/cms_verify.rs` (only inspecting the first `SignerInfo` in multi-signer CMS tokens).

-> Deep dive: [Adversarial Review & Local RTX 2060 Red-Teaming](../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md)

### Rule 4: Zero-Trust Measurement (`ops/verify.mjs`)
Every claim must survive deterministic verification:
- `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` (`#![forbid(unsafe_code)]`, `clippy::pedantic`)
- `cargo test --workspace` (unit, concurrent stress, SQLite tampering, CMS/X.509, and CLI E2E)
- `wasm32-unknown-unknown` build verification
- Zero-dependency TypeScript SDK tests (`node --test`) and standalone offline verifier checks (`verifier/index.html`)

---

## Summary Table: Foundation Fixes vs Outcome

| Foundation Layer | Root Cause Identified | Structural Fix | Measured Result |
|---|---|---|---|
| Storage & I/O | Per-request SQLite WAL transaction contention | WAL pragmas + `prepare_cached` + zero-spin `StampWriteCoalescer` | `1,995 -> 8,046 -> 23,697 RPS` (**+11.88x**) |
| WASM Toolchain | Transitive `rand_core`/`batch`/`js-sys` descriptors | `default-features = false` feature split on `proof-core` | `748.8 -> 250.7 KB` raw (`200.9 -> 93.6 KB` gzip) |
| Cryptographic Core | Sequential Ed25519 verification + weak key exposure | `verify_batch` + `vk.is_weak()` + `12T` Rayon/parallel bench | **`190,138 verifies/sec`** (`12T`) / **`1,020,365`** dual hashes/s |
| Security Gate | Author confirmation bias on protocol edge cases | Fresh `staff-reviewer` + local `qwen3-abliterated:4b` red-team | **11** catches fixed + multi-signer `cms_verify.rs` gap found |
