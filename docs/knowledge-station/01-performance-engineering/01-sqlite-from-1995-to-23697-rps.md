---
category: 01-performance-engineering
cross_refs:
  - ../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md
  - ../04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md
tags:
  - performance
  - sqlite-wal
  - group-commit
  - blake3
  - sha256
  - merkle-tree
  - ed25519
reproduce_cmd: "cargo run --release --example shark_tank -p proof-server && cargo run --release --example bench_suite -p maqam-proof-core"
---

# From 1,995 to 23,697 RPS on $0 SQLite WAL

High-throughput timestamping engines typically reach for managed Postgres clusters, Redis queues, and multi-gigabyte runtimes. Our design constraint for **Maqam Proof (وثيقة)** was the opposite: run the entire multi-tenant proof server on a **`$0/mo` GCP Always Free `e2-micro`** (`1 GB` RAM, constrained disk IOPS) while keeping idle memory below `16 MB` and maintaining strict crash durability.

By fixing how requests reach disk rather than replacing SQLite, disk-backed concurrent throughput jumped from **`1,995 RPS`** to **`23,697 RPS`** (**+11.88x**), with **`11.88 MB`** idle server RAM.

---

## 1. Disk-SQLite Concurrent Throughput: M5 vs M6 vs M9

**Workload (`crates/proof-server/examples/shark_tank.rs`):** 2,000 concurrent authenticated `POST /v1/stamps` requests across 20 isolated tenants hitting a disk-backed `SQLite` WAL database (`dual_triad` policy, Ed25519 signing, Mock TSA, SHA-256 constant-time bearer auth, and per-tenant rate limiting).

| Stage | Architecture Change | Throughput (RPS) | Wall Time (2,000 reqs) | Median Latency (`p50`) | Errors | Speedup vs M5 |
|---|---|---:|---:|---:|---:|---:|
| **M5 Baseline** | Default `rusqlite` WAL + per-request transaction | `1,995 RPS` | `1.00 s` | `5.58 ms` | `0` | `1.00x` |
| **M6 WAL Tuning** | WAL pragmas + `prepare_cached` on hot paths | `8,046 RPS` | `0.25 s` | `1.20 ms` | `0` | **+4.03x** |
| **M9 Group-Commit** | Zero-spin `StampWriteCoalescer` (`2 ms` window) | **`23,697 RPS`** | **`0.08 s`** | `35.56 ms` | **`0`** | **+11.88x** |

### Why M6 Alone Hit a Ceiling at 8,046 RPS
In M6, tuning SQLite WAL (`synchronous = NORMAL`, `temp_store = MEMORY`, `cache_size = -16000`, `mmap_size = 64MB`) and switching hot SQL queries to `prepare_cached` eliminated statement re-parsing and cut median latency by `78%` (`5.58 ms -> 1.20 ms`).

However, every `POST /v1/stamps` still opened and committed its own SQLite write transaction. On constrained cloud disks (`~150 IOPS`), serializing 2,000 independent commits forces disk sync amplification under burst load.

### How M9 (`StampWriteCoalescer`) Reached 23,697 RPS Without Spinning
`crates/proof-server/src/writer.rs` introduces `StampWriteCoalescer`:
1. **Bounded MPSC channel (`4096` slots):** Async Axum handlers enqueue `(tenant_id, receipt, oneshot_reply)` without blocking the Tokio runtime.
2. **Zero-spin draining:** A dedicated OS writer thread (`mproof-wal-writer`) blocks on `blocking_recv()` until the first item arrives (`0%` idle CPU), drains already-queued items via `try_recv()`, and if the batch is under `max_batch` (`256`), sleeps once for `2 ms` (`commit_window`) before a final `try_recv()` drain.
3. **Single durable transaction + per-item outcome isolation:** `ProofStore::insert_stamps_batch` writes all coalesced stamps inside one `BEGIN IMMEDIATE ... COMMIT` transaction. Callers receive `Ok(())` ONLY after `tx.commit()` succeeds, preserving crash durability and isolating duplicate `409` conflicts per item without rolling back valid peers.

---

## 2. Cryptographic & Merkle Engine Throughput (`proof-core`)

Reproducing via `cargo run --release --example bench_suite -p maqam-proof-core` (Windows 11 x64, 6 physical / 12 logical cores, `rustc 1.100.1`):

| Operation | Single-Thread (1T) | Multi-Core (12T) | Notes |
|---|---:|---:|---|
| Dual Digest (`SHA-256 + BLAKE3`, 1 KiB) | `180,875 ops/sec` | **`1,020,365 ops/sec`** | Exceeds 1M dual hashes/sec |
| Dual Digest Streaming (1 MiB chunks) | - | **`1,235 MB/s` (`1.235 GB/s`)** | Zero-alloc pure Rust |
| RFC 6962 Merkle Tree Build (10,000 leaves) | **`8.63 ms`** | - | `0x00`/`0x01` domain separation |
| RFC 6962 Proof Generate + Offline Verify (10,000 leaves) | **`19.83 us`** | - | Sub-20 microsecond audit proof |
| LTV `ProofReceipt` v1 Offline Verify (Sequential) | `19,394 verifies/sec` | - | Strict Ed25519 verification |
| LTV `ProofReceipt` v1 Offline Verify (`verify_batch` + `vk.is_weak()`) | `36,209 verifies/sec` (`+1.87x`) | **`190,138 verifies/sec`** | Bos-Coster multi-scalar + weak-key guard |

Note the security-performance pairing in `verify_batch`: batch Ed25519 verification boosts 1T throughput `+1.87x` (`19,394 -> 36,209/s`) and scales to `190,138/s` across 12 threads, while an explicit `vk.is_weak()` check (`crates/proof-core/src/receipt.rs`) prevents small-subgroup key forgery (covered further in [Adversarial Review & Local Red-Teaming](../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md)).

---

## 3. Binary & Memory Footprint for `$0` Hosting

| Artifact | Measured Size / RAM | Deployment Fit |
|---|---|---|
| `mproof` CLI binary | **`3.13 MB`** | Single static Rust binary (`hash`, `stamp`, `verify`, `nda-sign`, `cert-html`) |
| `proof-server` binary | **`5.40 MB`** | Axum + Tokio + Group-Commit SQLite WAL |
| `proof-server` live idle RAM | **`11.88 MB`** | Fits comfortably inside `1 GB` GCP Always Free `e2-micro` |

---

## Cross-Links

- Methodology behind `StampWriteCoalescer`: [Root-Cause Engineering in Boring Foundations](../04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md)
- Weak-key guards and batch durability audits: [Adversarial Review & Local RTX 2060 Red-Teaming](../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md)
- How `proof-core` keeps these native speeds while shrinking WASM: [Dissecting proof_wasm.wasm from 200.9 KB to 93.6 KB Gzip](../03-wasm-and-zero-knowledge/01-dissecting-wasm-from-201kb-to-93kb.md)
