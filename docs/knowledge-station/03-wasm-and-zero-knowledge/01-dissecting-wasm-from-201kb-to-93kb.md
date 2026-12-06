---
category: 03-wasm-and-zero-knowledge
cross_refs:
  - ../01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md
  - ../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md
  - ../04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md
tags:
  - wasm
  - wasm-bindgen
  - zero-knowledge
  - cargo-features
  - bundle-size
reproduce_cmd: "cargo build --profile wasm-release -p proof-wasm --target wasm32-unknown-unknown"
---

# Dissecting proof_wasm.wasm from 200.9 KB to 93.6 KB Gzip

Maqam Proof hashes files locally inside the browser so raw source code, scripts, and media never touch our servers. That zero-knowledge guarantee only works in practice if `proof_wasm.wasm` loads fast on low-bandwidth connections (target: `< 120 KB` gzipped).

Compiler flags got us partway there, then stalled. Parsing the actual WASM binary sections revealed why: a single default feature chain in `proof-core` was pulling `keccak`, `merlin`, `getrandom/js`, and `js-sys` into the browser verifier. Fixing it with a **4-line Cargo feature split** cut the WASM binary by **-66.5% raw / -53.4% gzipped** without even running `wasm-opt`.

---

## 1. The Size Reduction Progression

| Stage | Configuration | Raw Size | Gzipped Size | Delta vs M5 |
|---|---|---:|---:|---|
| **M5 Baseline** | Standard `--release` (`lto = "thin"`, `strip = true`) | `748.8 KB` | `200.9 KB` | Baseline |
| **M6 Profile Tuning** | `[profile.wasm-release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`) | `623.9 KB` | `171.5 KB` | `-16.7%` raw / `-14.6%` gzip |
| **M10 Feature Split** | `default-features = false` on workspace `proof-core` | **`250.7 KB`** | **`93.6 KB`** | **`-66.5%` raw / `-53.4%` gzip** |

At M6 (`623.9 KB raw / 171.5 KB gzip`), section inspection showed `Code 79.1 KB`, `Data 20.2 KB`, `Export 25.4 KB`, `Custom 43.6 KB` inside the compressed/post-profile breakdown, while raw section parsing across the unstripped dependency tree revealed `Export` at `87.2 KB`, `Custom` at `200.0 KB`, and `Code` at `299.3 KB`.

---

## 2. Root Cause: Section Parser + `cargo tree`

Why were `Export` (`87.2 KB`) and `Custom` (`200.0 KB`) larger than a pure SHA-256 + BLAKE3 + Ed25519 verifier should ever be?

1. **Binary Section Parser:** `Custom` and `Export` were saturated with `wasm-bindgen` glue descriptors (`__wbindgen_describe_*`) and JS FFI shims.
2. **`cargo tree` Trace:** `proof-wasm` depended on `proof-core` with default features enabled. `proof-core` pulled in `ed25519-dalek` with `rand_core` + `batch`, which in turn dragged in:
   - `rand_core` -> `getrandom` (with `js` feature) -> `js-sys` + `wasm-bindgen` bindings for browser CSPRNG calls
   - `batch` -> `merlin` -> `keccak` (Bos-Coster transcript hashing used only for multi-signature batch verification)

The browser WASM module only hashes user files (`SHA-256 + BLAKE3`) and verifies single `ProofReceipt` / `NdaReceipt` payloads. It never generates keys (`signing`) and never runs multi-thousand-receipt server batches (`batch`). Yet it was paying the full FFI and code-size tax for both.

---

## 3. The 4-Line Cargo Feature Split (M10 Fix)

We split `signing` and `batch` into opt-in features on `crates/proof-core/Cargo.toml` (kept in `default = ["signing", "batch"]` for native CLI/server crates) and disabled default features at the workspace dependency declaration in `Cargo.toml`:

```toml
# Cargo.toml
proof-core = { path = "crates/proof-core", default-features = false }

# crates/proof-core/Cargo.toml
[features]
default = ["signing", "batch"]
signing = ["dep:rand_core", "ed25519-dalek/rand_core"]
batch = ["ed25519-dalek/batch"]
```

### Section-by-Section Impact (Without `wasm-opt`)

| WASM Section / Metric | Before M10 Feature Split | After M10 Feature Split | Reduction |
|---|---:|---:|---:|
| `Export` section | `87.2 KB` | **`4.8 KB`** | **`-94.5%`** |
| `Custom` section | `200.0 KB` | **`10.1 KB`** | **`-95.0%`** |
| `Code` section | `299.3 KB` | **`200.9 KB`** | **`-32.9%`** |
| Total Raw Binary | `748.8 KB` (M5) | **`250.7 KB`** (`90.9 KB` stripped) | **`-66.5%`** |
| Total Gzipped Transfer | `200.9 KB` (M5) | **`93.6 KB`** | **`-53.4%`** |

Zero security trade-offs, zero loss of native `1.02M` dual hashes/sec or `190k` batch verifies/sec on the server, and **removal of `getrandom`/`js-sys`** also eliminates unnecessary ambient JS-interop surface inside the zero-knowledge browser sandbox.

---

## Cross-Links

- Byte-accounting methodology: [Root-Cause Engineering in Boring Foundations](../04-architecture-and-methodology/01-root-cause-engineering-in-foundations.md)
- Native server & CLI throughput preserved by `default = ["signing", "batch"]`: [From 1,995 to 23,697 RPS on $0 SQLite WAL](../01-performance-engineering/01-sqlite-from-1995-to-23697-rps.md)
- Security & verification guarantees: [Adversarial Review & Local RTX 2060 Red-Teaming](../02-cryptography-and-security/01-adversarial-review-and-local-red-teaming.md)
