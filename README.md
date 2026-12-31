# Maqam Proof (وثيقة)

**Show that a file existed by a given time, without uploading it.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-0f766e.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25781661.svg)](https://doi.org/10.5281/zenodo.25781661)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](Cargo.toml)
[![Unsafe Code](https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg)](Cargo.toml)
[![WASM](https://img.shields.io/badge/WASM-wasm32--unknown--unknown-654ff0.svg)](crates/proof-wasm)
[![Verify Harness](https://img.shields.io/badge/ops%2Fverify.mjs-8%2F8%20PASS-brightgreen.svg)](ops/verify.mjs)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/csa7mdm/maqam-proof/badge)](https://scorecard.dev/viewer/?uri=github.com/csa7mdm/maqam-proof)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18985/badge)](https://www.bestpractices.dev/projects/18985)
[![GitHub stars](https://img.shields.io/github/stars/csa7mdm/maqam-proof.svg)](https://github.com/csa7mdm/maqam-proof/stargazers)

**Maqam Proof (وثيقة)** is a zero-upload, white-label **timestamping and content-existence engine** written in **Rust + WebAssembly**. It produces self-contained `.mproof.json` receipts and printable bilingual **AR/EN** certificates that can be checked **offline**, even if our servers disappear.

**What a receipt shows:** this exact content existed by a given time. It does **not** show who created it or who owns it, and it is not legal advice.

Built by **[Maqam Lab](https://maqam.dev)** · Runs on a `$0/mo` server. Reads the **RFC 3161** format that accredited authorities use, but is **not certified** by ITIDA or under eIDAS.

> **Evaluating offline timestamp receipts?** If the zero-upload WASM verifier or benchmarks proved useful, a [GitHub star](https://github.com/csa7mdm/maqam-proof/stargazers) helps others find it (and [open an issue](https://github.com/csa7mdm/maqam-proof/issues/new) for any compliance or TSA edge case).

---

## How It Works (in 5 Seconds)

```mermaid
flowchart LR
    A["Your Device<br/>(Code, Script, Design, Film)"] -->|"1. Local Zero-Upload Hash<br/>SHA-256 + BLAKE3 (CLI / WASM)"| B["32-Byte Digest Only<br/>(Raw File NEVER Leaves)"]
    B -->|"2. Cryptographic Evidence Triad"| C["Maqam Proof Engine<br/>• Ed25519 (ML-DSA-65 Ready)<br/>• RFC 6962 Merkle Tree<br/>• OpenTimestamps calendars<br/>• RFC 3161 CMS/X.509 TSA"]
    C -->|"3. Self-Contained Bundle"| D[".mproof.json + AR/EN Certificate<br/>Verifiable Offline"]
```

- **Zero-Upload Privacy:** Raw files, source code, screenplays, and personal emails **never** touch the server. Only cryptographic digests and salted hashes are stamped.
- **3-Layer Cryptographic Triad:** Local Dual Digest (`SHA-256 + BLAKE3`) + hourly Merkle root submitted to `OpenTimestamps` calendars + optional `RFC 3161` timestamp token. Receipts report their state plainly: a calendar entry is `calendar pending`, a Bitcoin attestation is `present, not checked`, and a token is `not certificate-checked` unless you verify it against a pinned certificate.
- **Pinned Issuer Keys (0.1.1):** `intact` means the contents did not change. `issued_by_maqam` means it was signed by a pinned Maqam key. White-label customers pass their own trusted keys.
- **Click-Wrap Mutual NDA:** Cryptographically binds `(creator_hash, viewer_hash, artifact_digest, nda_hash, timestamp)` before sharing confidential work. NDA receipts do not have issuer key pinning yet, so do not treat them as issued by Maqam.
- **Offline Check:** Drop any `.mproof.json` + original file into [`verifier/index.html`](verifier/index.html) to verify `SHA-256`, `BLAKE3`, RFC 6962 Merkle inclusion, and `Ed25519` locally in any browser — **zero servers, zero CDNs**.

---

## Measured Performance (`--release`, Verified & Reproducible)

Full hardware & methodology in **[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)**. Every number below is reproducible with one command.

| Metric | `$0/mo` GCP `e2-micro` | Local Dev (12T) | **GCP `c3-highcpu-22` (22 vCPU AVX-512)** | Reproduce |
|---|---:|---:|---:|---|
| Dual Digest (`SHA-256 + BLAKE3`, 1 KiB) | **126,049 ops/s** | **1,020,365 ops/s** | **7,806,696 ops/s (7.81M/s)** | `cargo run --release --example bench_suite -p maqam-proof-core` |
| Dual Digest Streaming (1 MiB) | **148 MB/s** | **1,256 MB/s** | **14,382 MB/s (14.38 GB/s)** | `cargo run --release --example bench_suite -p maqam-proof-core` |
| RFC 6962 Merkle Tree (10,000 leaves) | **13.82 ms** (`26.68 µs`) | **8.49 ms** (`18.12 µs`) | **2.60 ms** (`10.43 µs` prove+verify) | `cargo run --release --example bench_suite -p maqam-proof-core` |
| Offline LTV Verification (`verify_batch`) | **30,518 /sec** | **195,267 /sec** | **344,071 verifies/sec** | `cargo run --release --example bench_suite -p maqam-proof-core` |
| Disk `SQLite` WAL (`POST /v1/stamps`, 20 tenants) | **6,916 RPS** (`0` err, 46× IOPS) | **23,697 RPS** (`0.08 s`) | **55,944 RPS** (`0.04 s`, `0` errors) | `cargo run --release --example shark_tank -p proof-server` |
| Binaries & Idle RAM (`mproof` / `server` / `WASM`) | **5.9 MB** Linux ELF | **11.88 MB** idle RAM | **3.13 MB** / **5.40 MB** / **92.4 KB** gzip (`wasm-opt -Oz`) | `cargo build --release --bins` & `--profile wasm-release` |

---

## Quickstart (30 Seconds)

### 1. CLI (`mproof`) — Stamp, Verify & Print AR/EN Certificate
```bash
# Compute local dual digest
cargo run --release --bin mproof -- hash ./my-script.txt

# Stamp with RFC 6962 Merkle proof + Mock TSA + Mock OTS
cargo run --release --bin mproof -- stamp ./my-script.txt -o proof.mproof.json --tsa mock --ots mock

# Verify completely offline against original file
cargo run --release --bin mproof -- verify proof.mproof.json --file ./my-script.txt

# Generate standalone printable bilingual Arabic/English certificate
cargo run --release --bin mproof -- cert-html proof.mproof.json -o cert.html --lang bilingual
```

### 2. TypeScript SDK ([`maqam-proof`](https://www.npmjs.com/package/maqam-proof))
```ts
import { createMaqamProof } from 'maqam-proof';

// Keep apiKey on your server. `wasm` comes from crates/proof-wasm; or pass your own `hasher` (see sdk/ts/README.md).
const proof = createMaqamProof({ baseUrl: 'https://your-proof-server.example', apiKey, wasm });
const { receipt } = await proof.stampFile(file);          // Hashes locally; raw file NEVER uploaded
const verdict = await proof.verifyReceipt(receipt, file); // { valid, intact, issued_by_maqam, ... }
```

### 3. Verify Everything Locally (8/8 Deterministic Checks)
```bash
node ops/verify.mjs
```

---

## Workspace Architecture

```text
maqam-proof/
├── crates/
│   ├── proof-core/    # DualDigest (SHA-256+BLAKE3), RFC 6962 MerkleTree, Ed25519 + ML-DSA-65 slot, verify_batch, LTV Receipt v1
│   ├── proof-nda/     # Click-Wrap Mutual NDA canonicalization & zero-PII salted bilateral receipts
│   ├── proof-tsa/     # Pure-Rust RFC 3161 DER + full CMS SignedData / X.509 (CAdES) RSA & ECDSA P-256 verification
│   ├── proof-ots/     # OpenTimestamps ($0 Bitcoin) calendar client & offline .ots commitment verifier
│   ├── proof-cli/     # `mproof` CLI + bilingual AR/EN RTL/LTR printable HTML evidence certificates
│   ├── proof-server/  # Multi-tenant Axum API, Group-Commit SQLite WAL, tamper-evident batch chain, HMAC webhooks, /metrics
│   └── proof-wasm/    # Thin wasm-bindgen streaming hasher & offline verifier (wasm32-unknown-unknown)
├── sdk/ts/            # Zero-dependency `maqam-proof` TypeScript/ESM SDK
├── verifier/          # Standalone offline AR/EN browser verifier (Dual SHA-256 + BLAKE3, zero CDN, zero innerHTML)
├── Dockerfile         # Multi-stage distroless container (< 15 MB)
└── docs/              # SPEC.md, BENCHMARKS.md, ONE-PAGER.md, build-log.md, wiki/
```

---

## Open-Source Core & Enterprise Licensing

| Tier | License | Included |
|---|---|---|
| **Community & Open-Core** | **Apache-2.0** (OSI-approved, includes patent grant) | Entire Phase 1 engine (`proof-core`, `proof-nda`, `proof-tsa`, `proof-ots`, `proof-cli`, `proof-server`, `proof-wasm`, `maqam-proof`, `verifier/index.html`, `Dockerfile`) |
| **Enterprise & Regulated** | Commercial SLA by [Maqam Lab](https://maqam.dev) | PKCS#11 HSM connectors for accredited ITIDA / eIDAS authorities (planned), EVM/Besu on-chain anchoring, FIPS 204 ML-DSA-65 hybrid migration, air-gapped bank deployment & audit support |

---

## Documentation & Security

- **[Technical Specification (`docs/SPEC.md`)](docs/SPEC.md)**
- **[Full Benchmarks & Testing Squad Report (`docs/BENCHMARKS.md`)](docs/BENCHMARKS.md)**
- **[Executive One-Pager (`docs/ONE-PAGER.md`)](docs/ONE-PAGER.md)**
- **[Security Policy & Cryptographic Threat Model (`SECURITY.md`)](SECURITY.md)**
- **[Milestone Build Log (`docs/build-log.md`)](docs/build-log.md)**

---

## Maqam & Mizan Open-Source Ecosystem

Part of the zero-bloat, production-hardened AI infrastructure suite built by [Ahmed Mustafa (`csa7mdm`)](https://github.com/csa7mdm):

| Project | Role | Measured Proof |
|---|---|---|
| [**a2a-gateway**](https://github.com/csa7mdm/a2a-gateway) | Rust A2A v1.0 + MCP 2.0 edge gateway | `973.6 RPS` in `13.5 MB` RAM · OpenSSF Scorecard |
| [**langextract-core**](https://github.com/csa7mdm/langextract-core) | Zero-unsafe Rust/PyO3 drop-in for `google/langextract` | `153.8x` faster (`15.35s -> 99.8ms`) · `360 KB` |
| [**maqam-proof**](https://github.com/csa7mdm/maqam-proof) | Zero-upload RFC 3161 / OTS receipt engine | `55,944 RPS` SQLite WAL · `92.4 KB` WASM |
| [**mizan (`mizan-os`)**](https://github.com/csa7mdm/mizan) | Local-first 5-agent control plane & SQLite FTS5 MCP hub | `94%` prefix token cut · `1,142` npm/wk |
| [**maqam-pulse**](https://github.com/csa7mdm/maqam-pulse) | Pure-Rust zero-dep Windows monitor + Cloudflare MCP hub | `565 KB` binary (`0` crates) |
| [**DotNetDevMCP**](https://github.com/csa7mdm/DotNetDevMCP) | Roslyn compiler-level MCP server for .NET solutions | `1,564` NuGet downloads · `.NET 10` |
| [**Safy**](https://claude.ai/directory/connectors/safy) | Official Claude Connector + RTL budgeting PWA | `#16 / 3,055` Finance MCPs on Serverdex |

<!-- maqam-suite:start -->
---

## Part of the Maqam Local-First Suite

> If **`maqam-proof`** saved you time, tokens, or debugging hours, a **Star** helps other engineers discover it.

| Tool | What It Solves | Quickstart |
| :--- | :--- | :--- |
| [mizan](https://github.com/csa7mdm/mizan) | 94% fewer prefix tokens across 5 AI coding agents (Node 24 + SQLite FTS5 MCP) | `npx mizan-os` |
| [a2a-gateway](https://github.com/csa7mdm/a2a-gateway) | 973.6 RPS in 13.5 MB RAM Rust A2A v1.0 + MCP 2.0 edge gateway | `cargo install a2a-gateway` |
| [DotNetDevMCP](https://github.com/csa7mdm/DotNetDevMCP) | 38 Roslyn compiler-backed .NET 10 tools (v0.6.0, Official MCP Registry) | `dotnet tool install -g DotNetDevMCP` |
| [langextract-core](https://github.com/csa7mdm/langextract-core) | 153x faster zero-unsafe Rust source grounding (Arabic + CJK) | `pip install langextract-core` |
| [maqam-proof](https://github.com/csa7mdm/maqam-proof) *(this repo)* | Zero-upload timestamp receipts, checked offline (Rust + WASM + RFC 3161) | [maqam.dev](https://maqam.dev) |
| [maqam-pulse](https://github.com/csa7mdm/maqam-pulse) | 801 KB pure-Rust zero-crate Win11 calm monitor & WASAPI spectrum | [Releases](https://github.com/csa7mdm/maqam-pulse/releases) |
| [rust-dev-mcp](https://github.com/csa7mdm/rust-dev-mcp) | 331.5 KB pure-Rust zero-dep MCP server for Rust codebases | `cargo install rust-dev-mcp` |

Built in Cairo by [Ahmed Mustafa](https://github.com/csa7mdm) ([ORCID](https://orcid.org/0009-0008-4703-9689)) · [maqam.dev](https://maqam.dev) · [Advisory & Architecture Sprints](https://maqam.dev/advisory.html) · Preprints: [langextract-core DOI](https://doi.org/10.5281/zenodo.25780870) · [maqam-proof DOI](https://doi.org/10.5281/zenodo.25781661)
<!-- maqam-suite:end -->
