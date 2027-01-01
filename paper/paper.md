---
title: 'Maqam-Proof: Zero-Upload Dual-Digest Timestamping and Offline WASM Receipt Verification'
tags:
  - Rust
  - WebAssembly
  - cryptography
  - provenance
  - reproducibility
  - timestamping
  - Merkle tree
authors:
  - name: Ahmed Mustafa
    orcid: 0009-0008-4703-9689
    corresponding: true
    affiliation: 1
affiliations:
  - name: Maqam, Cairo, Egypt
    index: 1
date: 01 January 2027
bibliography: paper.bib
---

# Summary

Reproducible computational science, clinical trials, and empirical dataset curation require verifiable proof that specific datasets, model checkpoints, and software artifacts existed in an unaltered state at a given point in time. `maqam-proof` (`v0.1.0`, Apache-2.0) is an open-source Rust workspace (`#![forbid(unsafe_code)]` across all first-party crates) that implements a **zero-upload** dual-digest attestation protocol and offline WebAssembly receipt verifier. Client tooling computes a 64-byte `DualDigest` (`BLAKE3 || SHA-256`) locally so raw artifacts never leave the researcher's machine. Only the 128-hex-character digest is sent to an Axum/SQLite-WAL attestation server, which issues Ed25519-signed `.mproof.json` receipts anchored in an RFC 6962-style Merkle transparency log. A `92.4 KB` gzipped WebAssembly module (`wasm32-unknown-unknown`) verifies Ed25519 signatures and Merkle inclusion proofs entirely offline in any standard browser.

# Statement of need

Existing timestamping and notarization platforms force researchers and legal practitioners to choose between **confidentiality** and **long-term auditability**. SaaS notarization APIs often require uploading raw files to third-party servers, which is unacceptable for sensitive clinical datasets, proprietary benchmarks, or pre-publication manuscripts. Conversely, centralized server-verified receipts fail when external vendor APIs go offline years after publication. Scientific reproducibility workflows need a lightweight, self-hostable attestation engine that keeps raw data local, produces self-contained portable receipts, and allows independent air-gapped verification in a browser without server callbacks.

# State of the field

Trusted timestamping standards such as RFC 3161 Time-Stamping Authorities [@rfc3161] and transparency logs such as RFC 6962 Certificate Transparency [@rfc6962] establish cryptographic ordering and Merkle inclusion proofs, while OpenTimestamps [@opentimestamps] anchors digests onto the Bitcoin blockchain. Modern cryptographic primitives including Ed25519 [@bernstein2012; @rfc8032] and BLAKE3 [@oconnor2020] provide high-throughput signing and hashing. `maqam-proof` unifies these primitives into a single zero-upload workflow combining dual-hash redundancy (`BLAKE3 + SHA-256`), group-commit SQLite WAL persistence, pluggable TSA/OTS trait boundaries, and a `92.4 KB` offline browser WASM verifier.

# Software design

`maqam-proof` is organized into four first-party Rust crates compiled with `#![forbid(unsafe_code)]`:

- **`proof-core`:** Computes the 64-byte `DualDigest` (`BLAKE3 || SHA-256`), canonical JSON serialization, Ed25519 signing/verification (`ed25519-dalek`), and RFC 6962-style SHA-256 Merkle inclusion proofs. Unblinded hashing provides content-confidentiality-by-omission for high-entropy files rather than a zero-knowledge proof.
- **`proof-server`:** An Axum HTTP service backed by SQLite in WAL mode with a `StampWriteCoalescer` group-commit writer (`256` max batch, `2 ms` window) and `TsaProvider` / `OtsProvider` trait hooks. On live `127.0.0.1` HTTP/TCP keep-alive benchmarks (`c=8`), it sustains `618.6 RPS` on `POST /v1/stamps` and `5,479.9 RPS` on stateless `POST /v1/verify`, while quantifying the `37.6x` throughput-durability trade-off between SQLite `synchronous=NORMAL` (`19,608.8` commits/s) and `synchronous=FULL` (`521.6` commits/s).
- **`proof-wasm` and `verifier/index.html`:** Compiles `proof-core` to `wasm32-unknown-unknown` (`92.4 KB` gzipped after `wasm-opt -Oz`) for offline browser verification of Ed25519 signatures and Merkle proofs. As documented in `SECURITY.md`, the static verifier does not yet validate X.509 TSA certificate chains or Bitcoin block headers offline and requires explicit public-key pinning for untrusted origins.
- **`proof-nda`:** Issues server-signed `NdaReceipt` records binding a document digest to click-wrap acceptance metadata.

# Research impact statement

`maqam-proof` provides a reproducible foundation for verifiable dataset provenance and timestamped artifact lineage, archived on Zenodo (`10.5281/zenodo.25781661`). Its verification suite (`ops/verify.mjs`, `8/8` checks and `42` Rust unit/integration tests) and live HTTP load-test harness (`bench-harness/bench_maqam_proof_http.mjs`) allow researchers to audit both cryptographic correctness and SQLite WAL durability trade-offs directly.

# AI usage disclosure

AI coding assistants were used during development to assist with benchmark harness scaffolding, documentation formatting, and manuscript drafting. All cryptographic design choices, `#![forbid(unsafe_code)]` safety boundaries, and empirical benchmark runs were executed and verified by the author.

# References
