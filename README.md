# Maqam Proof (وثيقة — Watheeqa)

**Zero-Knowledge, White-Label Proof-of-Creation & Legal Evidence Engine in Rust + WASM.**

Prove *when* an idea, codebase, screenplay, design, or enterprise document existed — and bind bilateral Click-Wrap NDAs — without ever uploading the raw file to any server.

Built by **Maqam Lab (`maqam.dev`)** · First production consumer: **Warsha (`warsha.maqam.dev`)**.

---

## Why Maqam Proof?
| Capability | Maqam Proof (`Rust + WASM`) | Traditional Timestamping / Blockchain SaaS |
|---|---|---|
| **Raw IP Privacy** | Client-side `SHA-256` + `BLAKE3` in WASM/CLI (server sees only hashes) | Often uploads raw files to third-party servers |
| **Legal Admissibility** | `RFC 3161` TSA (ITIDA Egypt Law 15/2004 & EU eIDAS ready) + LTV offline receipts | Blockchain-only (weak in local courts) or legacy PDF-only |
| **Anchoring Cost** | Hourly Merkle Root -> Bitcoin OpenTimestamps (`$0` gas) + pluggable EVM/Besu | Per-document gas fees |
| **Performance & Footprint** | `~5 MB` static binary, `< 16 MB` RAM idle, `> 100k` hashes/sec | Heavy JVM/Node microservices |
| **White-Label & On-Prem** | Multi-tenant API + 1-line TS SDK + Air-Gapped Docker for banks/enterprises | Closed SaaS lock-in |

## Architecture at a Glance
- `crates/proof-core` — Pure Rust hashing, RFC 6962 Merkle trees, crypto-agile `Signer` (`Ed25519` -> PQC `ML-DSA` ready), LTV `ProofReceipt` v1.
- `crates/proof-tsa` — RFC 3161 ASN.1/DER Timestamp Authority client & verifier (FreeTSA, eIDAS, ITIDA CAs).
- `crates/proof-ots` — Zero-gas Bitcoin anchoring via OpenTimestamps Merkle roots.
- `crates/proof-nda` — Canonical Click-Wrap Mutual NDA receipt generator.
- `crates/proof-wasm` & `sdk/ts` — Client-side browser hashing & offline verification (`@maqam/proof`).
- `crates/proof-server` — Ultra-lean Axum multi-tenant white-label API (`$0`-hostable on GCP Always Free).

## Documentation
- [Technical Specification & Slice Roadmap](docs/SPEC.md)
- [Executive One-Pager (Enterprise & Partners)](docs/ONE-PAGER.md)
- [Architecture Wiki](docs/wiki/INDEX.md)
- [Build Log (Factual Milestones)](docs/build-log.md)
- [Social & Build-in-Public Hub](docs/social/README.md)

## Quick Verify
```bash
node ops/verify.mjs
```

## License
Dual-licensed: **PolyForm Noncommercial 1.0.0** for open evaluation, research, and personal use (see [LICENSE](LICENSE)). Commercial & Enterprise White-Label licensing (including ITIDA/eIDAS HSM adapters and air-gapped deployment) is available via Maqam Lab (`maqam.dev`).
