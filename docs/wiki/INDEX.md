# Maqam Proof — Architecture Wiki

## Core Concepts
1. **Zero-Knowledge Proof-of-Creation:** Only the cryptographic digest (`SHA-256` + `BLAKE3`) is submitted. Anyone with the original file + `.mproof.json` receipt can verify existence at time `T` offline forever.
2. **RFC 6962 Merkle Batching:** Thousands of stamps per hour are folded into one 32-byte Merkle Root using `0x00` leaf / `0x01` internal node domain separation, eliminating per-document anchoring fees.
3. **2-of-3 Evidence Triad:**
   - Layer 1: Local digest + Ed25519 signature (authorship & integrity).
   - Layer 2: OpenTimestamps Merkle Root (public, censorship-resistant global proof at `$0`).
   - Layer 3: RFC 3161 TSA token (legal court admissibility under Egypt Law 15/2004 ITIDA & EU eIDAS).
4. **Click-Wrap Mutual NDA:** Binds `(creator_hash, viewer_hash, artifact_digest, nda_template_hash, timestamp)` into an immutable receipt.

## Planned Wiki Pages (Populated as Slices Land)
- `docs/SPEC.md` — Full technical specification & Slice 0–4 scope lock.
- `docs/BENCHMARKS.md` — Criterion throughput, RAM RSS, and binary size benchmarks (Slice 4).
- `docs/INTEGRATION-WARSHA.md` — 1-line `@maqam/proof` integration guide for Warsha (`warsha.maqam.dev`) (Slice 3).
- `docs/ENTERPRISE-COMPLIANCE-EGYPT.md` — Mapping to Egypt Law 15/2004 (ITIDA) & Law 151/2020 (PDPL) (Slice 2).
