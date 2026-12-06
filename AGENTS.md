# Maqam Proof (وثيقة — Watheeqa) — Project Rules & Operating Contract

## Core Philosophy
- **Product:** AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**.
- **Privacy by Architecture:** Client-side zero-knowledge hashing (`SHA-256` + `BLAKE3`). The server NEVER sees raw IP, source code, scripts, or media — only cryptographic digests and verifiable receipts.
- **Performance & Cost:** Ultra-lean Rust core (`~5 MB` binary, `< 16 MB` RAM idle, `> 100k` hashes/sec) designed for `$0` hosting (GCP Always Free e2-micro / Cloudflare Workers) and enterprise on-prem / air-gapped Docker deployment.
- **Scope Discipline:** Implement ONLY Phase 1 in `docs/SPEC.md` (Slices 0–4). Phase 2/3 (ITIDA accredited HSM signing, live EVM/Permissioned Chain anchoring, Post-Quantum ML-DSA concrete backend, full C2PA hardware signing) get clean Rust traits & event contracts ONLY — zero premature implementation.

## Execution & Mizan Pack Rules
1. **Shared Library First:** Before designing any slice, read `E:\workspace\shared-components\CATALOG.md` and check reusable components/scripts (`guards`, `ci-guards`, `safe-json`). Record any new reusable candidate under `Candidates`.
2. **Pre-Flight Fleet / Swarm Selection:** On kickoff, read `~/.claude/brain/ops/FLEET-STATUS.json` and recommend ONE execution mode:
   - **Mode 1 (Solo + Own Subagents):** Best for Slice 0–1 (core crate + CLI + tests).
   - **Mode 2 (Dual-Agent Split):** Lead implements Rust crates; second agent (`codex` or fresh reviewer) writes adversarial crypto/property tests & reviews.
   - **Mode 3 (Swarm / Fleet):** Only when parallelizing independent crates (`proof-core`, `proof-wasm`, `proof-server`, `proof-sdk-ts`).
3. **Dual Plan Gate:** Never write production code before the slice plan gets `PLAN APPROVED` from `.claude/agents/staff-reviewer.md` (fresh read-only context). Follow `.claude/skills/dual-plan/SKILL.md`.
4. **Deterministic Verification:** Run `node ops/verify.mjs` after every slice. Done = exit code `0` (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, zero-secret scan, docs check).
5. **Hard Circuit Breaker:** After 3 consecutive identical failures, STOP immediately and write `.mizan/BLOCKER-REPORT.md` (max 25 lines).
6. **Build-Log Isolation:** Append factual 5-line milestone entries to `docs/build-log.md` and emit social milestones to `docs/social/` or Mizan Social Hub. Never write marketing copy inside coding sessions.
7. **Crypto-Agility & Security Non-Negotiables:**
   - Never roll custom cryptographic primitives; use audited RustCrypto crates (`sha2`, `blake3`, `ed25519-dalek`, `zeroize`).
   - All signing and anchoring backends MUST sit behind clean Rust traits (`Signer`, `AnchorProvider`, `TimestampAuthority`) so `Ed25519 -> ML-DSA (PQC)` and `OpenTimestamps -> ITIDA RFC 3161 / EVM` swap with zero breaking changes.
   - Zero PII in logs, receipts, or public proofs.

## Granular References (Load On-Demand)
- Full Product & Slice Spec: `docs/SPEC.md`
- Milestone Build Log: `docs/build-log.md`
- Social & Build-in-Public Assets: `docs/social/README.md`
- Public Wiki & Architecture: `docs/wiki/INDEX.md`
- Live Session Handoff: `HANDOFF.md`
