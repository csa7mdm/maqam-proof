# HANDOFF — Maqam Proof (وثيقة)

## Goal
Build **Maqam Proof (`maqam-proof`)** — an AAA White-Label Proof-of-Creation, Cryptographic Timestamping & Legal Evidence Engine in **Rust + WASM**, designed for `$0` hosting, Warsha (`warsha.maqam.dev`) integration, and enterprise adoption (Egypt ITIDA Law 15/2004, eIDAS, C2PA, Click-Wrap NDA).

## Done (Bootstrap M0)
- Repo initialized at `E:\workspace\maqam-proof` (`main`, `safe.directory` configured).
- Mizan `product-vibe-engineer` pack installed in `.claude/skills/dual-plan` and `.claude/agents/staff-reviewer.md`.
- Core specs & governance written: `AGENTS.md`, `docs/SPEC.md`, `ops/verify.mjs`, `docs/build-log.md`, Venture-Ready Docs (`README.md`, `LICENSE`, `docs/ONE-PAGER.md`, `docs/wiki/INDEX.md`, `docs/social/README.md`).
- Machine toolchain verified: `rustc 1.100.1`, `cargo 1.100.1` installed. (`wasm-pack` not installed yet — needed only at Slice 3).

## Next (Immediate Kickoff for New Agent)
1. Read `AGENTS.md`, `docs/SPEC.md`, `E:\workspace\shared-components\CATALOG.md`, and `~/.claude/brain/ops/FLEET-STATUS.json`.
2. Run Pre-Flight Kickoff Gate: choose execution mode (recommend **Mode 1: Solo + own subagents** for Slice 0, or **Mode 2** with Codex for independent adversarial crypto tests) and confirm required tools/crates.
3. Run `dual-plan` for **Slice 0 (`proof-core`)** -> get `PLAN APPROVED` from `.claude/agents/staff-reviewer.md`.
4. Implement Slice 0 (`Cargo.toml` workspace + `crates/proof-core`), verify `node ops/verify.mjs` passes 5/5, commit, and append milestone to `docs/build-log.md`.

## Verify Command
`node ops/verify.mjs`
