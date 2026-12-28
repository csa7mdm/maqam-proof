# HANDOFF — Maqam Proof (وثيقة)

## Goal
AAA White-Label Proof-of-Creation, RFC 3161/OpenTimestamps & Click-Wrap NDA Engine in **Rust + WASM** (`#![forbid(unsafe_code)]`, `$0/mo` capable, Warsha & Enterprise ITIDA/eIDAS ready).

## Verified State (2026-12-28 — `main` + `v0.1.0` LIVE)
- **Core & Benchmarks (M0–M13):** 7 Rust crates + `@maqam/proof` TS SDK + offline AR/EN verifier (`https://csa7mdm.github.io/maqam-proof/`).
  - `$0/mo` GCP `e2-micro`: **6,916 RPS** (`0` err, 46× IOPS) · Local 12T: **23,697 RPS**, **11.88 MB** idle RAM · GCP `c3-highcpu-22`: **55,944 RPS**, **7.81M** dual hashes/s (**14.38 GB/s**), **2.60 ms** 10k Merkle, **344k/s** batch verify.
  - WASM: **92.4 KB gzip** (`212.4 KB` raw via `wasm-opt -Oz`), RFC 6962 Consistency Proofs, Multi-`SignerInfo` CMS/X.509 (`CAdES`).
  - CI & `CodeQL (Rust SAST)` green; `v0.1.0` released (`2026-12-09`); green Dependabot PRs `#25-#27` merged.
- **Launch & Dedup State (`GLOBAL-PUBLISH-CALENDAR.json`):**
  - Already published: `MP-003-MED-P2` on Dev.to (`2026-12-27`), `MP-004-PH` Product Hunt (`2026-12-28`), `FB-W52-MP-AR` (`2026-12-30`).
  - Overdue `MP-001-*` wave (`HN`, `ARTICLE`, `REDDIT-RUST`, `X`, `LI`, `TH-05-MP`) rescheduled cleanly to `2027-01-04/05` (`preflight ok: true`, respects 168h HN gap after `RATTLE-HN` Dec 28).

## Remaining Lanes (Verified Not Done Yet)
- `PKG-PUBLISH` | blocked-on-auth/name | `npm login` needed for `@maqam/proof` (`404`); `proof-core` taken on crates.io -> rename to `maqam-proof-core` (`404`, `~/.cargo/credentials.toml` ready) | pending Founder decision
- `LIVE-SANDBOX` | done | `maqam-proof.service` live at `https://proof.35-209-222-203.sslip.io/health` on `$0/mo` `e2-micro` (`7.05 MB` Linux `VmRSS`, `MemoryMax=64M`, OTS `calendar` + `freetsa`, persistent `/var/lib/maqam-proof/proof.sqlite`) | verified 2026-12-28
- `WARSHA-WIRE` | ready | Wire `@maqam/proof` + `proof-wasm` into `E:\workspace\Mizan Demo` (`warsha.maqam.dev`) | pending

## Verify Command
`node ops/verify.mjs`
