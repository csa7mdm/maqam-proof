---
name: dual-plan
description: Use before writing production code for a new feature, schema change, endpoint or webhook. Step 1 plan (max 250 words), step 2 adversarial review by staff-reviewer in a fresh context. Code starts only on PLAN APPROVED.
allowed-tools: Read, Grep, Glob
---
# Dual Plan Mode

Run by the lead session. Subagents never run this skill.

## Step 1 — Architect plan (medium effort, max 250 words)
Read only the SPEC phase table, the touched schema and contracts. Output:
1. Goal + active Phase (quote the SPEC row).
2. File touch list: create or edit, one reason each.
3. Future-phase hooks: interfaces/events only.
4. Verify plan: which `ops/verify.mjs` checks apply, new test names, exact command.
5. Risks, one line each: authz, data exposure, migration reversibility.

### Pre-Plan Self-Check (run before Step 2 to avoid Rev 1 blocks)
- **Reuse:** Checked `E:\workspace\shared-components\CATALOG.md` first.
- **SQL/RLS:** Deny-all RLS + `REVOKE ALL` on new tables; `SECURITY INVOKER` + `SET search_path = public, pg_temp` + `service_role`-only `GRANT EXECUTE` on RPCs + matching `rollback/*_down.sql`.
- **Concurrency:** Deterministic `ORDER BY id FOR UPDATE` lock order; atomic row + `events` write.
- **Privacy:** DTO allowlist excludes private scores/hashes/plaintext secrets; public hashes never leak secrets.
- **Tests:** Name negative authz, duplicate/replay, and boundary tests explicitly.
- **UX:** No dead-end screens (persistent Nav, clear next-step CTA, empty state, AR/EN 375px RTL).

## Step 2 — Adversarial review (fresh context)
Dispatch `staff-reviewer` (Codex preferred, else a Claude subagent) with the plan and file pointers. Self-review in the same context does not count: it approves its own blind spots.
- `PLAN BLOCKED` → revise once and re-review. Blocked twice on the same gate → stop and ask the human.
- `PLAN APPROVED` → write the file list under `## Scope Lock` in `HANDOFF.md` with the approval line. Builders read it from there.
