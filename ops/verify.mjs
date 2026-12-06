#!/usr/bin/env node
import { execSync } from 'node:child_process';
import { existsSync, readFileSync, appendFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = process.cwd();
const results = [];

function check(name, fn) {
  const t0 = Date.now();
  try {
    const detail = fn();
    results.push({ name, ok: true, ms: Date.now() - t0, detail: detail || 'ok' });
    console.log(`[PASS] ${name}${detail ? ` — ${detail}` : ''}`);
  } catch (err) {
    results.push({ name, ok: false, ms: Date.now() - t0, detail: err.message });
    console.error(`[FAIL] ${name} — ${err.message}`);
  }
}

function run(cmd) {
  return execSync(cmd, { cwd: root, stdio: 'pipe', encoding: 'utf8' }).trim();
}

// 1. Required Venture-Ready & Mizan Docs
check('venture-docs', () => {
  const required = ['AGENTS.md', 'README.md', 'LICENSE', 'docs/SPEC.md', 'docs/ONE-PAGER.md', 'docs/wiki/INDEX.md', 'docs/build-log.md'];
  const missing = required.filter((f) => !existsSync(resolve(root, f)));
  if (missing.length) throw new Error(`Missing required files: ${missing.join(', ')}`);
  return `${required.length}/${required.length} present`;
});

// 2. Zero-Secret Hygiene Scan
check('secret-hygiene', () => {
  const tracked = run('git ls-files').split(/\r?\n/).filter(Boolean);
  const bad = [];
  const patterns = [
    /ghp_[A-Za-z0-9]{20,}/,
    /sk_live_[A-Za-z0-9]{16,}/,
    /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    /SUPABASE_SERVICE_ROLE_KEY\s*=\s*eyJ/,
  ];
  for (const file of tracked) {
    if (!existsSync(resolve(root, file))) continue;
    const content = readFileSync(resolve(root, file), 'utf8');
    for (const p of patterns) {
      if (p.test(content)) bad.push(file);
    }
  }
  if (bad.length) throw new Error(`Potential secret in: ${[...new Set(bad)].join(', ')}`);
  return `scanned ${tracked.length} tracked files`;
});

// 3. Rust Workspace Checks (activate automatically once Cargo.toml exists)
const hasCargo = existsSync(resolve(root, 'Cargo.toml'));
if (hasCargo) {
  check('cargo-fmt', () => {
    run('cargo fmt --all -- --check');
    return 'formatted';
  });
  check('cargo-clippy', () => {
    run('cargo clippy --workspace --all-targets -- -D warnings');
    return '0 warnings';
  });
  check('cargo-test', () => {
    const out = run('cargo test --workspace');
    const summary = out.split(/\r?\n/).filter((l) => l.includes('test result:')).join(' | ');
    return summary || 'all passed';
  });
} else {
  check('cargo-workspace-status', () => 'bootstrap phase (no Cargo.toml yet — Slice 0 will initialize workspace)');
}

const passed = results.filter((r) => r.ok).length;
const failed = results.length - passed;

try {
  appendFileSync(
    resolve(root, 'docs/verify-metrics.jsonl'),
    JSON.stringify({ ts: new Date().toISOString(), passed, failed, hasCargo }) + '\n',
    'utf8'
  );
} catch {
  // non-fatal
}

console.log(`\nSummary: ${passed}/${results.length} checks passed.`);
process.exit(failed > 0 ? 1 : 0);
