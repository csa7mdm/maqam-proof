#!/usr/bin/env node
import { execSync } from 'node:child_process';
import { existsSync, readFileSync, appendFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

const root = process.cwd();
const tStart = Date.now();
const results = [];
let testsPassed = 0;
let testsIgnored = 0;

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

function fileSizeKb(relPath) {
  const full = resolve(root, relPath);
  if (!existsSync(full)) return null;
  return Math.round((statSync(full).size / 1024) * 10) / 10;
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
    const lines = out.split(/\r?\n/).filter((l) => l.includes('test result:'));
    for (const line of lines) {
      const pMatch = line.match(/(\d+)\s+passed/);
      const iMatch = line.match(/(\d+)\s+ignored/);
      if (pMatch) testsPassed += Number(pMatch[1]);
      if (iMatch) testsIgnored += Number(iMatch[1]);
    }
    return `${testsPassed} passed, ${testsIgnored} ignored`;
  });
} else {
  check('cargo-workspace-status', () => 'bootstrap phase (no Cargo.toml yet — Slice 0 will initialize workspace)');
}

// 4. WASM32 Target Compilation Check (activates once crates/proof-wasm exists)
if (existsSync(resolve(root, 'crates/proof-wasm/Cargo.toml'))) {
  check('wasm32-check', () => {
    run('cargo check -p proof-wasm --target wasm32-unknown-unknown');
    return 'wasm32-unknown-unknown ok';
  });
}

// 5. TypeScript SDK Tests (activates once sdk/ts exists)
if (existsSync(resolve(root, 'sdk/ts/tests/sdk.test.mjs'))) {
  check('sdk-ts-test', () => {
    const out = run('node --test "sdk/ts/tests/*.test.mjs"');
    const passMatch = out.match(/pass\s+(\d+)/);
    return passMatch ? `${passMatch[1]} passed` : 'passed';
  });
}

// 6. Standalone Offline White-Label Verifier HTML Hygiene Check
if (existsSync(resolve(root, 'verifier/index.html'))) {
  check('verifier-html-check', () => {
    const html = readFileSync(resolve(root, 'verifier/index.html'), 'utf8');
    if (!html.includes("dir: 'rtl'") || !html.includes("dir: 'ltr'")) {
      throw new Error('verifier/index.html missing AR/EN RTL/LTR locale support');
    }
    if (/<(script|link)[^>]+https?:\/\//i.test(html)) {
      throw new Error('verifier/index.html must not load external CDN scripts or styles');
    }
    if (/\.innerHTML\b/.test(html)) {
      throw new Error('verifier/index.html must use textContent only (no innerHTML)');
    }
    return 'offline AR/EN RTL/LTR + zero-CDN + zero-innerHTML ok';
  });
}

const passed = results.filter((r) => r.ok).length;
const failed = results.length - passed;
const totalMs = Date.now() - tStart;

// 6. Mizan Telemetry Ledger (append-only performance & quality evidence)
try {
  const checkTimingsMs = Object.fromEntries(results.map((r) => [r.name, r.ms]));
  const telemetry = {
    ts: new Date().toISOString(),
    passed,
    failed,
    total_ms: totalMs,
    tests_passed: testsPassed,
    tests_ignored: testsIgnored,
    checks_ms: checkTimingsMs,
    mproof_release_kb: fileSizeKb('target/release/mproof.exe') ?? fileSizeKb('target/release/mproof'),
    server_release_kb: fileSizeKb('target/release/proof-server.exe') ?? fileSizeKb('target/release/proof-server'),
    wasm_release_kb: fileSizeKb('target/wasm32-unknown-unknown/release/proof_wasm.wasm'),
  };
  appendFileSync(resolve(root, 'docs/verify-metrics.jsonl'), JSON.stringify(telemetry) + '\n', 'utf8');
} catch {
  // non-fatal
}

console.log(`\nSummary: ${passed}/${results.length} checks passed in ${totalMs} ms.`);
process.exit(failed > 0 ? 1 : 0);
