import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  canonicalizeNdaText,
  createMaqamProof,
  hashPartyId,
} from '../src/index.mjs';

function mockWasmBridge() {
  const digestOf = (bytes) => ({
    sha256: createHash('sha256').update(bytes).digest('hex'),
    // Deterministic 32-byte synthetic blake3 substitute for pure-JS mock bridge
    blake3: createHash('sha256').update(Buffer.concat([Buffer.from('b3:'), bytes])).digest('hex'),
  });

  class WasmDigestHasher {
    constructor() {
      this.chunks = [];
    }
    update(chunk) {
      this.chunks.push(Buffer.from(chunk));
    }
    finalize_json() {
      return JSON.stringify(digestOf(Buffer.concat(this.chunks)));
    }
  }

  return {
    WasmDigestHasher,
    hash_bytes_json: (bytes) => JSON.stringify(digestOf(Buffer.from(bytes))),
    hash_nda_template_json: (raw) =>
      JSON.stringify(digestOf(Buffer.from(canonicalizeNdaText(raw), 'utf8'))),
    verify_receipt_json: (receiptJson, expectedDigestJson) => {
      const receipt = JSON.parse(receiptJson);
      if (expectedDigestJson) {
        const expected = JSON.parse(expectedDigestJson);
        if (
          receipt.digest.sha256 !== expected.sha256 ||
          receipt.digest.blake3 !== expected.blake3
        ) {
          return JSON.stringify({
            valid: false,
            receipt_id: receipt.receipt_id,
            error: 'artifact digest mismatch',
          });
        }
      }
      return JSON.stringify({ valid: true, receipt_id: receipt.receipt_id });
    },
  };
}

test('stampFile computes digest locally and NEVER uploads raw file bytes', async () => {
  const secretScript = 'TOP_SECRET_WARSHA_SCREENPLAY_NEVER_UPLOAD_THIS_TEXT';
  const calls = [];
  const client = createMaqamProof({
    baseUrl: 'https://proof.maqam.dev',
    apiKey: 'warsha-live-key',
    wasm: mockWasmBridge(),
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      const body = JSON.parse(init.body);
      return {
        ok: true,
        status: 201,
        json: async () => ({
          tenant_id: 'warsha',
          batch_root: null,
          receipt: {
            schema_version: 'mproof.v1',
            receipt_id: 'rcpt_sdk_1',
            created_at_unix: 1765040000,
            digest: body.digest,
            signature: { alg: 'ed25519', key_id: 'k1', public_key_hex: '00', signature_hex: '00' },
          },
        }),
      };
    },
  });

  const blob = new Blob([secretScript]);
  const res = await client.stampFile(blob, { receiptId: 'rcpt_sdk_1' });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://proof.maqam.dev/v1/stamps');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer warsha-live-key');
  assert.ok(!calls[0].init.body.includes(secretScript), 'raw file content MUST never leave client');
  assert.equal(res.receipt.receipt_id, 'rcpt_sdk_1');

  // Offline WASM verify passes for matching file and fails for tampered file
  const ok = await client.verifyReceipt(res.receipt, blob);
  assert.equal(ok.valid, true);

  const bad = await client.verifyReceipt(res.receipt, new Blob(['TAMPERED']));
  assert.equal(bad.valid, false);
});

test('signNda sends only digests and salted party hashes (zero raw PII or raw NDA text)', async () => {
  const rawNda = '\r\nCONFIDENTIAL_NDA_CLAUSE_TEXT   \r\n';
  const rawEmail = 'founder@warsha.example';
  const creatorHash = await hashPartyId('warsha-salt', rawEmail);
  const viewerHash = await hashPartyId('warsha-salt', 'investor@vc.example');
  assert.equal(creatorHash.length, 64);
  assert.notEqual(creatorHash, viewerHash);

  const calls = [];
  const client = createMaqamProof({
    baseUrl: 'https://proof.maqam.dev/',
    apiKey: 'warsha-key',
    wasm: mockWasmBridge(),
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return {
        ok: true,
        status: 201,
        json: async () => ({
          tenant_id: 'warsha',
          receipt: { schema_version: 'mproof-nda.v1', receipt_id: 'nda_1' },
        }),
      };
    },
  });

  await client.signNda({
    file: new TextEncoder().encode('SECRET_ARTIFACT_BYTES'),
    ndaText: rawNda,
    creatorHash,
    viewerHash,
    receiptId: 'nda_1',
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://proof.maqam.dev/v1/nda/sign');
  const sent = calls[0].init.body;
  assert.ok(!sent.includes('CONFIDENTIAL_NDA_CLAUSE_TEXT'), 'raw NDA text must not be sent');
  assert.ok(!sent.includes(rawEmail), 'raw creator email must not be sent');
  assert.ok(!sent.includes('SECRET_ARTIFACT_BYTES'), 'raw artifact bytes must not be sent');
  assert.ok(sent.includes(creatorHash));
  assert.ok(sent.includes(viewerHash));
});

test('canonicalizeNdaText normalizes CRLF and trailing spaces identically to Rust', () => {
  assert.equal(
    canonicalizeNdaText('\r\nClause 1   \r\nClause 2\t \r\n'),
    'Clause 1\nClause 2',
  );
});
