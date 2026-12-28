/**
 * @maqam/proof — Zero-Knowledge Proof-of-Creation & Click-Wrap NDA SDK
 *
 * Raw file bytes NEVER leave the user's device; only cryptographic digests
 * and salted party hashes are transmitted to `proof-server`.
 */

const CHUNK_SIZE = 64 * 1024;
const encoder = new TextEncoder();

/**
 * Official pinned Maqam Proof signing keys (`key_id -> 64-hex Ed25519 public key`).
 */
export const OFFICIAL_MAQAM_KEYS = Object.freeze({
  'maqam-cloud-prod-v1': 'd9214ee642266605a02b98b5468069b46476fafc55bc7225b6c1abe10441c3d8',
});

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (typeof Blob !== 'undefined' && input instanceof Blob) {
    return new Uint8Array(await input.arrayBuffer());
  }
  throw new TypeError('Expected Uint8Array, ArrayBuffer, or Blob');
}

/**
 * Canonicalizes NDA template text identically to Rust `proof-nda::canonicalize_nda_text`.
 */
export function canonicalizeNdaText(raw) {
  const normalized = String(raw).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  return normalized
    .split('\n')
    .map((line) => line.replace(/[ \t]+$/g, ''))
    .join('\n')
    .trim();
}

/**
 * Computes a salted SHA-256 party hash identically to Rust `proof-nda::hash_party_id`
 * so raw PII (email, phone, national ID) never leaves the client.
 */
export async function hashPartyId(salt, rawPartyId) {
  const payload = encoder.encode(`maqam-proof:party:v1\n${salt}\x00${String(rawPartyId).trim()}`);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', payload);
  return toHex(new Uint8Array(digest));
}

async function hashWithWasm(wasm, input) {
  if (wasm.WasmDigestHasher && typeof Blob !== 'undefined' && input instanceof Blob) {
    const hasher = new wasm.WasmDigestHasher();
    for (let offset = 0; offset < input.size; offset += CHUNK_SIZE) {
      const slice = await input.slice(offset, offset + CHUNK_SIZE).arrayBuffer();
      hasher.update(new Uint8Array(slice));
    }
    return JSON.parse(hasher.finalize_json());
  }
  const bytes = await toBytes(input);
  return JSON.parse(wasm.hash_bytes_json(bytes));
}

/**
 * Creates a zero-knowledge `@maqam/proof` client for Warsha and enterprise web apps.
 */
export function createMaqamProof(config) {
  if (!config || !config.baseUrl) {
    throw new Error('createMaqamProof requires { baseUrl }');
  }

  const baseUrl = config.baseUrl.replace(/\/+$/, '');
  const fetchFn = config.fetchImpl ?? globalThis.fetch;

  async function hashFile(file) {
    if (config.wasm) {
      return hashWithWasm(config.wasm, file);
    }
    if (config.hasher) {
      return config.hasher(file);
    }
    throw new Error(
      'No dual hasher configured: pass { wasm } (from proof-wasm) or a custom { hasher }',
    );
  }

  function authHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    if (config.apiKey) {
      headers.Authorization = `Bearer ${config.apiKey}`;
    }
    return headers;
  }

  async function stampFile(file, options = {}) {
    const digest = await hashFile(file);
    const payload = { digest };
    if (options.receiptId) {
      payload.receipt_id = options.receiptId;
    }

    const resp = await fetchFn(`${baseUrl}/v1/stamps`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(`stampFile failed (${resp.status}): ${await resp.text()}`);
    }
    return resp.json();
  }

  async function verifyReceipt(receipt, file, options = {}) {
    const expectedDigest = file ? await hashFile(file) : undefined;
    const trustedKeys = options.trustedKeys ?? config.trustedKeys;

    if (config.wasm && typeof config.wasm.verify_receipt_json === 'function') {
      const raw = config.wasm.verify_receipt_json(
        JSON.stringify(receipt),
        expectedDigest ? JSON.stringify(expectedDigest) : undefined,
        trustedKeys ? JSON.stringify(trustedKeys) : undefined,
      );
      return JSON.parse(raw);
    }

    const payload = { receipt };
    if (expectedDigest) {
      payload.expected_digest = expectedDigest;
    }
    if (trustedKeys) {
      payload.trusted_keys = trustedKeys;
    }
    const resp = await fetchFn(`${baseUrl}/v1/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(`verifyReceipt failed (${resp.status}): ${await resp.text()}`);
    }
    return resp.json();
  }

  async function signNda(input) {
    const artifactDigest = await hashFile(input.file);
    const canonicalNda = canonicalizeNdaText(input.ndaText);
    const ndaHash =
      config.wasm && typeof config.wasm.hash_nda_template_json === 'function'
        ? JSON.parse(config.wasm.hash_nda_template_json(canonicalNda))
        : await hashFile(encoder.encode(canonicalNda));

    const payload = {
      creator_hash: input.creatorHash,
      viewer_hash: input.viewerHash,
      artifact_digest: artifactDigest,
      nda_hash: ndaHash,
    };
    if (input.receiptId) {
      payload.receipt_id = input.receiptId;
    }

    const resp = await fetchFn(`${baseUrl}/v1/nda/sign`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(`signNda failed (${resp.status}): ${await resp.text()}`);
    }
    return resp.json();
  }

  return {
    hashFile,
    stampFile,
    verifyReceipt,
    signNda,
  };
}
