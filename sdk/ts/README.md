# maqam-proof

Small SDK with no dependencies for a [Maqam Proof](https://github.com/csa7mdm/maqam-proof) server. Your file is hashed on your side. Only the hashes are sent.

A receipt shows that **this exact content existed by a given time**. It does not show who created it or who owns it.

```bash
npm install maqam-proof @noble/hashes
```

```js
import { createMaqamProof } from 'maqam-proof';
import { sha256 } from '@noble/hashes/sha2.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { bytesToHex } from '@noble/hashes/utils.js';

const proof = createMaqamProof({
  baseUrl: 'https://your-proof-server.example',
  apiKey: process.env.PROOF_API_KEY, // server side only, never in browser code
  hasher: async (input) => {
    const bytes = input instanceof Blob ? new Uint8Array(await input.arrayBuffer()) : new Uint8Array(input);
    return { sha256: bytesToHex(sha256(bytes)), blake3: bytesToHex(blake3(bytes)) };
  },
});

const { receipt } = await proof.stampFile(bytes);
const result = await proof.verifyReceipt(receipt, bytes);
```

## Reading the result

- `intact`: the receipt was not changed.
- `issued_by_maqam`: it was signed by a pinned Maqam key.
- `valid`: `intact`, and signed by a pinned Maqam key or by a key you passed in `trustedKeys`.
- `anchor_state`: a calendar entry is `calendar pending`. A Bitcoin attestation is reported as `present, not checked`.

Without the `wasm` option, `verifyReceipt` asks the server, so you rely on its answer. For an independent check, use the [offline page](https://csa7mdm.github.io/maqam-proof/).

## 0.1.1

Servers from 0.1.1 on compare the signing key with a pinned list. Before that, a receipt signed by anyone could come back as `valid`. NDA receipts do not have this check yet.

Apache-2.0
