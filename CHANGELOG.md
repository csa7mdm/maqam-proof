# Changelog

Notable changes in each release of Maqam Proof. Versions follow [Semantic Versioning](https://semver.org/).

## 0.1.1 - 2026-12-28

Published on [npm](https://www.npmjs.com/package/maqam-proof) and [crates.io](https://crates.io/crates/maqam-proof-core).

### Security

- The official Maqam keys are now pinned. A receipt signed with another key that copies the official key name is no longer shown as issued by Maqam.
- Verification reports two separate results: whether the receipt is intact, and whether Maqam issued it.
- A Bitcoin attestation is reported as "present, not checked", because block headers are not verified yet.
- Timestamps from a timestamp authority are labeled "not certificate-checked" in the server's stateless check.

### Changed

- The server does not start without `MPROOF_SIGNING_KEY_HEX`. It also refuses to start when the official key name is used with a different key. Set your own key and key name before upgrading.
- The npm package is now called `maqam-proof`.

### Known limits

- NDA receipts do not have key pinning yet. Do not present them as issued by Maqam.

## [0.1.0] - 2026-12-09

First release.

- Core library for hashes (SHA-256 and BLAKE3) and Ed25519 signatures.
- `mproof` command-line tool.
- Server for several tenants, with SQLite storage.
- RFC 3161 timestamps, OpenTimestamps and NDA receipts.
- WebAssembly build, TypeScript SDK and a verifier page that works offline.

[0.1.0]: https://github.com/csa7mdm/maqam-proof/releases/tag/v0.1.0
