#![forbid(unsafe_code)]

//! `proof-ots` — `OpenTimestamps` (`$0` Bitcoin anchoring) calendar client and offline
//! `.ots` proof verifier implementing [`proof_core::AnchorProvider`].

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proof_core::{AnchorProvider, AnchorReceipt, ProofError};
use sha2::{Digest as Sha2Digest, Sha256};

/// Default public `OpenTimestamps` calendar endpoint.
pub const DEFAULT_OTS_CALENDAR: &str = "https://a.pool.opentimestamps.org";

/// Standard `.ots` binary file header magic (31 bytes).
pub const OTS_HEADER_MAGIC: &[u8] =
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";

/// OTS format major version `1`.
pub const OTS_MAJOR_VERSION: u8 = 0x01;

/// OTS `SHA-256` hash operation tag (`0x08`).
pub const OP_SHA256: u8 = 0x08;

/// OTS `append` operation tag (`0xf0`).
pub const OP_APPEND: u8 = 0xf0;

/// OTS `prepend` operation tag (`0xf1`).
pub const OP_PREPEND: u8 = 0xf1;

/// OTS attestation marker tag (`0x00`).
pub const TAG_ATTESTATION: u8 = 0x00;

/// OTS Pending Calendar attestation 8-byte tag.
pub const ATTESTATION_PENDING: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

/// OTS Bitcoin Block Header attestation 8-byte tag.
pub const ATTESTATION_BITCOIN: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];

/// Wraps a raw `OpenTimestamps` calendar response (timestamp operations + attestation)
/// into a complete `.ots` file payload bound to `merkle_root`.
#[must_use]
pub fn wrap_ots_file(merkle_root: &[u8; 32], calendar_timestamp_bytes: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(OTS_HEADER_MAGIC.len() + 2 + 32 + calendar_timestamp_bytes.len());
    out.extend_from_slice(OTS_HEADER_MAGIC);
    out.push(OTS_MAJOR_VERSION);
    out.push(OP_SHA256);
    out.extend_from_slice(merkle_root);
    out.extend_from_slice(calendar_timestamp_bytes);
    out
}

/// Builds a deterministic pending-calendar `.ots` proof for offline testing and air-gapped dev.
#[must_use]
pub fn build_mock_ots_proof(
    merkle_root: &[u8; 32],
    calendar_url: &str,
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut ops = Vec::new();
    // Append 16-byte nonce -> SHA-256 -> PendingCalendar attestation
    ops.push(OP_APPEND);
    encode_varuint(nonce.len(), &mut ops);
    ops.extend_from_slice(nonce);
    ops.push(OP_SHA256);

    // Attestation: 0x00 || 8-byte Pending tag || varuint(payload_len) || varuint(url_len) || url
    ops.push(TAG_ATTESTATION);
    ops.extend_from_slice(&ATTESTATION_PENDING);
    let mut att_payload = Vec::new();
    encode_varuint(calendar_url.len(), &mut att_payload);
    att_payload.extend_from_slice(calendar_url.as_bytes());
    encode_varuint(att_payload.len(), &mut ops);
    ops.extend_from_slice(&att_payload);

    wrap_ots_file(merkle_root, &ops)
}

/// Summary of an offline-verified `.ots` proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOtsProof {
    /// Final commitment digest reached at the attestation.
    pub commitment_hex: String,
    /// Attestation kind (`"pending-calendar"` or `"bitcoin-block-header"`).
    pub attestation_kind: &'static str,
}

/// Verifies a `.ots` binary proof offline against `expected_merkle_root`:
/// 1. Checks `.ots` magic header, version `1`, `SHA-256` tag, and embedded 32-byte digest.
/// 2. Walks the operation chain (`append`, `prepend`, `sha256`) to compute the commitment.
/// 3. Confirms a valid `PendingCalendar` or `BitcoinBlockHeader` attestation is reached.
///
/// # Errors
/// Returns [`ProofError::DigestMismatch`] if the embedded digest does not match
/// `expected_merkle_root`, or [`ProofError::Provider`] if the `.ots` payload is malformed.
pub fn verify_ots_bytes(
    ots_bytes: &[u8],
    expected_merkle_root: &[u8; 32],
) -> Result<VerifiedOtsProof, ProofError> {
    let header_len = OTS_HEADER_MAGIC.len() + 2 + 32;
    if ots_bytes.len() <= header_len {
        return Err(ProofError::Provider("truncated .ots proof".to_owned()));
    }
    if &ots_bytes[..OTS_HEADER_MAGIC.len()] != OTS_HEADER_MAGIC {
        return Err(ProofError::Provider("invalid .ots header magic".to_owned()));
    }
    let version = ots_bytes[OTS_HEADER_MAGIC.len()];
    if version != OTS_MAJOR_VERSION {
        return Err(ProofError::Provider(format!(
            "unsupported .ots version: {version}"
        )));
    }
    let hash_op = ots_bytes[OTS_HEADER_MAGIC.len() + 1];
    if hash_op != OP_SHA256 {
        return Err(ProofError::Provider(format!(
            "unsupported .ots root hash op: 0x{hash_op:02x}"
        )));
    }

    let embedded_digest = &ots_bytes[OTS_HEADER_MAGIC.len() + 2..header_len];
    if embedded_digest != expected_merkle_root {
        return Err(ProofError::DigestMismatch);
    }

    let mut msg = expected_merkle_root.to_vec();
    let mut cursor = &ots_bytes[header_len..];

    while let Some((&op, rest)) = cursor.split_first() {
        cursor = rest;
        match op {
            OP_SHA256 => {
                let hashed: [u8; 32] = Sha256::digest(&msg).into();
                msg = hashed.to_vec();
            }
            OP_APPEND => {
                let (arg_len, after_len) = decode_varuint(cursor)?;
                if after_len.len() < arg_len {
                    return Err(ProofError::Provider(
                        "truncated .ots append operand".to_owned(),
                    ));
                }
                msg.extend_from_slice(&after_len[..arg_len]);
                cursor = &after_len[arg_len..];
            }
            OP_PREPEND => {
                let (arg_len, after_len) = decode_varuint(cursor)?;
                if after_len.len() < arg_len {
                    return Err(ProofError::Provider(
                        "truncated .ots prepend operand".to_owned(),
                    ));
                }
                let mut combined = Vec::with_capacity(arg_len + msg.len());
                combined.extend_from_slice(&after_len[..arg_len]);
                combined.extend_from_slice(&msg);
                msg = combined;
                cursor = &after_len[arg_len..];
            }
            TAG_ATTESTATION => {
                if cursor.len() < 8 {
                    return Err(ProofError::Provider(
                        "truncated .ots attestation tag".to_owned(),
                    ));
                }
                let att_tag: [u8; 8] = cursor[..8]
                    .try_into()
                    .map_err(|_| ProofError::Provider("invalid attestation tag".to_owned()))?;
                let (payload_len, after_len) = decode_varuint(&cursor[8..])?;
                if after_len.len() < payload_len {
                    return Err(ProofError::Provider(
                        "truncated .ots attestation payload".to_owned(),
                    ));
                }
                let attestation_kind = if att_tag == ATTESTATION_PENDING {
                    "pending-calendar"
                } else if att_tag == ATTESTATION_BITCOIN {
                    "bitcoin-block-header"
                } else {
                    return Err(ProofError::Provider(format!(
                        "unknown .ots attestation tag: {}",
                        hex::encode(att_tag)
                    )));
                };
                return Ok(VerifiedOtsProof {
                    commitment_hex: hex::encode(&msg),
                    attestation_kind,
                });
            }
            other => {
                return Err(ProofError::Provider(format!(
                    "unsupported .ots opcode: 0x{other:02x}"
                )));
            }
        }
    }

    Err(ProofError::Provider(
        ".ots proof ended without attestation".to_owned(),
    ))
}

/// Offline verification helper for an [`AnchorReceipt`] produced by `proof-ots`.
///
/// # Errors
/// Returns [`ProofError`] if `merkle_root_hex` mismatches, `proof_hex` is malformed,
/// or the embedded `.ots` payload fails [`verify_ots_bytes`].
pub fn verify_ots_anchor(
    merkle_root: &[u8; 32],
    receipt: &AnchorReceipt,
) -> Result<VerifiedOtsProof, ProofError> {
    if receipt.merkle_root_hex != hex::encode(merkle_root) {
        return Err(ProofError::DigestMismatch);
    }
    let ots_bytes = hex::decode(&receipt.proof_hex)
        .map_err(|_| ProofError::Provider("invalid hex in AnchorReceipt.proof_hex".to_owned()))?;
    verify_ots_bytes(&ots_bytes, merkle_root)
}

/// Deterministic offline `OpenTimestamps` mock provider for tests and air-gapped dev.
#[derive(Debug, Clone)]
pub struct MockOtsProvider {
    /// Fixed anchoring timestamp in Unix seconds.
    pub anchored_at_unix: u64,
    /// Deterministic 16-byte nonce appended during mock commitment.
    pub nonce: [u8; 16],
}

impl MockOtsProvider {
    /// Creates a new deterministic [`MockOtsProvider`].
    #[must_use]
    pub const fn new(anchored_at_unix: u64) -> Self {
        Self {
            anchored_at_unix,
            nonce: [0x4du8; 16],
        }
    }
}

impl AnchorProvider for MockOtsProvider {
    fn provider_id(&self) -> &'static str {
        "opentimestamps-mock"
    }

    fn anchor_root(&self, merkle_root: &[u8; 32]) -> Result<AnchorReceipt, ProofError> {
        let calendar_url = "https://mock.opentimestamps.local";
        let ots_bytes = build_mock_ots_proof(merkle_root, calendar_url, &self.nonce);
        Ok(AnchorReceipt {
            provider: self.provider_id().to_owned(),
            merkle_root_hex: hex::encode(merkle_root),
            external_ref: calendar_url.to_owned(),
            proof_hex: hex::encode(ots_bytes),
            anchored_at_unix: self.anchored_at_unix,
        })
    }

    fn verify_anchor(
        &self,
        merkle_root: &[u8; 32],
        receipt: &AnchorReceipt,
    ) -> Result<(), ProofError> {
        let _ = verify_ots_anchor(merkle_root, receipt)?;
        Ok(())
    }
}

/// Live `OpenTimestamps` calendar client (`POST /digest`) for `$0` Bitcoin anchoring.
#[derive(Debug, Clone)]
pub struct OtsCalendarClient {
    calendar_url: String,
    timeout: Duration,
}

impl Default for OtsCalendarClient {
    fn default() -> Self {
        Self::new(DEFAULT_OTS_CALENDAR)
    }
}

impl OtsCalendarClient {
    /// Creates a new [`OtsCalendarClient`] targeting `calendar_url`.
    #[must_use]
    pub fn new(calendar_url: impl Into<String>) -> Self {
        Self {
            calendar_url: calendar_url.into(),
            timeout: Duration::from_secs(15),
        }
    }
}

impl AnchorProvider for OtsCalendarClient {
    fn provider_id(&self) -> &'static str {
        "opentimestamps"
    }

    fn anchor_root(&self, merkle_root: &[u8; 32]) -> Result<AnchorReceipt, ProofError> {
        let url = format!("{}/digest", self.calendar_url.trim_end_matches('/'));
        let agent = ureq::AgentBuilder::new().timeout(self.timeout).build();
        let response = agent
            .post(&url)
            .set("Content-Type", "application/x-www-form-urlencoded")
            .set("Accept", "application/vnd.opentimestamps.v1")
            .send_bytes(merkle_root)
            .map_err(|e| ProofError::Provider(format!("OTS calendar request failed: {e}")))?;

        let mut calendar_bytes = Vec::new();
        response
            .into_reader()
            .take(64 * 1024)
            .read_to_end(&mut calendar_bytes)
            .map_err(|e| ProofError::Provider(format!("failed to read OTS response: {e}")))?;

        let ots_file = wrap_ots_file(merkle_root, &calendar_bytes);
        let anchored_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        Ok(AnchorReceipt {
            provider: self.provider_id().to_owned(),
            merkle_root_hex: hex::encode(merkle_root),
            external_ref: self.calendar_url.clone(),
            proof_hex: hex::encode(ots_file),
            anchored_at_unix,
        })
    }

    fn verify_anchor(
        &self,
        merkle_root: &[u8; 32],
        receipt: &AnchorReceipt,
    ) -> Result<(), ProofError> {
        let _ = verify_ots_anchor(merkle_root, receipt)?;
        Ok(())
    }
}

fn encode_varuint(mut val: usize, out: &mut Vec<u8>) {
    loop {
        let byte = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn decode_varuint(input: &[u8]) -> Result<(usize, &[u8]), ProofError> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (idx, &byte) in input.iter().enumerate() {
        let part = usize::from(byte & 0x7f);
        let shifted = part
            .checked_shl(shift)
            .ok_or_else(|| ProofError::Provider("varuint overflow".to_owned()))?;
        val |= shifted;
        if byte & 0x80 == 0 {
            return Ok((val, &input[idx + 1..]));
        }
        shift += 7;
        if shift >= usize::BITS {
            return Err(ProofError::Provider("varuint too large".to_owned()));
        }
    }
    Err(ProofError::Provider("truncated varuint".to_owned()))
}
