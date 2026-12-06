use proof_core::ProofError;

/// DER-encoded OID for `id-sha256` (`2.16.840.1.101.3.4.2.1`): `06 09 60 86 48 01 65 03 04 02 01`.
pub const OID_SHA256_DER: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

/// DER-encoded `AlgorithmIdentifier` for SHA-256 with NULL parameters.
pub const ALG_ID_SHA256_DER: &[u8] = &[
    0x30, 0x0d, // SEQUENCE (13 bytes)
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // id-sha256
    0x05, 0x00, // NULL
];

/// Builds a spec-compliant RFC 3161 DER `TimeStampReq` for a 32-byte `SHA-256` digest.
#[must_use]
pub fn build_timestamp_req(
    sha256_digest: &[u8; 32],
    nonce: Option<u64>,
    cert_req: bool,
) -> Vec<u8> {
    // version INTEGER ::= 1
    let version = der_integer_u64(1);

    // messageImprint MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage }
    let mut imprint_body = Vec::with_capacity(ALG_ID_SHA256_DER.len() + 2 + 32);
    imprint_body.extend_from_slice(ALG_ID_SHA256_DER);
    imprint_body.extend_from_slice(&der_octet_string(sha256_digest));
    let message_imprint = der_tlv(0x30, &imprint_body);

    let mut req_body = Vec::with_capacity(version.len() + message_imprint.len() + 16);
    req_body.extend_from_slice(&version);
    req_body.extend_from_slice(&message_imprint);

    if let Some(n) = nonce {
        req_body.extend_from_slice(&der_integer_u64(n));
    }

    if cert_req {
        // certReq BOOLEAN DEFAULT FALSE -> TRUE = 01 01 FF
        req_body.extend_from_slice(&[0x01, 0x01, 0xff]);
    }

    der_tlv(0x30, &req_body)
}

/// Builds a minimal deterministic RFC 3161 DER `TimeStampResp` embedding `PKIStatusInfo`
/// and a `TSTInfo`-shaped `ContentInfo` containing the `messageImprint` and `issued_at_unix`.
///
/// Used by [`crate::MockTsa`] for offline unit/integration testing without external CAs.
#[must_use]
pub fn build_mock_timestamp_resp(
    sha256_digest: &[u8; 32],
    pki_status: u64,
    issued_at_unix: u64,
) -> Vec<u8> {
    // PKIStatusInfo ::= SEQUENCE { status INTEGER }
    let status_info = der_tlv(0x30, &der_integer_u64(pki_status));

    if pki_status > 1 {
        return der_tlv(0x30, &status_info);
    }

    // Minimal TSTInfo-like payload inside ContentInfo:
    // SEQUENCE { version(1), messageImprint, genTime(INTEGER unix) }
    let mut imprint_body = Vec::with_capacity(ALG_ID_SHA256_DER.len() + 34);
    imprint_body.extend_from_slice(ALG_ID_SHA256_DER);
    imprint_body.extend_from_slice(&der_octet_string(sha256_digest));
    let message_imprint = der_tlv(0x30, &imprint_body);

    let mut tst_info_body = Vec::new();
    tst_info_body.extend_from_slice(&der_integer_u64(1));
    tst_info_body.extend_from_slice(&message_imprint);
    tst_info_body.extend_from_slice(&der_integer_u64(issued_at_unix));
    let tst_info = der_tlv(0x30, &tst_info_body);

    // ContentInfo ::= SEQUENCE { contentType OID(1.2.840.113549.1.7.2 signedData), [0] EXPLICIT OCTET STRING }
    let oid_signed_data: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
    ];
    let wrapped_content = der_tlv(0xa0, &der_octet_string(&tst_info));
    let mut content_info_body = Vec::with_capacity(oid_signed_data.len() + wrapped_content.len());
    content_info_body.extend_from_slice(oid_signed_data);
    content_info_body.extend_from_slice(&wrapped_content);
    let content_info = der_tlv(0x30, &content_info_body);

    let mut resp_body = Vec::with_capacity(status_info.len() + content_info.len());
    resp_body.extend_from_slice(&status_info);
    resp_body.extend_from_slice(&content_info);
    der_tlv(0x30, &resp_body)
}

/// Summary of a parsed and validated RFC 3161 `TimeStampResp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTsaResponse {
    /// RFC 3161 `PKIStatus` (`0 = granted`, `1 = grantedWithMods`).
    pub pki_status: u64,
    /// Total byte length of the `timeStampToken` `ContentInfo`.
    pub token_len: usize,
}

/// Parses an RFC 3161 DER `TimeStampResp`, verifies that `PKIStatus` is `0` (`granted`)
/// or `1` (`grantedWithMods`), confirms a `timeStampToken` is present, and verifies that
/// the embedded `SHA-256` `MessageImprint` matches `expected_sha256`.
///
/// # Errors
/// Returns [`ProofError::Provider`] or [`ProofError::DigestMismatch`] if the DER structure
/// is malformed, the TSA rejected the request, or the embedded digest does not match.
pub fn verify_timestamp_resp(
    resp_der: &[u8],
    expected_sha256: &[u8; 32],
) -> Result<ParsedTsaResponse, ProofError> {
    let (pki_status, token_der) = extract_timestamp_token_der(resp_der)?;
    verify_imprint_in_bytes(token_der, expected_sha256)?;

    Ok(ParsedTsaResponse {
        pki_status,
        token_len: token_der.len(),
    })
}

/// Validates outer DER `TimeStampResp` + `PKIStatus` (`0`/`1`) and returns
/// `(pki_status, raw_content_info_der)` for cryptographic CMS verification.
pub(crate) fn extract_timestamp_token_der(resp_der: &[u8]) -> Result<(u64, &[u8]), ProofError> {
    let (tag, body, rest) = read_der_tlv(resp_der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(ProofError::Provider(
            "invalid TimeStampResp: expected single top-level DER SEQUENCE".to_owned(),
        ));
    }

    // 1. PKIStatusInfo ::= SEQUENCE { status INTEGER, ... }
    let (status_tag, status_body, after_status) = read_der_tlv(body)?;
    if status_tag != 0x30 {
        return Err(ProofError::Provider(
            "invalid TimeStampResp: PKIStatusInfo must be SEQUENCE".to_owned(),
        ));
    }
    let (int_tag, int_bytes, _) = read_der_tlv(status_body)?;
    if int_tag != 0x02 || int_bytes.is_empty() || int_bytes.len() > 8 {
        return Err(ProofError::Provider(
            "invalid TimeStampResp: PKIStatus must be valid INTEGER".to_owned(),
        ));
    }
    let pki_status = decode_der_u64(int_bytes)?;
    if pki_status > 1 {
        return Err(ProofError::Provider(format!(
            "TSA rejected request with PKIStatus={pki_status}"
        )));
    }

    // 2. timeStampToken ContentInfo ::= SEQUENCE { ... }
    let (token_tag, _token_body, trailing) = read_der_tlv(after_status)?;
    if token_tag != 0x30 || !trailing.is_empty() {
        return Err(ProofError::Provider(
            "invalid TimeStampResp: missing or malformed timeStampToken ContentInfo".to_owned(),
        ));
    }

    Ok((pki_status, after_status))
}

/// Checks that `haystack` (a `TSTInfo` or `ContentInfo` DER buffer) embeds a
/// `SHA-256` `MessageImprint` matching `expected_sha256`.
pub(crate) fn verify_imprint_in_bytes(
    haystack: &[u8],
    expected_sha256: &[u8; 32],
) -> Result<(), ProofError> {
    let expected_octet = der_octet_string(expected_sha256);
    let mut imprint_with_null = Vec::with_capacity(ALG_ID_SHA256_DER.len() + expected_octet.len());
    imprint_with_null.extend_from_slice(ALG_ID_SHA256_DER);
    imprint_with_null.extend_from_slice(&expected_octet);

    let alg_no_null = der_tlv(0x30, OID_SHA256_DER);
    let mut imprint_no_null = Vec::with_capacity(alg_no_null.len() + expected_octet.len());
    imprint_no_null.extend_from_slice(&alg_no_null);
    imprint_no_null.extend_from_slice(&expected_octet);

    let has_imprint = contains_subslice(haystack, &imprint_with_null)
        || contains_subslice(haystack, &imprint_no_null);
    if !has_imprint {
        return Err(ProofError::DigestMismatch);
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    encode_der_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let first_nonzero = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let slice = &raw[first_nonzero..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if let Ok(short) = u8::try_from(len) {
        if short < 0x80 {
            out.push(short);
            return;
        }
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let len_bytes = &bytes[first..];
    let count = u8::try_from(len_bytes.len()).unwrap_or(8);
    out.push(0x80 | count);
    out.extend_from_slice(len_bytes);
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), ProofError> {
    if input.len() < 2 {
        return Err(ProofError::Provider("truncated DER TLV".to_owned()));
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7f);
        if num_bytes == 0 || num_bytes > std::mem::size_of::<usize>() || input.len() < 2 + num_bytes
        {
            return Err(ProofError::Provider(
                "invalid DER long-form length".to_owned(),
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + num_bytes)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| ProofError::Provider("DER length overflow".to_owned()))?;
    if end > input.len() {
        return Err(ProofError::Provider(
            "DER element exceeds input buffer".to_owned(),
        ));
    }

    Ok((tag, &input[header_len..end], &input[end..]))
}

fn decode_der_u64(bytes: &[u8]) -> Result<u64, ProofError> {
    if bytes.is_empty() || (bytes[0] & 0x80 != 0) {
        return Err(ProofError::Provider(
            "negative or empty DER integer".to_owned(),
        ));
    }
    let mut val = 0u64;
    for &b in bytes {
        val = val
            .checked_shl(8)
            .ok_or_else(|| ProofError::Provider("DER integer overflow".to_owned()))?
            | u64::from(b);
    }
    Ok(val)
}
