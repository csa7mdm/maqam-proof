use proof_core::{DualDigest, ProofError, TimestampAuthority};
use proof_tsa::{
    build_mock_timestamp_resp, build_timestamp_req, verify_timestamp_resp, verify_timestamp_token,
    HttpTsaClient, MockTsa,
};

#[test]
fn build_timestamp_req_embeds_sha256_oid_and_digest() {
    let digest = DualDigest::from_bytes(b"maqam-tsa-test")
        .sha256_bytes()
        .expect("valid sha256");
    let req = build_timestamp_req(&digest, Some(0x1234_5678), true);

    // Top-level DER SEQUENCE tag
    assert_eq!(req[0], 0x30);
    // Contains raw 32-byte digest
    assert!(req.windows(32).any(|w| w == digest));
    // Ends with certReq = TRUE (01 01 FF)
    assert!(req.ends_with(&[0x01, 0x01, 0xff]));
}

#[test]
fn mock_tsa_issues_and_verifies_offline() {
    let digest = DualDigest::from_bytes(b"legal-contract-v1")
        .sha256_bytes()
        .expect("valid sha256");
    let tsa = MockTsa::new(1_765_005_000);

    let token = tsa.stamp_sha256(&digest).expect("mock TSA stamps");
    assert_eq!(token.authority, "mock-rfc3161");
    assert_eq!(token.issued_at_unix, 1_765_005_000);

    tsa.verify_token(&digest, &token)
        .expect("mock TSA verifies");
    verify_timestamp_token(&digest, &token).expect("standalone verifier succeeds");

    // Wrong digest must fail with DigestMismatch
    let other = DualDigest::from_bytes(b"different-contract")
        .sha256_bytes()
        .expect("valid sha256");
    assert_eq!(
        verify_timestamp_token(&other, &token),
        Err(ProofError::DigestMismatch)
    );
}

#[test]
fn rejected_pki_status_and_truncated_der_are_rejected() {
    let digest = [0x55u8; 32];
    let rejected = build_mock_timestamp_resp(&digest, 2, 1_765_005_000);
    assert!(matches!(
        verify_timestamp_resp(&rejected, &digest),
        Err(ProofError::Provider(_))
    ));

    let truncated = &[0x30, 0x10, 0x02, 0x01];
    assert!(matches!(
        verify_timestamp_resp(truncated, &digest),
        Err(ProofError::Provider(_))
    ));
}

#[test]
#[ignore = "opt-in live network smoke test against public FreeTSA"]
fn live_freetsa_smoke_test() {
    let digest = DualDigest::from_bytes(b"maqam-proof-live-freetsa-smoke")
        .sha256_bytes()
        .expect("valid sha256");
    let client = HttpTsaClient::freetsa();
    let token = client
        .stamp_sha256(&digest)
        .expect("FreeTSA responds with valid RFC 3161 token");
    client
        .verify_token(&digest, &token)
        .expect("FreeTSA token verifies offline");
}
