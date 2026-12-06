use proof_core::{DualDigest, Ed25519Signer, ProofError};
use proof_nda::{
    canonicalize_nda_text, hash_nda_template, hash_party_id, NdaDraft, NdaReceipt,
    NDA_SCHEMA_VERSION_V1,
};

fn test_signer() -> Ed25519Signer {
    let mut seed = [0x33u8; 32];
    Ed25519Signer::from_seed_bytes("nda-key-01", &mut seed)
}

#[test]
fn canonicalize_normalizes_line_endings_and_trailing_spaces() {
    let windows = "\r\nMutual NDA   \r\nClause 1: Confidentiality.\t \r\n\r\n";
    let unix = "Mutual NDA\nClause 1: Confidentiality.";

    assert_eq!(canonicalize_nda_text(windows), unix);
    assert_eq!(hash_nda_template(windows), hash_nda_template(unix));
}

#[test]
fn nda_receipt_roundtrip_and_offline_verification() {
    let signer = test_signer();
    let artifact = DualDigest::from_bytes(b"confidential-film-treatment-v1");
    let nda_text = "Mutual Non-Disclosure Agreement\nArticle 1: Zero unauthorized disclosure.";

    let creator_hash = hash_party_id("tenant-warsha-salt", "creator@example.com");
    let viewer_hash = hash_party_id("tenant-warsha-salt", "investor@example.com");
    assert_ne!(creator_hash, viewer_hash);
    assert_eq!(creator_hash.len(), 64);

    let receipt = NdaReceipt::issue(
        NdaDraft {
            receipt_id: "nda_01J00000000000000000000001".to_owned(),
            creator_hash,
            viewer_hash,
            artifact_digest: artifact.clone(),
            nda_hash: hash_nda_template(nda_text),
            signed_at_unix: 1_765_001_000,
        },
        &signer,
    )
    .expect("NDA receipt issues cleanly");

    let json = receipt.to_canonical_json().expect("serializes");
    assert!(!json.contains("creator@example.com"));
    assert!(!json.contains("investor@example.com"));

    let parsed = NdaReceipt::from_json(&json).expect("deserializes");
    assert_eq!(parsed.schema_version, NDA_SCHEMA_VERSION_V1);
    parsed
        .verify_offline(Some(&artifact), Some(nda_text))
        .expect("offline verification succeeds");
}

#[test]
fn nda_receipt_rejects_tampered_fields_and_wrong_bindings() {
    let signer = test_signer();
    let artifact = DualDigest::from_bytes(b"secret-design-doc");
    let nda_text = "Standard Mutual NDA v1";

    let receipt = NdaReceipt::issue(
        NdaDraft {
            receipt_id: "nda_01J00000000000000000000002".to_owned(),
            creator_hash: hash_party_id("salt", "alice"),
            viewer_hash: hash_party_id("salt", "bob"),
            artifact_digest: artifact.clone(),
            nda_hash: hash_nda_template(nda_text),
            signed_at_unix: 1_765_002_000,
        },
        &signer,
    )
    .expect("issues cleanly");

    // Wrong NDA text
    assert_eq!(
        receipt.verify_offline(Some(&artifact), Some("Tampered NDA v2")),
        Err(ProofError::DigestMismatch)
    );

    // Wrong artifact digest
    let other_artifact = DualDigest::from_bytes(b"other-doc");
    assert_eq!(
        receipt.verify_offline(Some(&other_artifact), Some(nda_text)),
        Err(ProofError::DigestMismatch)
    );

    // Tampered viewer_hash breaks signature
    let mut bad_viewer = receipt;
    bad_viewer.viewer_hash = hash_party_id("salt", "mallory");
    assert!(matches!(
        bad_viewer.verify_offline(None, None),
        Err(ProofError::InvalidSignature(_))
    ));
}
