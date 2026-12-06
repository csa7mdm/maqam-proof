use proof_core::{AnchorProvider, MerkleTree, ProofError};
use proof_ots::{verify_ots_anchor, verify_ots_bytes, MockOtsProvider};

#[test]
fn mock_ots_anchors_merkle_root_and_verifies_offline() {
    let tree =
        MerkleTree::from_leaves(&[b"doc-1".as_slice(), b"doc-2".as_slice()]).expect("tree builds");
    let root = tree.root();

    let provider = MockOtsProvider::new(1_765_010_000);
    let receipt = provider.anchor_root(&root).expect("mock OTS anchors");

    assert_eq!(receipt.provider, "opentimestamps-mock");
    assert_eq!(receipt.merkle_root_hex, tree.root_hex());

    provider
        .verify_anchor(&root, &receipt)
        .expect("provider verifies anchor");
    let verified = verify_ots_anchor(&root, &receipt).expect("standalone verifier succeeds");
    assert_eq!(verified.attestation_kind, "pending-calendar");
    assert_eq!(verified.commitment_hex.len(), 64);
}

#[test]
fn ots_verifier_rejects_wrong_root_and_corrupted_magic() {
    let root = [0x11u8; 32];
    let other_root = [0x22u8; 32];

    let provider = MockOtsProvider::new(1_765_010_000);
    let receipt = provider.anchor_root(&root).expect("anchors");

    assert_eq!(
        verify_ots_anchor(&other_root, &receipt),
        Err(ProofError::DigestMismatch)
    );

    let bad_magic = b"NOT_AN_OTS_FILE_HEADER_AT_ALL_0123456789012345678901234567890123456789";
    assert!(matches!(
        verify_ots_bytes(bad_magic, &root),
        Err(ProofError::Provider(_))
    ));
}
