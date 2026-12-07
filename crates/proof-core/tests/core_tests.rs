use proof_core::{
    hash_leaf, hash_node, verify_receipts_batch, DigestHasher, DualDigest, Ed25519Signer,
    MerkleTree, ProofError, ProofReceipt, ProofSide, ReceiptDraft, SignatureAlgorithm, Signer,
    SCHEMA_VERSION_V1,
};

fn deterministic_signer(seed_byte: u8) -> Ed25519Signer {
    let mut seed = [seed_byte; 32];
    let signer = Ed25519Signer::from_seed_bytes(format!("key-{seed_byte:02x}"), &mut seed);
    assert_eq!(seed, [0u8; 32], "seed buffer must be zeroized after load");
    signer
}

#[test]
fn dual_digest_streaming_matches_oneshot() {
    let payload = b"Maqam Proof zero-knowledge artifact payload - screenplay draft v1";
    let oneshot = DualDigest::from_bytes(payload);

    let mut hasher = DigestHasher::new();
    hasher.update(&payload[..17]);
    hasher.update(&payload[17..41]);
    hasher.update(&payload[41..]);
    let streamed = hasher.finalize();

    assert_eq!(oneshot, streamed);
    assert_eq!(oneshot.sha256.len(), 64);
    assert_eq!(oneshot.blake3.len(), 64);
    assert!(oneshot.validate().is_ok());
}

#[test]
fn empty_merkle_tree_is_rejected() {
    let empty: Vec<&[u8]> = Vec::new();
    let err = MerkleTree::from_leaves(&empty).unwrap_err();
    assert_eq!(err, ProofError::EmptyTree);
}

#[test]
fn merkle_domain_separation_prevents_second_preimage() {
    // Attempt to forge an interior node as a leaf by concatenating two 32-byte hashes.
    let left = hash_leaf(b"leaf-a");
    let right = hash_leaf(b"leaf-b");
    let mut concatenated = [0u8; 64];
    concatenated[..32].copy_from_slice(&left);
    concatenated[32..].copy_from_slice(&right);

    let node_hash = hash_node(&left, &right);
    let leaf_of_concat = hash_leaf(&concatenated);
    assert_ne!(
        node_hash, leaf_of_concat,
        "RFC 6962 0x00/0x01 domain separation must make leaf(l||r) != node(l, r)"
    );
}

#[test]
fn merkle_tree_sizes_from_1_to_10000_leaves() {
    let sizes = [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 31, 64, 100, 1_000, 10_000];

    for size in sizes {
        let leaves: Vec<[u8; 8]> = (0..size).map(|i| (i as u64).to_be_bytes()).collect();
        let tree = MerkleTree::from_leaves(&leaves).expect("non-empty tree must build");
        assert_eq!(tree.leaf_count(), size);

        // Verify first, middle, last, and deterministic strided indices.
        let mut indices = vec![0, size - 1, size / 2];
        if size > 10 {
            indices.push(size / 3);
            indices.push((size * 2) / 3);
        }
        indices.sort_unstable();
        indices.dedup();

        for idx in indices {
            let proof = tree.prove(idx).expect("index in range must prove");
            proof
                .verify_leaf_bytes(&leaves[idx])
                .expect("valid proof must verify");
        }

        // Out-of-bounds index must fail cleanly.
        let oob = tree.prove(size).unwrap_err();
        assert_eq!(
            oob,
            ProofError::IndexOutOfBounds {
                index: size,
                leaf_count: size
            }
        );
    }
}

#[test]
fn merkle_proof_detects_tampered_leaf_sibling_side_and_root() {
    let leaves: Vec<Vec<u8>> = (0..13u32)
        .map(|i| format!("artifact-{i}").into_bytes())
        .collect();
    let tree = MerkleTree::from_leaves(&leaves).expect("tree builds");
    let proof = tree.prove(5).expect("proof builds");

    // 1. Wrong leaf bytes
    assert!(matches!(
        proof.verify_leaf_bytes(b"artifact-999"),
        Err(ProofError::InvalidMerkleProof(_))
    ));

    // 2. Tampered sibling hash
    let mut bad_sibling = proof.clone();
    bad_sibling.path[0].hash = "00".repeat(32);
    assert!(matches!(
        bad_sibling.verify(),
        Err(ProofError::InvalidMerkleProof(_))
    ));

    // 3. Flipped sibling side
    let mut bad_side = proof.clone();
    bad_side.path[0].side = match bad_side.path[0].side {
        ProofSide::Left => ProofSide::Right,
        ProofSide::Right => ProofSide::Left,
    };
    assert!(matches!(
        bad_side.verify(),
        Err(ProofError::InvalidMerkleProof(_))
    ));

    // 4. Tampered root
    let mut bad_root = proof.clone();
    bad_root.root = "ff".repeat(32);
    assert!(matches!(
        bad_root.verify(),
        Err(ProofError::InvalidMerkleProof(_))
    ));

    // 5. Truncated path
    let mut truncated = proof;
    truncated.path.pop();
    assert!(matches!(
        truncated.verify(),
        Err(ProofError::InvalidMerkleProof(_))
    ));
}

#[test]
fn ltv_receipt_issue_verify_roundtrip_and_determinism() {
    let signer = deterministic_signer(0x42);
    let artifacts = [
        b"warsha-project-alpha-v1".as_slice(),
        b"warsha-screenplay-ep01".as_slice(),
        b"maqam-architecture-spec".as_slice(),
    ];

    let digests: Vec<DualDigest> = artifacts
        .iter()
        .map(|a| DualDigest::from_bytes(a))
        .collect();
    let leaf_payloads: Vec<[u8; 64]> = digests
        .iter()
        .map(|d| d.canonical_leaf_bytes().expect("valid digest"))
        .collect();
    let tree = MerkleTree::from_leaves(&leaf_payloads).expect("tree builds");
    let proof = tree.prove(1).expect("proof for index 1");

    let receipt_a = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_01J00000000000000000000001".to_owned(),
            created_at_unix: 1_765_000_000,
            digest: digests[1].clone(),
            merkle: Some(proof.clone()),
            anchors: Vec::new(),
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        &signer,
    )
    .expect("receipt issuance succeeds");

    let receipt_b = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_01J00000000000000000000001".to_owned(),
            created_at_unix: 1_765_000_000,
            digest: digests[1].clone(),
            merkle: Some(proof),
            anchors: Vec::new(),
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        &signer,
    )
    .expect("second deterministic issuance succeeds");

    let json_a = receipt_a.to_canonical_json().expect("serializes");
    let json_b = receipt_b.to_canonical_json().expect("serializes");
    assert_eq!(
        json_a, json_b,
        "canonical LTV JSON and Ed25519 signature must be 100% deterministic"
    );

    let parsed = ProofReceipt::from_json(&json_a).expect("deserializes");
    assert_eq!(parsed.schema_version, SCHEMA_VERSION_V1);
    parsed
        .verify_offline(Some(&digests[1]))
        .expect("offline verification succeeds");
}

#[test]
fn ltv_receipt_rejects_tampering_wrong_key_and_pqc_stub() {
    let signer = deterministic_signer(0x11);
    let wrong_signer = deterministic_signer(0x22);
    let digest = DualDigest::from_bytes(b"confidential-source-code");

    let receipt = ProofReceipt::issue(
        ReceiptDraft {
            receipt_id: "rcpt_01J00000000000000000000002".to_owned(),
            created_at_unix: 1_765_000_123,
            digest: digest.clone(),
            merkle: None,
            anchors: Vec::new(),
            timestamps: Vec::new(),
            provenance: Vec::new(),
        },
        &signer,
    )
    .expect("issues cleanly");

    // 1. Expected digest mismatch
    let other_digest = DualDigest::from_bytes(b"different-file");
    assert_eq!(
        receipt.verify_offline(Some(&other_digest)),
        Err(ProofError::DigestMismatch)
    );

    // 2. Tampered timestamp breaks signature
    let mut bad_time = receipt.clone();
    bad_time.created_at_unix += 1;
    assert!(matches!(
        bad_time.verify_offline(Some(&digest)),
        Err(ProofError::InvalidSignature(_))
    ));

    // 3. Swapped public key fails verification
    let mut wrong_key = receipt.clone();
    wrong_key.signature.public_key_hex = wrong_signer.public_key_hex();
    assert!(matches!(
        wrong_key.verify_offline(Some(&digest)),
        Err(ProofError::InvalidSignature(_))
    ));

    // 4. Unsupported schema version
    let mut bad_schema = receipt.clone();
    bad_schema.schema_version = "mproof.v99".to_owned();
    assert!(matches!(
        bad_schema.verify_offline(None),
        Err(ProofError::UnsupportedSchemaVersion(_))
    ));

    // 5. Phase 2/3 PQC slot returns explicit UnsupportedAlgorithm
    let mut pqc_receipt = receipt;
    pqc_receipt.signature.alg = SignatureAlgorithm::MlDsa65;
    assert_eq!(
        pqc_receipt.verify_offline(None),
        Err(ProofError::UnsupportedAlgorithm("ml-dsa-65".to_owned()))
    );
}

#[test]
fn signer_debug_redacts_secret_material() {
    let signer = deterministic_signer(0xAB);
    let debug_str = format!("{signer:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("abababab"));
}

#[test]
fn batch_receipt_verification_accepts_valid_and_rejects_tampered_or_pqc() {
    assert!(verify_receipts_batch(&[]).is_ok());

    let signer = deterministic_signer(0x55);
    let mut receipts = Vec::with_capacity(16);
    for i in 0..16u64 {
        let digest = DualDigest::from_bytes(format!("batch-item-{i}").as_bytes());
        let r = ProofReceipt::issue(
            ReceiptDraft {
                receipt_id: format!("rcpt_batch_{i}"),
                created_at_unix: 1_765_080_000 + i,
                digest,
                merkle: None,
                anchors: Vec::new(),
                timestamps: Vec::new(),
                provenance: Vec::new(),
            },
            &signer,
        )
        .expect("issues");
        receipts.push(r);
    }

    verify_receipts_batch(&receipts).expect("valid batch of 16 receipts must pass");

    let mut tampered = receipts.clone();
    tampered[7].created_at_unix += 1;
    assert!(matches!(
        verify_receipts_batch(&tampered),
        Err(ProofError::InvalidSignature(_))
    ));

    let mut pqc = receipts.clone();
    pqc[3].signature.alg = SignatureAlgorithm::MlDsa65;
    assert_eq!(
        verify_receipts_batch(&pqc),
        Err(ProofError::UnsupportedAlgorithm("ml-dsa-65".to_owned()))
    );

    // Small-order / weak Ed25519 identity point (01 00..00) MUST be rejected in batch mode
    let mut weak_key = receipts;
    weak_key[0].signature.public_key_hex = format!("01{}", "00".repeat(31));
    assert!(matches!(
        verify_receipts_batch(&weak_key),
        Err(ProofError::InvalidSignature(_))
    ));
}

#[test]
fn rfc6962_consistency_proofs_across_power_and_non_power_boundaries() {
    let leaves: Vec<[u8; 4]> = (0..257u32).map(u32::to_be_bytes).collect();
    let pairs = [
        (1usize, 1usize),
        (1, 7),
        (2, 5),
        (3, 8),
        (4, 4),
        (4, 9),
        (7, 16),
        (15, 33),
        (100, 257),
    ];

    for (first_size, second_size) in pairs {
        let first_tree = MerkleTree::from_leaves(&leaves[..first_size]).expect("first tree");
        let second_tree = MerkleTree::from_leaves(&leaves[..second_size]).expect("second tree");
        let proof = second_tree
            .prove_consistency(first_size)
            .expect("consistency proof");

        proof
            .verify(&first_tree.root(), &second_tree.root())
            .expect("valid consistency proof must verify");

        // Tampered first root must fail
        let mut bad_first = first_tree.root();
        bad_first[0] ^= 0xff;
        assert!(matches!(
            proof.verify(&bad_first, &second_tree.root()),
            Err(ProofError::InvalidMerkleProof(_))
        ));

        // Tampered proof node (when non-empty) must fail
        if !proof.path.is_empty() {
            let mut bad_proof = proof.clone();
            bad_proof.path[0] = "00".repeat(32);
            assert!(matches!(
                bad_proof.verify(&first_tree.root(), &second_tree.root()),
                Err(ProofError::InvalidMerkleProof(_))
            ));
        }
    }

    // Invalid bounds rejected
    let t = MerkleTree::from_leaves(&leaves[..8]).expect("tree");
    assert!(matches!(
        t.prove_consistency(0),
        Err(ProofError::InvalidMerkleProof(_))
    ));
    assert!(matches!(
        t.prove_consistency(9),
        Err(ProofError::InvalidMerkleProof(_))
    ));
}
