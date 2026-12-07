use cms::cert::IssuerAndSerialNumber;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
    SignerInfos,
};
use der::asn1::{BitString, ObjectIdentifier, OctetString, SetOfVec, UtcTime};
use der::{Any, Decode, Encode};
use p256::ecdsa::signature::Signer as _;
use proof_core::{DualDigest, ProofError, TimestampAuthority, TimestampToken};
use proof_tsa::{
    build_mock_timestamp_resp, build_timestamp_req, verify_cms_timestamp_resp,
    verify_timestamp_resp, verify_timestamp_token, verify_timestamp_token_with_cert, HttpTsaClient,
    MockTsa,
};
use rand_core::{CryptoRng, RngCore};
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::RsaPrivateKey;
use sha2::{Digest as Sha2Digest, Sha256};
use x509_cert::attr::Attribute;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const OID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

/// Tiny deterministic PRNG for reproducible offline RSA test key generation.
struct DetRng(u64);

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

fn build_test_cert(spki: SubjectPublicKeyInfoOwned, sig_alg_oid: ObjectIdentifier) -> Vec<u8> {
    let alg = AlgorithmIdentifierOwned {
        oid: sig_alg_oid,
        parameters: None,
    };
    let t0 = Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(1_700_000_000)).expect("t0"),
    );
    let t1 = Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(1_900_000_000)).expect("t1"),
    );
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(1u8),
        signature: alg.clone(),
        issuer: Name::default(),
        validity: Validity {
            not_before: t0,
            not_after: t1,
        },
        subject: Name::default(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::from_bytes(&[0u8; 8]).expect("bitstring"),
    };
    cert.to_der().expect("cert der")
}

fn wrap_timestamp_resp(content_info_der: &[u8]) -> Vec<u8> {
    // PKIStatusInfo ::= SEQUENCE { status INTEGER(0) } -> 30 03 02 01 00
    let status_info = [0x30u8, 0x03, 0x02, 0x01, 0x00];
    let body_len = status_info.len() + content_info_der.len();
    let mut out = vec![0x30];
    if body_len < 0x80 {
        out.push(u8::try_from(body_len).expect("len"));
    } else if body_len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(body_len).expect("len"));
    } else {
        out.push(0x82);
        let hi = u8::try_from(body_len >> 8).expect("hi");
        let lo = u8::try_from(body_len & 0xff).expect("lo");
        out.push(hi);
        out.push(lo);
    }
    out.extend_from_slice(&status_info);
    out.extend_from_slice(content_info_der);
    out
}

fn build_signed_cms_resp_opts<F: FnOnce(&[u8]) -> Vec<u8>>(
    artifact_sha256: &[u8; 32],
    sig_alg_oid: ObjectIdentifier,
    econtent_type: ObjectIdentifier,
    tamper_msg_digest: bool,
    signing_cert_v2_hash: Option<[u8; 32]>,
    sign_fn: F,
) -> Vec<u8> {
    let tst_bytes = build_timestamp_req(artifact_sha256, Some(42), false);
    let mut tst_digest: [u8; 32] = Sha256::digest(&tst_bytes).into();
    if tamper_msg_digest {
        tst_digest[0] ^= 0xff;
    }

    let mut ct_vals = SetOfVec::new();
    ct_vals
        .insert(Any::encode_from(&econtent_type).expect("oid any"))
        .expect("insert");
    let ct_attr = Attribute {
        oid: OID_CONTENT_TYPE,
        values: ct_vals,
    };

    let mut md_vals = SetOfVec::new();
    md_vals
        .insert(
            Any::encode_from(&OctetString::new(tst_digest.to_vec()).expect("octet"))
                .expect("md any"),
        )
        .expect("insert");
    let md_attr = Attribute {
        oid: OID_MESSAGE_DIGEST,
        values: md_vals,
    };

    let mut signed_attrs = SetOfVec::new();
    signed_attrs.insert(ct_attr).expect("insert ct");
    signed_attrs.insert(md_attr).expect("insert md");

    if let Some(cert_hash) = signing_cert_v2_hash {
        let mut sc_vals = SetOfVec::new();
        sc_vals
            .insert(
                Any::encode_from(&OctetString::new(cert_hash.to_vec()).expect("cert octet"))
                    .expect("sc any"),
            )
            .expect("insert sc");
        signed_attrs
            .insert(Attribute {
                oid: OID_SIGNING_CERT_V2,
                values: sc_vals,
            })
            .expect("insert sc attr");
    }

    let attrs_der = signed_attrs.to_der().expect("signedAttrs der");
    let sig_bytes = sign_fn(&attrs_der);

    let digest_alg = AlgorithmIdentifierOwned {
        oid: OID_SHA256,
        parameters: None,
    };
    let mut digest_algs = DigestAlgorithmIdentifiers::new();
    digest_algs.insert(digest_alg.clone()).expect("insert alg");

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: Name::default(),
            serial_number: SerialNumber::from(1u8),
        }),
        digest_alg,
        signed_attrs: Some(signed_attrs),
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: sig_alg_oid,
            parameters: None,
        },
        signature: OctetString::new(sig_bytes).expect("sig octet"),
        unsigned_attrs: None,
    };
    let mut si_set = SetOfVec::new();
    si_set.insert(signer_info).expect("insert signer");
    let signer_infos = SignerInfos(si_set);

    let signed_data = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: digest_algs,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type,
            econtent: Some(
                Any::encode_from(&OctetString::new(tst_bytes).expect("tst octet")).expect("any"),
            ),
        },
        certificates: None,
        crls: None,
        signer_infos,
    };

    let ci = ContentInfo {
        content_type: OID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).expect("sd any"),
    };
    wrap_timestamp_resp(&ci.to_der().expect("ci der"))
}

fn build_signed_cms_resp<F: FnOnce(&[u8]) -> Vec<u8>>(
    artifact_sha256: &[u8; 32],
    sig_alg_oid: ObjectIdentifier,
    tamper_msg_digest: bool,
    sign_fn: F,
) -> Vec<u8> {
    build_signed_cms_resp_opts(
        artifact_sha256,
        sig_alg_oid,
        OID_TST_INFO,
        tamper_msg_digest,
        None,
        sign_fn,
    )
}

#[test]
fn build_timestamp_req_embeds_sha256_oid_and_digest() {
    let digest = DualDigest::from_bytes(b"maqam-tsa-test")
        .sha256_bytes()
        .expect("valid sha256");
    let req = build_timestamp_req(&digest, Some(0x1234_5678), true);
    assert_eq!(req[0], 0x30);
    assert!(req.windows(32).any(|w| w == digest));
    assert!(req.ends_with(&[0x01, 0x01, 0xff]));
}

#[test]
fn mock_tsa_issues_and_verifies_offline() {
    let digest = DualDigest::from_bytes(b"legal-contract-v1")
        .sha256_bytes()
        .expect("valid sha256");
    let tsa = MockTsa::new(1_765_005_000);
    let token = tsa.stamp_sha256(&digest).expect("mock TSA stamps");
    tsa.verify_token(&digest, &token)
        .expect("mock TSA verifies");
    verify_timestamp_token(&digest, &token).expect("standalone verifier succeeds");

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
fn cms_x509_ecdsa_p256_cryptographic_verification_and_tamper_rejection() {
    let sk = p256::ecdsa::SigningKey::from_bytes(&[0x17u8; 32].into()).expect("p256 key");
    let other_sk = p256::ecdsa::SigningKey::from_bytes(&[0x29u8; 32].into()).expect("other key");
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&OID_PRIME256V1).expect("curve oid")),
        },
        subject_public_key: BitString::from_bytes(
            sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .expect("pk bitstring"),
    };
    let other_spki = SubjectPublicKeyInfoOwned {
        algorithm: spki.algorithm.clone(),
        subject_public_key: BitString::from_bytes(
            other_sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .expect("other pk"),
    };
    let cert_der = build_test_cert(spki, OID_ECDSA_SHA256);
    let wrong_cert_der = build_test_cert(other_spki, OID_ECDSA_SHA256);

    let digest = DualDigest::from_bytes(b"egypt-itida-court-evidence")
        .sha256_bytes()
        .expect("sha256");

    // 1. Valid ECDSA P-256 CMS SignedData passes
    let resp_der = build_signed_cms_resp(&digest, OID_ECDSA_SHA256, false, |msg| {
        let sig: p256::ecdsa::DerSignature = sk.sign(msg);
        sig.as_bytes().to_vec()
    });
    let verified =
        verify_cms_timestamp_resp(&resp_der, &digest, &cert_der).expect("valid CMS verifies");
    assert_eq!(verified.key_algorithm, "ecdsa-p256");

    // 2. Wrapper verify_timestamp_token_with_cert passes & rejects wrong cert
    let token = TimestampToken {
        authority: "test-p256-tsa".to_owned(),
        hash_alg: "sha256".to_owned(),
        der_token_hex: hex::encode(&resp_der),
        issued_at_unix: 1_765_070_000,
    };
    verify_timestamp_token_with_cert(&digest, &token, &cert_der).expect("wrapper verifies");
    assert!(matches!(
        verify_timestamp_token_with_cert(&digest, &token, &wrong_cert_der),
        Err(ProofError::InvalidSignature(_))
    ));

    // 3. Tampered messageDigest inside signedAttrs fails
    let bad_md_resp = build_signed_cms_resp(&digest, OID_ECDSA_SHA256, true, |msg| {
        let sig: p256::ecdsa::DerSignature = sk.sign(msg);
        sig.as_bytes().to_vec()
    });
    assert!(matches!(
        verify_cms_timestamp_resp(&bad_md_resp, &digest, &cert_der),
        Err(ProofError::InvalidSignature(_))
    ));

    // 4. Wrong artifact digest fails with DigestMismatch
    let other_digest = DualDigest::from_bytes(b"tampered-file")
        .sha256_bytes()
        .expect("sha256");
    assert_eq!(
        verify_cms_timestamp_resp(&resp_der, &other_digest, &cert_der),
        Err(ProofError::DigestMismatch)
    );

    // 5. CAdES signingCertificateV2 matching pinned cert passes; mismatched hash fails
    let cert_hash: [u8; 32] = Sha256::digest(&cert_der).into();
    let cades_ok = build_signed_cms_resp_opts(
        &digest,
        OID_ECDSA_SHA256,
        OID_TST_INFO,
        false,
        Some(cert_hash),
        |msg| {
            let sig: p256::ecdsa::DerSignature = sk.sign(msg);
            sig.as_bytes().to_vec()
        },
    );
    verify_cms_timestamp_resp(&cades_ok, &digest, &cert_der).expect("CAdES cert hash passes");

    let cades_bad = build_signed_cms_resp_opts(
        &digest,
        OID_ECDSA_SHA256,
        OID_TST_INFO,
        false,
        Some([0xffu8; 32]),
        |msg| {
            let sig: p256::ecdsa::DerSignature = sk.sign(msg);
            sig.as_bytes().to_vec()
        },
    );
    assert!(matches!(
        verify_cms_timestamp_resp(&cades_bad, &digest, &cert_der),
        Err(ProofError::InvalidSignature(_))
    ));

    // 6. Cross-protocol confusion: non-TSTInfo eContentType MUST be rejected
    let wrong_ct =
        build_signed_cms_resp_opts(&digest, OID_ECDSA_SHA256, OID_DATA, false, None, |msg| {
            let sig: p256::ecdsa::DerSignature = sk.sign(msg);
            sig.as_bytes().to_vec()
        });
    assert!(matches!(
        verify_cms_timestamp_resp(&wrong_ct, &digest, &cert_der),
        Err(ProofError::InvalidSignature(_))
    ));
}

#[test]
fn cms_x509_rsa_pkcs1v15_sha256_cryptographic_verification() {
    let mut rng = DetRng(0xDEAD_BEEF_CAFE_BABEu64);
    let priv_key = RsaPrivateKey::new(&mut rng, 1024).expect("deterministic test RSA key");
    let spki_der = priv_key
        .to_public_key()
        .to_public_key_der()
        .expect("rsa spki der");
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes()).expect("spki");
    let cert_der = build_test_cert(spki, OID_RSA_SHA256);

    let mut other_rng = DetRng(0x1234_5678_9ABC_DEF1u64);
    let wrong_priv = RsaPrivateKey::new(&mut other_rng, 1024).expect("wrong rsa key");
    let wrong_spki_der = wrong_priv
        .to_public_key()
        .to_public_key_der()
        .expect("wrong spki");
    let wrong_cert = build_test_cert(
        SubjectPublicKeyInfoOwned::from_der(wrong_spki_der.as_bytes()).expect("spki"),
        OID_RSA_SHA256,
    );

    let digest = DualDigest::from_bytes(b"freetsa-itida-rsa-evidence")
        .sha256_bytes()
        .expect("sha256");
    let signing_key = RsaSigningKey::<Sha256>::new(priv_key);

    let resp_der = build_signed_cms_resp(&digest, OID_RSA_SHA256, false, |msg| {
        use rsa::signature::{SignatureEncoding, Signer};
        signing_key.sign(msg).to_bytes().to_vec()
    });

    let verified =
        verify_cms_timestamp_resp(&resp_der, &digest, &cert_der).expect("RSA CMS verifies");
    assert_eq!(verified.key_algorithm, "rsa-pkcs1v15");

    // Wrong pinned RSA cert MUST fail
    assert!(matches!(
        verify_cms_timestamp_resp(&resp_der, &digest, &wrong_cert),
        Err(ProofError::InvalidSignature(_))
    ));
}

fn p256_test_cert(sk: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&OID_PRIME256V1).expect("curve")),
        },
        subject_public_key: BitString::from_bytes(
            sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .expect("pk"),
    };
    build_test_cert(spki, OID_ECDSA_SHA256)
}

#[test]
fn cms_x509_multi_signer_info_succeeds_when_second_signer_matches() {
    let untrusted_sk = p256::ecdsa::SigningKey::from_bytes(&[0x41u8; 32].into()).expect("k1");
    let trusted_sk = p256::ecdsa::SigningKey::from_bytes(&[0x52u8; 32].into()).expect("k2");
    let other_sk = p256::ecdsa::SigningKey::from_bytes(&[0x63u8; 32].into()).expect("k3");

    let trusted_cert = p256_test_cert(&trusted_sk);
    let other_cert = p256_test_cert(&other_sk);

    let digest = DualDigest::from_bytes(b"dual-signed-eidas-token")
        .sha256_bytes()
        .expect("sha256");
    let tst_bytes = build_timestamp_req(&digest, Some(77), false);
    let tst_digest: [u8; 32] = Sha256::digest(&tst_bytes).into();

    let mut ct_vals = SetOfVec::new();
    ct_vals
        .insert(Any::encode_from(&OID_TST_INFO).expect("oid"))
        .expect("ins");
    let mut md_vals = SetOfVec::new();
    md_vals
        .insert(Any::encode_from(&OctetString::new(tst_digest.to_vec()).expect("o")).expect("a"))
        .expect("ins");
    let mut signed_attrs = SetOfVec::new();
    signed_attrs
        .insert(Attribute {
            oid: OID_CONTENT_TYPE,
            values: ct_vals,
        })
        .expect("ins");
    signed_attrs
        .insert(Attribute {
            oid: OID_MESSAGE_DIGEST,
            values: md_vals,
        })
        .expect("ins");
    let attrs_der = signed_attrs.to_der().expect("der");

    let sig1: p256::ecdsa::DerSignature = untrusted_sk.sign(&attrs_der);
    let sig2: p256::ecdsa::DerSignature = trusted_sk.sign(&attrs_der);

    let digest_alg = AlgorithmIdentifierOwned {
        oid: OID_SHA256,
        parameters: None,
    };
    let mut digest_algs = DigestAlgorithmIdentifiers::new();
    digest_algs.insert(digest_alg.clone()).expect("ins");

    let make_si = |serial: u8, sig_bytes: Vec<u8>| SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: Name::default(),
            serial_number: SerialNumber::from(serial),
        }),
        digest_alg: digest_alg.clone(),
        signed_attrs: Some(signed_attrs.clone()),
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: OID_ECDSA_SHA256,
            parameters: None,
        },
        signature: OctetString::new(sig_bytes).expect("sig"),
        unsigned_attrs: None,
    };

    let mut si_set = SetOfVec::new();
    si_set
        .insert(make_si(1, sig1.as_bytes().to_vec()))
        .expect("ins si1");
    si_set
        .insert(make_si(2, sig2.as_bytes().to_vec()))
        .expect("ins si2");

    let signed_data = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: digest_algs,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: OID_TST_INFO,
            econtent: Some(
                Any::encode_from(&OctetString::new(tst_bytes).expect("o")).expect("any"),
            ),
        },
        certificates: None,
        crls: None,
        signer_infos: SignerInfos(si_set),
    };
    let ci = ContentInfo {
        content_type: OID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).expect("sd"),
    };
    let resp_der = wrap_timestamp_resp(&ci.to_der().expect("ci"));

    // Signer #1 fails, Signer #2 matches pinned cert -> MUST PASS
    let verified =
        verify_cms_timestamp_resp(&resp_der, &digest, &trusted_cert).expect("2nd signer passes");
    assert_eq!(verified.key_algorithm, "ecdsa-p256");

    // Neither signer matches other_cert -> MUST FAIL
    assert!(matches!(
        verify_cms_timestamp_resp(&resp_der, &digest, &other_cert),
        Err(ProofError::InvalidSignature(_))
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
