//! Full cryptographic RFC 5652 CMS `SignedData` + X.509 (`CAdES`-ready) verification
//! for RFC 3161 `TimeStampResp` tokens (supporting RSA PKCS#1 v1.5 and ECDSA P-256).

use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use p256::ecdsa::signature::Verifier as _;
use proof_core::ProofError;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::RsaPublicKey;
use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;

use crate::der::{extract_timestamp_token_der, verify_imprint_in_bytes};

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");

const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// Summary of a cryptographically verified RFC 3161 CMS `SignedData` timestamp token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCmsTimestamp {
    /// RFC 3161 `PKIStatus` (`0 = granted`, `1 = grantedWithMods`).
    pub pki_status: u64,
    /// Digest algorithm OID used by the TSA `SignerInfo` (e.g. `2.16.840.1.101.3.4.2.1`).
    pub digest_alg_oid: String,
    /// Public key algorithm label verified (`"rsa-pkcs1v15"` or `"ecdsa-p256"`).
    pub key_algorithm: &'static str,
    /// Lowercase hex `SHA-256` fingerprint of the pinned trusted TSA X.509 certificate.
    pub cert_sha256_hex: String,
}

/// Performs full cryptographic RFC 5652 CMS `SignedData` + X.509 verification of an
/// RFC 3161 `TimeStampResp` against a pinned trusted TSA X.509 certificate:
///
/// 1. Validates outer `TimeStampResp` DER & `PKIStatus` (`0`/`1`).
/// 2. Decodes `ContentInfo` (`id-signedData`) -> `SignedData` -> `TSTInfo`.
/// 3. Confirms `TSTInfo` embeds `expected_sha256` in its `MessageImprint`.
/// 4. Verifies `SignerInfo` `messageDigest` signed attribute matches `H(TSTInfo)`
///    (and if `signingCertificateV2` `CAdES` attribute is present, confirms the pinned cert hash).
/// 5. Re-encodes `signedAttrs` with canonical `SET OF` tag (`0x31`, RFC 5652 §5.4) and
///    cryptographically verifies `SignerInfo.signature` using the pinned X.509 public key
///    (RSA PKCS#1 v1.5 SHA-256/384/512 or ECDSA P-256).
///
/// # Errors
/// Returns [`ProofError::DigestMismatch`], [`ProofError::InvalidSignature`],
/// [`ProofError::UnsupportedAlgorithm`], or [`ProofError::Provider`] on failure.
pub fn verify_cms_timestamp_resp(
    resp_der: &[u8],
    expected_sha256: &[u8; 32],
    trusted_tsa_cert_der: &[u8],
) -> Result<VerifiedCmsTimestamp, ProofError> {
    let (pki_status, token_der) = extract_timestamp_token_der(resp_der)?;

    let content_info = ContentInfo::from_der(token_der)
        .map_err(|e| ProofError::Provider(format!("invalid CMS ContentInfo: {e}")))?;
    if content_info.content_type != OID_SIGNED_DATA {
        return Err(ProofError::Provider(format!(
            "unexpected CMS contentType: {}",
            content_info.content_type
        )));
    }

    let signed_data: SignedData = content_info
        .content
        .decode_as()
        .map_err(|e| ProofError::Provider(format!("invalid CMS SignedData: {e}")))?;

    if signed_data.encap_content_info.econtent_type != OID_TST_INFO {
        return Err(ProofError::InvalidSignature(format!(
            "unexpected CMS eContentType: expected id-ct-TSTInfo, got {}",
            signed_data.encap_content_info.econtent_type
        )));
    }

    let econtent_any = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| {
            ProofError::Provider("CMS SignedData missing encapContentInfo".to_owned())
        })?;
    let tst_octet: OctetString = econtent_any
        .decode_as()
        .map_err(|e| ProofError::Provider(format!("invalid TSTInfo OCTET STRING: {e}")))?;
    let tst_bytes = tst_octet.as_bytes();

    // 1. Verify artifact digest inside TSTInfo
    verify_imprint_in_bytes(tst_bytes, expected_sha256)?;

    // 2. Parse pinned trusted TSA X.509 certificate
    let cert = Certificate::from_der(trusted_tsa_cert_der).map_err(|e| {
        ProofError::InvalidSignature(format!("invalid trusted TSA X.509 cert: {e}"))
    })?;
    let cert_sha256: [u8; 32] = Sha256::digest(trusted_tsa_cert_der).into();

    // 3. Verify SignerInfos: iterate ALL entries (supports dual-signed eIDAS/ITIDA tokens)
    if signed_data.signer_infos.0.is_empty() {
        return Err(ProofError::InvalidSignature(
            "CMS SignedData has no SignerInfo".to_owned(),
        ));
    }

    let mut last_err: Option<ProofError> = None;
    for signer_info in signed_data.signer_infos.0.iter() {
        match verify_single_signer_info(signer_info, tst_bytes, &cert, &cert_sha256) {
            Ok((digest_oid, key_algorithm)) => {
                return Ok(VerifiedCmsTimestamp {
                    pki_status,
                    digest_alg_oid: digest_oid.to_string(),
                    key_algorithm,
                    cert_sha256_hex: hex::encode(cert_sha256),
                });
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        ProofError::InvalidSignature("no CMS SignerInfo validated against pinned cert".to_owned())
    }))
}

fn verify_single_signer_info(
    signer_info: &cms::signed_data::SignerInfo,
    tst_bytes: &[u8],
    cert: &Certificate,
    cert_sha256: &[u8; 32],
) -> Result<(ObjectIdentifier, &'static str), ProofError> {
    let digest_oid = signer_info.digest_alg.oid;
    let tst_digest = hash_by_oid(digest_oid, tst_bytes)?;

    let signed_payload = if let Some(ref attrs) = signer_info.signed_attrs {
        verify_signed_attrs(attrs, &tst_digest, cert_sha256)?;
        let encoded = attrs
            .to_der()
            .map_err(|e| ProofError::Provider(format!("failed to re-encode signedAttrs: {e}")))?;
        if encoded.first() != Some(&0x31) {
            return Err(ProofError::Provider(
                "canonical signedAttrs must start with SET OF tag 0x31".to_owned(),
            ));
        }
        encoded
    } else {
        tst_bytes.to_vec()
    };

    let sig_bytes = signer_info.signature.as_bytes();
    let key_algorithm = verify_signature_with_cert(cert, digest_oid, &signed_payload, sig_bytes)?;
    Ok((digest_oid, key_algorithm))
}

fn verify_signed_attrs(
    attrs: &cms::signed_data::SignedAttributes,
    expected_tst_digest: &[u8],
    cert_sha256: &[u8; 32],
) -> Result<(), ProofError> {
    let mut found_content_type = false;
    let mut found_msg_digest = false;
    for attr in attrs.iter() {
        if attr.oid == OID_CONTENT_TYPE {
            let val_any = attr.values.iter().next().ok_or_else(|| {
                ProofError::InvalidSignature("empty contentType attribute".to_owned())
            })?;
            let ct_oid: ObjectIdentifier = val_any.decode_as().map_err(|e| {
                ProofError::InvalidSignature(format!("malformed contentType OID: {e}"))
            })?;
            if ct_oid != OID_TST_INFO {
                return Err(ProofError::InvalidSignature(format!(
                    "CMS signedAttrs contentType mismatch: expected id-ct-TSTInfo, got {ct_oid}"
                )));
            }
            found_content_type = true;
        } else if attr.oid == OID_MESSAGE_DIGEST {
            let val_any = attr.values.iter().next().ok_or_else(|| {
                ProofError::InvalidSignature("empty messageDigest attribute".to_owned())
            })?;
            let octet: OctetString = val_any.decode_as().map_err(|e| {
                ProofError::InvalidSignature(format!("malformed messageDigest octet: {e}"))
            })?;
            if octet.as_bytes() != expected_tst_digest {
                return Err(ProofError::InvalidSignature(
                    "CMS messageDigest does not match TSTInfo hash".to_owned(),
                ));
            }
            found_msg_digest = true;
        } else if attr.oid == OID_SIGNING_CERT_V2 {
            let val_any = attr.values.iter().next().ok_or_else(|| {
                ProofError::InvalidSignature("empty signingCertificateV2 attribute".to_owned())
            })?;
            let raw = val_any.to_der().map_err(|e| {
                ProofError::InvalidSignature(format!("malformed signingCertificateV2: {e}"))
            })?;
            if !raw.windows(32).any(|w| w == cert_sha256) {
                return Err(ProofError::InvalidSignature(
                    "CAdES signingCertificateV2 hash does not match pinned TSA certificate"
                        .to_owned(),
                ));
            }
        }
    }

    if !found_content_type {
        return Err(ProofError::InvalidSignature(
            "CMS signedAttrs missing required contentType attribute".to_owned(),
        ));
    }
    if !found_msg_digest {
        return Err(ProofError::InvalidSignature(
            "CMS signedAttrs missing required messageDigest attribute".to_owned(),
        ));
    }
    Ok(())
}

fn hash_by_oid(oid: ObjectIdentifier, data: &[u8]) -> Result<Vec<u8>, ProofError> {
    if oid == OID_SHA256 {
        Ok(Sha256::digest(data).to_vec())
    } else if oid == OID_SHA384 {
        Ok(Sha384::digest(data).to_vec())
    } else if oid == OID_SHA512 {
        Ok(Sha512::digest(data).to_vec())
    } else {
        Err(ProofError::UnsupportedAlgorithm(oid.to_string()))
    }
}

fn verify_signature_with_cert(
    cert: &Certificate,
    digest_oid: ObjectIdentifier,
    signed_payload: &[u8],
    sig_bytes: &[u8],
) -> Result<&'static str, ProofError> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_oid = spki.algorithm.oid;

    if key_oid == OID_RSA_ENCRYPTION {
        let spki_der = spki
            .to_der()
            .map_err(|e| ProofError::InvalidSignature(format!("invalid RSA SPKI: {e}")))?;
        let rsa_pub = RsaPublicKey::from_public_key_der(&spki_der)
            .map_err(|e| ProofError::InvalidSignature(format!("invalid RSA public key: {e}")))?;
        let rsa_sig = RsaSignature::try_from(sig_bytes)
            .map_err(|e| ProofError::InvalidSignature(format!("invalid RSA signature: {e}")))?;

        if digest_oid == OID_SHA256 {
            RsaVerifyingKey::<Sha256>::new(rsa_pub)
                .verify(signed_payload, &rsa_sig)
                .map_err(|e| {
                    ProofError::InvalidSignature(format!("RSA-SHA256 verify failed: {e}"))
                })?;
        } else if digest_oid == OID_SHA384 {
            RsaVerifyingKey::<Sha384>::new(rsa_pub)
                .verify(signed_payload, &rsa_sig)
                .map_err(|e| {
                    ProofError::InvalidSignature(format!("RSA-SHA384 verify failed: {e}"))
                })?;
        } else if digest_oid == OID_SHA512 {
            RsaVerifyingKey::<Sha512>::new(rsa_pub)
                .verify(signed_payload, &rsa_sig)
                .map_err(|e| {
                    ProofError::InvalidSignature(format!("RSA-SHA512 verify failed: {e}"))
                })?;
        } else {
            return Err(ProofError::UnsupportedAlgorithm(digest_oid.to_string()));
        }
        return Ok("rsa-pkcs1v15");
    }

    if key_oid == OID_EC_PUBLIC_KEY {
        if digest_oid != OID_SHA256 {
            return Err(ProofError::UnsupportedAlgorithm(digest_oid.to_string()));
        }
        let curve_oid: ObjectIdentifier = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or_else(|| ProofError::InvalidSignature("missing EC curve OID".to_owned()))?
            .decode_as()
            .map_err(|e| ProofError::InvalidSignature(format!("invalid EC curve OID: {e}")))?;
        if curve_oid != OID_PRIME256V1 {
            return Err(ProofError::UnsupportedAlgorithm(curve_oid.to_string()));
        }
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
            .map_err(|e| ProofError::InvalidSignature(format!("invalid P-256 public key: {e}")))?;
        let sig = p256::ecdsa::DerSignature::try_from(sig_bytes)
            .map_err(|e| ProofError::InvalidSignature(format!("invalid ECDSA DER sig: {e}")))?;
        vk.verify(signed_payload, &sig)
            .map_err(|e| ProofError::InvalidSignature(format!("ECDSA P-256 verify failed: {e}")))?;
        return Ok("ecdsa-p256");
    }

    Err(ProofError::UnsupportedAlgorithm(key_oid.to_string()))
}
