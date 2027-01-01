use super::*;
use crate::test_dates::validity;
use crate::x509::KeyPurpose;
use straumr_crypto::ec::EcdsaPrivateKey;

pub(crate) fn responder() -> EcdsaPrivateKey {
    straumr_test_crypto::p384_key(b"ocsp-responder")
}

#[test]
fn replacing_delegated_responder_omits_the_previous_certificate() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let key = rsa_test_key_b();
    let signer = CertSigner::Rsa(&key);
    let builder = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None).unwrap();
    let selected = leaf.to_der().to_vec();
    let prepared = builder
        .clone()
        .delegated_responder_cert(issuer.to_der().to_vec())
        .delegated_responder_cert(selected.clone())
        .prepare(signer.algorithm())
        .unwrap();
    let signature = signer.sign(prepared.tbs()).unwrap();
    let replaced = prepared.finish(&signature).unwrap();
    let direct = builder
        .delegated_responder_cert(selected)
        .sign(&signer)
        .unwrap();
    assert_eq!(replaced.to_der(), direct.to_der());
}

#[test]
fn delegated_responder_cert_extraction() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let issuer_signer = CertSigner::Rsa(&issuer_key);

    // Issue a delegated responder cert. It's signed by the issuer and
    // carries id-kp-OCSPSigning EKU + the id-pkix-ocsp-nocheck marker.
    let responder_key = responder();
    let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
    let responder_dn = DistinguishedName::common_name("OCSP delegated responder");
    let mut responder_extensions = vec![extension::basic_constraints(
        crate::x509::DeclaredRole::EndEntity,
    )];
    responder_extensions.push(Extension {
        oid: oid::EXT_KEY_USAGE.into(),
        critical: false,
        value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
    });
    responder_extensions.push(Extension {
        oid: oid::ID_PKIX_OCSP_NOCHECK.into(),
        critical: false,
        value: encode_null(),
    });
    let responder_cert = Certificate::fixture(
        &issuer_signer,
        &issuer.subject(),
        Ok(crate::issue::Profile::from_extensions(
            &responder_dn,
            &responder_pub,
            &validity(),
            99,
            &responder_extensions,
        )),
    )
    .expect("issue responder");

    // Keep the responder ID but supply only an unreadable certificate.
    let signer = CertSigner::Ecdsa(&responder_key);
    let tbs = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .delegated_responder_cert(responder_cert.to_der().to_vec())
        .build_tbs_response_data()
        .unwrap();
    let bad = vec![0x30, 0];
    // A SEQUENCE is all that `from_der` asks for: the subject is what fails.
    let unreadable = crate::x509::CertificateInspection::from_der(bad.clone()).unwrap();
    let expected = unreadable.subject_der().unwrap_err();
    let signature = signer.sign(&tbs).unwrap();
    let algorithm = signer.algorithm_identifier();
    let resp = read_back(ocsp_der(tbs, &algorithm, &[bad], &signature)).unwrap();
    assert_eq!(
        resp.responder_certificate_error(),
        Some(OcspError::Embedded(
            crate::x509::ocsp::EmbeddedIndex(0),
            expected
        ))
    );

    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .delegated_responder_cert(responder_cert.to_der().to_vec())
        .embed(vec![0x30, 0])
        .sign(&CertSigner::Ecdsa(&responder_key))
        .unwrap();

    // The first read retains the delegate, including its original wire bytes.
    let before = crate::x509::cert::STRICT_READS.get();
    let resp = OcspResponse::from_der(resp.to_der().to_vec()).unwrap();
    assert_eq!(crate::x509::cert::STRICT_READS.get(), before + 1);
    let extracted = resp.delegated_responder_cert().unwrap();
    assert_eq!(extracted.to_der(), responder_cert.to_der());

    // The OCSP signature verifies under the responder's public key, not
    // the issuer's.
    resp.verify_signature_with(extracted.decoded_key()).unwrap();
    // It does NOT verify under the issuer's key - different signing key.
    assert!(
        resp.verify_signature_with(&issuer_signer.public_key())
            .is_err()
    );

    // The responder cert chain back to the issuer: signed by the issuer,
    // and carries id-kp-OCSPSigning in its EKU.
    let issuer_pub = issuer_signer.public_key();
    extracted.verify_signature_with(&issuer_pub).unwrap();
    let cloned = resp.clone();
    assert!(core::ptr::eq(
        cloned.delegated_responder_cert().unwrap().to_der(),
        extracted.to_der()
    ));
    assert_eq!(crate::x509::cert::STRICT_READS.get(), before + 1);
    let ekus = extracted.extended_key_usages();
    assert!(ekus.contains(&KeyPurpose::OCSP_SIGNING));
}
