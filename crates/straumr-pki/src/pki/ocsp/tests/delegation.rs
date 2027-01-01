use super::*;
use crate::x509::ocsp::tests::delegation::responder;

/// Build a delegated OCSP responder cert (signed by `issuer_key`, carrying
/// the `id-kp-OCSPSigning` EKU) whose own validity window is `validity`,
/// plus a `good` OCSP response signed by that responder and embedding the
/// cert in `BasicOCSPResponse.certs[0]`. It is of 2026-06-01 and names no
/// `nextUpdate`.
fn delegated_good_response(
    issuer: &Certificate,
    leaf: &Certificate,
    issuer_key: &RsaPrivateKey,
    responder_validity: &Validity,
) -> OcspResponse {
    delegated_with_serial(issuer, leaf, issuer_key, responder_validity, 99)
}

#[test]
fn a_delegated_responder_needs_a_positive_serial() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let now = Time::utc(2026, 6, 1, 0, 0, 0);
    for serial in [0, 1] {
        let response = delegated_with_serial(&issuer, &leaf, &key, &validity(), serial);
        let expected = if serial == 0 {
            Err(OcspCheckError::X509(crate::x509::Error::Malformed(
                crate::x509::Fault::SerialZero,
            )))
        } else {
            Ok(OcspCertStatus::Good)
        };
        assert_eq!(
            response
                .check_for_cert(&leaf, &issuer, &now)
                .map(crate::VerifiedStaple::into_status),
            expected
        );
    }
}

fn delegated_with_serial(
    issuer: &Certificate,
    leaf: &Certificate,
    issuer_key: &RsaPrivateKey,
    responder_validity: &Validity,
    serial: u64,
) -> OcspResponse {
    let issuer_signer = CertSigner::Rsa(issuer_key);
    let responder_key = responder();
    let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
    let responder_dn = DistinguishedName::common_name("OCSP delegated responder");
    let responder_extensions = vec![
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        Extension {
            oid: oid::EXT_KEY_USAGE.into(),
            critical: false,
            value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
        },
    ];
    let responder_cert = Certificate::fixture_with_extensions(
        &issuer_signer,
        &issuer.subject(),
        &responder_dn,
        &responder_pub,
        responder_validity,
        serial,
        &responder_extensions,
    );

    ResponseData::good(leaf, issuer, Time::utc(2026, 6, 1, 0, 0, 0), None)
        .unwrap()
        .delegated_responder_cert(responder_cert.to_der().to_vec())
        .sign(&CertSigner::Ecdsa(&responder_key))
        .unwrap()
}

#[test]
fn pki_delegation_requires_issuer_and_signing_usage() {
    use crate::x509::KeyUsageBits as Ku;
    use straumr_crypto::hash::Sha512;
    let (issuer, leaf, ca) = issuer_and_leaf();
    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    let key = rsa_test_key_b();
    let good = || ResponseData::good(&leaf, &issuer, now, None).unwrap();
    let direct = good()
        .embed(vec![0x30, 0])
        .sign(&CertSigner::Rsa(&ca))
        .unwrap();
    let policy = SignaturePolicy::modern();
    let check = |response: &OcspResponse| {
        response.check_for_cert_with_issuer_info(
            &leaf,
            issuer.subject_der(),
            issuer.spki_der(),
            issuer.key_usage(),
            &OcspCheckOptions::new(&policy, &now),
        )
    };
    assert!(
        direct
            .check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status)
            .is_ok()
    );
    assert_eq!(check(&direct).unwrap().signer(), &OcspSigner::Issuer);
    for (name, usage, accepted) in [
        (issuer.subject(), Ku::NON_REPUDIATION, true),
        (issuer.subject(), Ku::DIGITAL_SIGNATURE, true),
        (issuer.subject(), Ku::KEY_ENCIPHERMENT, false),
        (
            DistinguishedName::common_name("another CA")
                .to_name()
                .unwrap(),
            Ku::DIGITAL_SIGNATURE,
            false,
        ),
    ] {
        let prepared = Certificate::fixture_tbs(
            SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha512),
            &name,
            Ok(crate::issue::Profile::from_extensions(
                &DistinguishedName::common_name("responder"),
                &AnyPublicKey::Rsa(key.public_key().clone()),
                &validity(),
                12,
                &[
                    extension::key_usage(usage).unwrap(),
                    extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                ],
            )),
        )
        .unwrap();
        let signature = ca.sign_pkcs1v15::<Sha512>(prepared.tbs()).unwrap();
        let cert = prepared.finish(&signature).unwrap();
        let response = good()
            .delegated_responder_cert(cert.to_der().to_vec())
            .prepare(SignatureAlgorithm::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha512,
            ))
            .unwrap();
        let signature = key.sign_pkcs1v15::<Sha512>(response.tbs()).unwrap();
        let response = response.finish(&signature).unwrap();
        assert_eq!(
            response
                .check_for_cert(&leaf, &issuer, &now)
                .map(crate::VerifiedStaple::into_status)
                .is_ok(),
            accepted
        );
        if accepted {
            assert_eq!(
                check(&response).unwrap().signer(),
                &OcspSigner::Delegated(cert)
            );
        }
    }
}

// A delegated OCSP responder must be an end-entity, not a CA. A
// cert with basicConstraints CA:TRUE that also carries id-kp-OCSPSigning
// must be rejected as a delegated responder - a sub-CA must not double as a
// status responder.
#[test]
fn check_for_cert_rejects_ca_true_delegated_responder() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let issuer_signer = CertSigner::Rsa(&issuer_key);
    let responder_key = responder();
    let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
    let responder_dn = DistinguishedName::common_name("OCSP CA responder");
    // CA:TRUE - the only difference from the accepted-responder shape - plus
    // the load-bearing id-kp-OCSPSigning EKU.
    let responder_extensions = vec![
        extension::basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        Extension {
            oid: oid::EXT_KEY_USAGE.into(),
            critical: false,
            value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
        },
    ];
    let responder_cert = Certificate::fixture(
        &issuer_signer,
        &issuer.subject(),
        Ok(crate::issue::Profile::from_extensions(
            &responder_dn,
            &responder_pub,
            &validity(),
            100,
            &responder_extensions,
        )),
    )
    .expect("issue responder");

    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .delegated_responder_cert(responder_cert.to_der().to_vec())
        .sign(&CertSigner::Ecdsa(&responder_key))
        .unwrap();

    let now = Time::utc(2026, 6, 1, 0, 0, 0);
    assert!(matches!(
        resp.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::ResponderCa)
    ));

    // Sanity: an otherwise-identical CA:FALSE responder IS accepted, so the
    // rejection above is attributable to basicConstraints alone.
    let ok = delegated_good_response(&issuer, &leaf, &issuer_key, &validity());
    assert_eq!(
        ok.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );
}

// A delegated responder cert carrying a critical extension we don't
// recognize must be rejected (RFC 5280 §4.2) - the responder never passes
// through the chain validator's unknown-critical-extension screen, so the
// OCSP path has to enforce it itself.
#[test]
fn check_for_cert_rejects_unknown_critical_extension_on_responder() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let issuer_signer = CertSigner::Rsa(&issuer_key);
    let responder_key = responder();
    let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
    let responder_dn = DistinguishedName::common_name("OCSP critical-ext responder");
    // Same accepted-responder shape as `delegated_good_response`, plus one
    // unknown critical extension (a made-up private-arc OID).
    let responder_extensions = vec![
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        Extension {
            oid: oid::EXT_KEY_USAGE.into(),
            critical: false,
            value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
        },
        Extension {
            oid: straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1).into(),
            critical: true,
            value: encode_null(),
        },
    ];
    let responder_cert = Certificate::fixture(
        &issuer_signer,
        &issuer.subject(),
        Ok(crate::issue::Profile::from_extensions(
            &responder_dn,
            &responder_pub,
            &validity(),
            101,
            &responder_extensions,
        )),
    )
    .expect("issue responder");

    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .delegated_responder_cert(responder_cert.to_der().to_vec())
        .sign(&CertSigner::Ecdsa(&responder_key))
        .unwrap();

    let now = Time::utc(2026, 6, 1, 0, 0, 0);
    assert!(matches!(
        resp.check_for_cert(&leaf, &issuer, &now).map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::ResponderCriticalExtension(oid)) if oid.oid() == straumr_crypto::oid!(1,3,6,1,4,1,99999,1)
    ));

    // Sanity: the same extension marked non-critical is tolerated (RFC
    // 5280 §4.2 lets a verifier ignore unrecognized non-critical
    // extensions), pinning the rejection above on the critical flag.
    let responder_extensions = vec![
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        Extension {
            oid: oid::EXT_KEY_USAGE.into(),
            critical: false,
            value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
        },
        Extension {
            oid: straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1).into(),
            critical: false,
            value: encode_null(),
        },
    ];
    let responder_cert = Certificate::fixture(
        &issuer_signer,
        &issuer.subject(),
        Ok(crate::issue::Profile::from_extensions(
            &responder_dn,
            &responder_pub,
            &validity(),
            102,
            &responder_extensions,
        )),
    )
    .expect("issue responder");
    let resp = ResponseData::good(&leaf, &issuer, now, None)
        .unwrap()
        .delegated_responder_cert(responder_cert.to_der().to_vec())
        .sign(&CertSigner::Ecdsa(&responder_key))
        .unwrap();
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );
}

// A delegated responder cert must be inside its own validity window at
// `now`. An attacker holding the key of an expired-but-once-valid
// OCSPSigning cert could otherwise mint a forged "good" status forever.
#[test]
fn check_for_cert_rejects_expired_delegated_responder() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();

    // Responder cert expired well before `now` (2026-06-01).
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let resp = delegated_good_response(&issuer, &leaf, &issuer_key, &expired);
    let now = Time::utc(2026, 6, 1, 0, 0, 0);
    assert!(matches!(
        resp.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::ResponderValidity)
    ));

    // A responder cert valid at `now` is accepted through the same path.
    let valid = validity();
    let resp = delegated_good_response(&issuer, &leaf, &issuer_key, &valid);
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );

    let policy = SignaturePolicy::modern();
    let later = crate::test_dates::expired();
    assert_eq!(
        resp.check_for_cert_with_options(&leaf, &issuer, &OcspCheckOptions::new(&policy, &later))
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::ResponderValidity)
    );
}
