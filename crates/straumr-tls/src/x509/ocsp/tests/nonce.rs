use super::*;
use straumr_crypto::rng::RngCore;

// X509-4: RFC 6960 §4.4.1 - nonce extension binds an OCSP response to the
// request that asked for it. A client that requested a nonce and gets back
// a response with no nonce (or a different one) must reject; otherwise an
// attacker who captured a still-fresh response can replay it indefinitely
// until its `nextUpdate` lapses.
#[test]
fn nonce_round_trips_through_builder_and_response() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let nonce = [0x42u8; 16];
    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .nonce(&nonce)
        .unwrap()
        .sign(&signer)
        .unwrap();
    // The accessor returns exactly the bytes the builder embedded.
    let got = resp.nonce().unwrap().unwrap();
    assert_eq!(got, nonce);
    // Signature still verifies - the nonce extension is part of tbsResponseData.
    resp.verify_signature_with(&signer.public_key()).unwrap();
}

#[test]
fn response_without_nonce_returns_none() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    assert!(resp.nonce().unwrap().is_none());
}

/// What has no part in the status cannot hide a revocation. No other status counts beside it,
/// and a nonce that was asked for has a part.
#[test]
fn a_revocation_counts_beside_damaged_extensions() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&key);
    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    let odd = |id: Oid<'_>| Extension {
        oid: id.into(),
        critical: false,
        value: encode_octet_string(&[]),
    };
    let nonce = [odd(oid::ID_PKIX_OCSP_NONCE)];
    let scts = [odd(oid::OCSP_SCT_LIST)];
    for (row, whole) in [(&[][..], &nonce[..]), (&scts[..], &[][..])] {
        let good = ResponseData::good(&leaf, &issuer, now, None).unwrap();
        let revoked = ResponseData::revoked(&leaf, &issuer, now, None, now, None).unwrap();
        let [good, revoked] = [good, revoked].map(|builder| {
            OcspResponse::from_der(builder.sign_with_extensions(&signer, row, whole)).unwrap()
        });
        assert!(matches!(
            revoked
                .check_for_cert(&leaf, &issuer, &now)
                .map(crate::tls::VerifiedStaple::into_status),
            Ok(OcspCertStatus::Revoked { .. })
        ));
        let fault = good.check_extensions().unwrap_err();
        assert_eq!(
            good.check_for_cert(&leaf, &issuer, &now)
                .map(crate::tls::VerifiedStaple::into_status),
            Err(OcspCheckError::Extension(fault))
        );
        let asked = revoked
            .check_for_cert_with_nonce(&leaf, &issuer, &now, b"asked")
            .map(crate::tls::VerifiedStaple::into_status);
        let expected = if whole.is_empty() {
            OcspCheckError::NonceMissing
        } else {
            OcspCheckError::InvalidNonce(Error::Malformed(Fault::ResponseNonceLength))
        };
        assert_eq!(asked, Err(expected));
    }
}

#[test]
fn check_with_nonce_accepts_matching_nonce() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let nonce = b"client-nonce-aaaa";
    let now = Time::utc(2026, 1, 2, 0, 0, 0);
    let resp = ResponseData::good(
        &leaf,
        &issuer,
        Time::utc(2026, 1, 1, 0, 0, 0),
        Some(Time::utc(2026, 1, 8, 0, 0, 0)),
    )
    .unwrap()
    .nonce(nonce)
    .unwrap()
    .sign(&signer)
    .unwrap();
    let status = resp
        .check_for_cert_with_nonce(&leaf, &issuer, &now, nonce)
        .map(crate::tls::VerifiedStaple::into_status)
        .unwrap();
    assert_eq!(status, OcspCertStatus::Good);
}

#[test]
fn check_with_nonce_rejects_missing_nonce() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let now = Time::utc(2026, 1, 2, 0, 0, 0);
    let resp = ResponseData::good(
        &leaf,
        &issuer,
        Time::utc(2026, 1, 1, 0, 0, 0),
        Some(Time::utc(2026, 1, 8, 0, 0, 0)),
    )
    .unwrap()
    // No nonce embedded.
    .sign(&signer)
    .unwrap();
    let result = resp
        .check_for_cert_with_nonce(&leaf, &issuer, &now, b"expected")
        .map(crate::tls::VerifiedStaple::into_status);
    assert!(matches!(result, Err(OcspCheckError::NonceMissing)));
}

#[test]
fn check_with_nonce_rejects_mismatched_nonce() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let now = Time::utc(2026, 1, 2, 0, 0, 0);
    let resp = ResponseData::good(
        &leaf,
        &issuer,
        Time::utc(2026, 1, 1, 0, 0, 0),
        Some(Time::utc(2026, 1, 8, 0, 0, 0)),
    )
    .unwrap()
    .nonce(b"responder-chose-different")
    .unwrap()
    .sign(&signer)
    .unwrap();
    let result = resp
        .check_for_cert_with_nonce(&leaf, &issuer, &now, b"client-asked")
        .map(crate::tls::VerifiedStaple::into_status);
    assert!(matches!(result, Err(OcspCheckError::NonceMismatch)));
}

#[test]
fn request_builder_round_trips_nonce() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let nonce = &[0x42; 128];
    let req = OcspRequestBuilder::new(&leaf, &issuer)
        .nonce(nonce)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(req.nonce(), Some(nonce.as_slice()));
    let policy = crate::signature_registry::SignaturePolicy::modern();
    let now = Time::fixture();
    let options = OcspCheckOptions::new(&policy, &now)
        .with_request(&req)
        .unwrap();
    assert_eq!(options.nonce.unwrap().0, nonce.as_slice());
    assert!(
        OcspCheckOptions::new(&policy, &now)
            .with_nonce(&[])
            .is_err()
    );

    // The DER decodes as a well-formed OCSPRequest carrying our nonce in
    // requestExtensions [2] EXPLICIT Extensions.
    let mut r = Reader::new(req.to_der());
    let mut outer = r.read_sequence().unwrap();
    let mut tbs = outer.read_sequence().unwrap();
    // requestList SEQUENCE OF Request - skip it.
    let _req_list = tbs.read_element().unwrap().encoded();
    // requestExtensions [2] EXPLICIT
    let exts_wrapper = tbs.read_tlv(tag::context::<2>()).unwrap();
    let mut exts_outer = Reader::new(exts_wrapper);
    let mut exts = exts_outer.read_sequence().unwrap();
    let mut ext = exts.read_sequence().unwrap();
    let id = ext.read_oid().unwrap();
    assert_eq!(id, oid::ID_PKIX_OCSP_NONCE);
    let value = ext.read_octet_string().unwrap();
    // RFC 9654 §2.1: extnValue OCTET STRING wraps an inner OCTET STRING.
    let mut nr = Reader::new(value);
    let inner = nr.read_octet_string().unwrap();
    assert_eq!(inner, nonce);
}

#[test]
fn request_builder_rejects_oversize_nonce() {
    let (issuer, leaf, _) = issuer_and_leaf();
    // RFC 9654 §2.1 caps the nonce at 128 octets.
    let too_long = [0u8; 129];
    let r = OcspRequestBuilder::new(&leaf, &issuer).nonce(&too_long);
    assert!(matches!(
        r,
        Err(Error::Malformed(Fault::RequestNonceLength))
    ));
}

#[test]
fn request_builder_rejects_short_nonce() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let r = OcspRequestBuilder::new(&leaf, &issuer).nonce(&[0; 31]);
    assert!(matches!(
        r,
        Err(Error::Malformed(Fault::RequestNonceLength))
    ));
}

#[test]
fn nonce_limits_depend_on_direction() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    let response = ResponseData::good(&leaf, &issuer, now, None).unwrap();
    assert!(matches!(
        response.clone().nonce(&[]),
        Err(Error::Malformed(Fault::ResponseNonceLength))
    ));
    assert!(response.nonce(&[0]).is_ok());
    let request = OcspRequestBuilder::new(&leaf, &issuer);
    assert!(request.nonce(&[0; 32]).is_ok());
}

#[test]
fn response_builder_rejects_oversize_nonce() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let too_long = [0u8; 129];
    let r = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .nonce(&too_long);
    assert!(matches!(
        r,
        Err(Error::Malformed(Fault::ResponseNonceLength))
    ));
}

#[test]
fn random_nonce_is_present_and_correct_length() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let mut rng = crate::test_util::drbg(b"ocsp-nonce", b"n");
    let req = OcspRequestBuilder::new(&leaf, &issuer)
        .random_nonce(&mut rng)
        .unwrap()
        .build()
        .unwrap();
    let n = req.nonce().unwrap();
    assert_eq!(n.len(), 32);
}

#[test]
fn random_nonce_reports_a_partial_draw() {
    use straumr_crypto::rng::RngError;

    struct Interrupted;
    impl CryptoRng for Interrupted {}
    impl RngCore for Interrupted {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            dest[0] = 42;
            Err(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            ))
        }
    }

    let (issuer, leaf, _) = issuer_and_leaf();
    let builder = OcspRequestBuilder::new(&leaf, &issuer);
    assert_eq!(
        builder.random_nonce(&mut Interrupted).unwrap_err(),
        Error::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        ))
    );
}
