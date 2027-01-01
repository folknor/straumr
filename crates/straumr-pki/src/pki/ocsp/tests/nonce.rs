use super::*;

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
                .map(crate::VerifiedStaple::into_status),
            Ok(OcspCertStatus::Revoked { .. })
        ));
        let fault = good.check_extensions().unwrap_err();
        assert_eq!(
            good.check_for_cert(&leaf, &issuer, &now)
                .map(crate::VerifiedStaple::into_status),
            Err(OcspCheckError::Extension(fault))
        );
        let asked = revoked
            .check_for_cert_with_nonce(&leaf, &issuer, &now, b"asked")
            .map(crate::VerifiedStaple::into_status);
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
        .map(crate::VerifiedStaple::into_status)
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
        .map(crate::VerifiedStaple::into_status);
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
        .map(crate::VerifiedStaple::into_status);
    assert!(matches!(result, Err(OcspCheckError::NonceMismatch)));
}
