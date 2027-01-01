//! What a response is worth to whoever asks about a certificate.
mod delegation;
mod nonce;

use super::*;
use crate::issue::fixtures::{ResponseData, ocsp_der, read_back};
use crate::signature_registry::SignaturePolicy;
use crate::test_dates::validity;
use crate::x509::fault::TimeField;
use crate::x509::ocsp::tests::{OID_ARCHIVE_CUTOFF, issuer_and_leaf};
use crate::x509::ocsp::{OcspHash, OcspRequestBuilder};
use crate::x509::{
    CertSigner, Certificate, DistinguishedName, Error, Extension, Fault, SerialNumber,
    SignatureAlgorithm, Time, Validity, extension, oid,
};
use alloc::vec;
use alloc::vec::Vec;
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::{
    Oid, Reader, algorithm_identifier, encode_bit_string, encode_context, encode_integer,
    encode_null, encode_octet_string, encode_oid, encode_sequence, encode_tlv, tag,
};
use straumr_crypto::hash::sha1;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_test_crypto::rsa_test_key_b;

/// A `BasicOCSPResponse` signed `id-RSASSA-PSS` by an issuer whose
/// certificate carries a plain `rsaEncryption` key: the signature's
/// `RSASSA-PSS-params` pick the digest (SHA-384 here, which used to be
/// verified as SHA-256 and fail), the policy gate whitelists that entry,
/// and the full `check_for_cert` path accepts the response.
#[test]
fn pss_signed_response_verifies_under_its_parameters() {
    use straumr_crypto::rsa::PssParams;
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let now = Time::utc(2026, 1, 2, 0, 0, 0);
    for hash in [
        straumr_crypto::hash::HashId::Sha256,
        straumr_crypto::hash::HashId::Sha384,
        straumr_crypto::hash::HashId::Sha512,
    ] {
        let signer = CertSigner::RsaPss(&issuer_key, hash);
        let resp = ResponseData::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();
        assert_eq!(resp.signature_algorithm_oid(), algorithm_oid::ID_RSASSA_PSS);
        assert_eq!(
            resp.signature_algorithm().pss_params(),
            Some(&PssParams::for_hash(hash))
        );
        let issuer_pub = issuer.decoded_key().clone();
        assert!(matches!(issuer_pub, AnyPublicKey::Rsa(_)));
        resp.verify_signature_with(&issuer_pub).unwrap();
        resp.verify_signature_with_policy(&issuer_pub, &SignaturePolicy::modern())
            .unwrap();
        let without =
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256);
        assert!(matches!(
            resp.verify_signature_with_policy(&issuer_pub, &without)
                .map_err(OcspCheckError::from),
            Err(OcspCheckError::SignaturePolicy)
        ));
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &now)
                .map(crate::VerifiedStaple::into_status)
                .unwrap(),
            OcspCertStatus::Good
        );
        let mut der = resp.to_der().to_vec();
        let i = der.len() * 2 / 3;
        der[i] ^= 0x01;
        if let Ok(bad) = OcspResponse::from_der(der) {
            assert!(bad.verify_signature_with(&issuer_pub).is_err());
        }
    }
}

#[test]
fn responses_for_serial_magnitude() {
    // What a row says of a certificate is found by the magnitude of the serial, in full.
    // A responder can have rows for certificates that nobody here would read.
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let from = Time::utc(2026, 1, 1, 0, 0, 0);
    let issuer_name = leaf.issuer_der().as_bytes();
    let bits = issuer.subject_public_key_bits();
    let revoked = OcspCertStatus::Revoked {
        revocation_time: from,
        reason: None,
    };
    // A row with this INTEGER body for the serial.
    let row = |body: &[u8], status: &OcspCertStatus| {
        let id = [
            algorithm_identifier(
                algorithm_oid::ID_SHA1,
                straumr_crypto::der::Parameters::Null,
            ),
            encode_octet_string(&sha1(issuer_name)),
            encode_octet_string(&sha1(bits)),
            encode_tlv(tag::Tag::INTEGER, body),
        ];
        let time = from.to_generalized_time(TimeField::Time).unwrap();
        let status = match status {
            OcspCertStatus::Good => encode_tlv(tag::Tag::primitive::<0>(), &[]),
            _ => encode_tlv(tag::Tag::context::<1>(), &time),
        };
        encode_sequence(&[encode_sequence(&id.concat()), status, time].concat())
    };
    let respond = |rows: &[Vec<u8>]| {
        let data = [
            encode_context::<2>(&encode_octet_string(&sha1(bits))),
            from.to_generalized_time(TimeField::Time).unwrap(),
            encode_sequence(&rows.concat()),
        ];
        let tbs = encode_sequence(&data.concat());
        let signature = signer.sign(&tbs).unwrap();
        OcspResponse::from_der(ocsp_der(
            tbs,
            &signer.algorithm_identifier(),
            &[],
            &signature,
        ))
    };
    let good = OcspCertStatus::Good;
    use straumr_crypto::der::Fault::{EmptyInteger, NegativeInteger, NonMinimalInteger};
    for (body, fault) in [
        (&[][..], EmptyInteger),
        (&[0x80], NegativeInteger),
        (&[0xff, 0x7f], NegativeInteger),
        (&[0, 0x7f], NonMinimalInteger),
        (&[0, 0], NonMinimalInteger),
    ] {
        let malformed = Error::Der(straumr_crypto::der::Error::At {
            position: 0,
            expected: Some(straumr_crypto::der::tag::INTEGER),
            fault,
        });
        let refused = respond(&[row(body, &good)]).err();
        assert_eq!(
            refused,
            Some(OcspError::Row(0, malformed.clone())),
            "{body:02x?}"
        );
    }
    // Zero, a sign pad that is needed, and one octet more than a certificate can have.
    for body in [&[0][..], &[0, 0x80], &[0x7f; 21]] {
        let response = respond(&[row(body, &good)]).unwrap();
        let found = |magnitude: &[u8]| {
            let serial = SerialNumber::from_magnitude(magnitude);
            response
                .rows_about(Target {
                    serial,
                    issuer: crate::x509::EncodedName(issuer_name),
                    key: KeyBits(bits),
                })
                .count()
        };
        assert_eq!(found(body), 1, "{body:02x?}");
        assert_eq!(found(&[&[1], body].concat()), 0, "{body:02x?}");
        if let [_, end @ ..] = body
            && body[0] != 0
        {
            assert_eq!(found(end), 0);
        }
    }

    // The widest serial of a certificate, beside one that ends in the same 20 octets.
    let own = [0x80; 20];
    let algorithm = signer.algorithm_identifier();
    let subject = DistinguishedName::common_name("wide serial").to_der();
    let tbs = crate::issue::fixtures::build_tbs_raw(
        SerialNumber::from_magnitude(&own),
        issuer_name,
        &subject,
        &validity(),
        leaf.spki_der().as_bytes(),
        &algorithm,
        &[],
    )
    .unwrap();
    let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
    let leaf = encode_sequence(&[tbs, algorithm, signature].concat());
    let leaf = Certificate::from_der(leaf.clone()).unwrap();
    let mine = |status| row(&[&[0][..], &own].concat(), status);
    let wider = |status| row(&[&[1][..], &own].concat(), status);
    for (own, other) in [(&good, &revoked), (&revoked, &good)] {
        for rows in [[mine(own), wider(other)], [wider(other), mine(own)]] {
            let response = respond(&rows).unwrap();
            assert_eq!(response.responses().len(), 2);
            let found = response.responses_for(&leaf, &issuer).next();
            assert_eq!(&found.unwrap().status, own);
            let status = response
                .check_for_cert(&leaf, &issuer, &from)
                .map(crate::VerifiedStaple::into_status);
            assert_eq!(status.as_ref(), Ok(own));
        }
    }
}

/// The age of a response is counted in seconds since 1970, and to the end of them.
#[test]
fn a_response_is_judged_in_unix_time() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&key);
    let policy = SignaturePolicy::modern();
    let ancient = Time::utc(1969, 12, 31, 23, 59, 59);
    let at = |second| Time::from_unix(straumr_base::time::UnixSecond::new(second));
    let respond = |this_update, next_update| {
        let mut builder = ResponseData::good(&leaf, &issuer, at(1), None).unwrap();
        // The builder would refuse these. A responder need not be one of ours.
        builder.answer.this_update = this_update;
        builder.answer.next_update = next_update;
        let response = builder.sign(&signer).unwrap();
        OcspResponse::from_der(response.to_der().to_vec()).unwrap()
    };
    let good = Ok(OcspCertStatus::Good);
    let invalid = Err(OcspCheckError::InvalidTime);
    for (this_update, next_update, now, expected) in [
        (at(1), Some(at(3)), at(2), &good),
        (ancient, None, at(2), &invalid),
        (ancient, Some(at(3)), at(2), &invalid),
        (at(1), Some(ancient), at(2), &invalid),
        (at(1), Some(at(3)), ancient, &invalid),
    ] {
        let status = respond(this_update, next_update)
            .check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status);
        assert_eq!(status, *expected);
    }

    // An age that ends with the last second that a clock can say, and one less. Beyond it none is
    // too old.
    let (response, last) = (respond(at(1), None), at(i64::MAX));
    const SPAN: u64 = i64::MAX.unsigned_abs() - 1;
    for (max_age, expected) in [
        (u64::MAX, good.clone()),
        (SPAN, good),
        (SPAN - 1, Err(OcspCheckError::MaxAgeExceeded)),
    ] {
        let options = OcspCheckOptions::new(&policy, &last)
            .with_max_age(core::time::Duration::from_secs(max_age));
        let status = response
            .check_for_cert_with_options(&leaf, &issuer, &options)
            .map(crate::VerifiedStaple::into_status);
        assert_eq!(status, expected, "{max_age}");
    }
}

/// A `CertID` holds the name the certificate gives its issuer. The issuer's
/// certificate can write its own name differently, and a responder named by
/// it is named as it calls itself.
#[test]
fn the_certificate_says_what_its_issuer_is_called() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&key);
    let renamed = DistinguishedName::common_name("OCSP TEST ROOT");
    let renamed = Certificate::fixture_self_hosts(
        &signer,
        &renamed,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let from = Time::utc(2026, 1, 1, 0, 0, 0);
    for by in [&issuer, &renamed] {
        let response = ResponseData::good(&leaf, by, from, None)
            .unwrap()
            .responder_id_by_name();
        let tbs = response.build_tbs_response_data().unwrap();
        let own = encode_context::<1>(by.subject_der().as_bytes());
        assert!(tbs.windows(own.len()).any(|bytes| bytes == own));
        let response = response.sign(&signer).unwrap();
        // The name the certificate uses is one of its issuer too.
        for issuer in [&issuer, &renamed] {
            let known =
                by.subject_der() == issuer.subject_der() || by.subject_der() == leaf.issuer_der();
            assert_eq!(
                response
                    .check_for_cert(&leaf, issuer, &from)
                    .map(crate::VerifiedStaple::into_status),
                if known {
                    Ok(OcspCertStatus::Good)
                } else {
                    Err(OcspCheckError::ResponderId)
                }
            );
        }
    }
    let hash = |issuer| {
        let request = OcspRequestBuilder::new(&leaf, issuer);
        request.build().unwrap().to_der().to_vec()
    };
    assert_eq!(hash(&issuer), hash(&renamed));
}

/// Every row about the certificate counts, not the first: a revocation
/// wins wherever it stands and whatever hash names it, a row that is not
/// current spoils a good one, and the nonce binds whatever the rows say.
#[test]
fn every_matching_row_counts() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let from = Time::utc(2026, 1, 1, 0, 0, 0);
    let until = Some(Time::utc(2026, 6, 1, 0, 0, 0));
    let old = Some(Time::utc(2026, 2, 1, 0, 0, 0));
    let now = Time::utc(2026, 3, 1, 0, 0, 0);
    let good = |until| ResponseData::good(&leaf, &issuer, from, until).unwrap();
    let revoked = |until| ResponseData::revoked(&leaf, &issuer, from, until, from, None).unwrap();
    let row = |builder: ResponseData| {
        let tbs = builder.build_tbs_response_data().unwrap();
        let mut data = Reader::new(&tbs);
        let mut data = data.read_sequence().unwrap();
        data.read_element().unwrap().parts();
        data.read_element().unwrap().parts();
        data.read_sequence()
            .unwrap()
            .read_element()
            .unwrap()
            .encoded()
            .to_vec()
    };
    let respond = |rows: &[Vec<u8>]| {
        let named = sha1(issuer.subject_public_key_bits());
        let mut data = encode_context::<2>(&encode_octet_string(&named));
        data.extend_from_slice(&from.to_generalized_time(TimeField::Time).unwrap());
        data.extend_from_slice(&encode_sequence(&rows.concat()));
        let tbs = encode_sequence(&data);
        let signer = CertSigner::Rsa(&key);
        let signature = signer.sign(&tbs).unwrap();
        read_back(ocsp_der(
            tbs,
            &signer.algorithm_identifier(),
            &[],
            &signature,
        ))
        .unwrap()
    };
    let fine = row(good(until));
    let bad = row(revoked(until).hash_algorithm(OcspHash::Sha256));
    let stale = row(good(old));
    let was_bad = row(revoked(old));
    let mut inverted = good(until);
    inverted.answer.next_update = Some(Time::utc(2025, 1, 1, 0, 0, 0));
    let inverted = row(inverted);
    let other = row(ResponseData::revoked(&issuer, &issuer, from, until, from, None).unwrap());
    let mut unknown = good(until);
    unknown.answer.status = OcspCertStatus::Unknown;
    let unknown = row(unknown);
    let taken_back = OcspCertStatus::Revoked {
        revocation_time: from,
        reason: None,
    };
    let policy = SignaturePolicy::modern();
    for (rows, expected) in [
        (vec![&fine, &fine], Ok(OcspCertStatus::Good)),
        (vec![&fine, &other], Ok(OcspCertStatus::Good)),
        (vec![&fine, &unknown], Ok(OcspCertStatus::Unknown)),
        (vec![&unknown, &stale], Err(OcspCheckError::Stale)),
        (vec![&unknown, &bad], Ok(taken_back.clone())),
        (vec![&fine, &bad], Ok(taken_back.clone())),
        (vec![&stale, &bad], Ok(taken_back)),
        (vec![&fine, &stale], Err(OcspCheckError::Stale)),
        (vec![&fine, &inverted], Err(OcspCheckError::Stale)),
        (vec![&fine, &was_bad], Err(OcspCheckError::Stale)),
        (vec![&other], Err(OcspCheckError::NoMatchingResponse)),
    ] {
        for reversed in [false, true] {
            let mut rows: Vec<Vec<u8>> = rows.iter().map(|&row| row.clone()).collect();
            if reversed {
                rows.reverse();
            }
            let response = respond(&rows);
            let expected_count = rows.iter().filter(|row| **row != other).count();
            assert_eq!(
                response.responses_for(&leaf, &issuer).count(),
                expected_count
            );
            let status = response
                .check_for_cert(&leaf, &issuer, &now)
                .map(crate::VerifiedStaple::into_status);
            assert_eq!(status, expected);
            let bound = OcspCheckOptions::new(&policy, &now)
                .with_nonce(b"asked")
                .unwrap();
            let bound = response
                .check_for_cert_with_options(&leaf, &issuer, &bound)
                .map(crate::VerifiedStaple::into_status);
            let expected = expected
                .clone()
                .err()
                .unwrap_or(OcspCheckError::NonceMissing);
            assert_eq!(bound.err(), Some(expected));
        }
    }
}

/// Another row can name its certificate by a hash that nobody here knows, with whatever
/// parameters that has. Those of a hash that is known are none or `NULL`.
#[test]
fn an_unknown_hash_in_a_row_spoils_no_other() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let good = ResponseData::good(&leaf, &issuer, at, None).unwrap();
    let data = good.build_tbs_response_data().unwrap();
    let mut fields = Reader::only_sequence(&data).unwrap();
    let head = [
        fields.read_element().unwrap().encoded(),
        fields.read_element().unwrap().encoded(),
    ]
    .concat();
    let row = fields.read_sequence().unwrap().remaining();
    // The rest of the `CertID` is that of the certificate, so the hash alone tells the
    // rows apart, and the other one says something else.
    let mut id = Reader::only_sequence(row).unwrap().read_sequence().unwrap();
    id.read_element().unwrap().encoded();
    let named = id.remaining();
    let signer = CertSigner::Rsa(&key);
    let number = encode_integer(&[7]);
    for (hash, fine) in [
        (straumr_crypto::oid!(1, 2, 3, 4), true),
        (algorithm_oid::ID_SHA256, false),
    ] {
        let id = [
            &algorithm_identifier(
                hash,
                straumr_crypto::der::Parameters::element(&number).unwrap(),
            )[..],
            named,
        ];
        let time = at.to_generalized_time(TimeField::Time).unwrap();
        let revoked = encode_tlv(tag::Tag::context::<1>(), &time);
        let other = [encode_sequence(&id.concat()), revoked, time];
        let other = encode_sequence(&other.concat());
        let rows = encode_sequence(&[&other[..], row].concat());
        let tbs = encode_sequence(&[&head[..], &rows].concat());
        let signature = signer.sign(&tbs).unwrap();
        let response = read_back(ocsp_der(
            tbs,
            &signer.algorithm_identifier(),
            &[],
            &signature,
        ));
        assert_eq!(response.is_ok(), fine, "{hash:?}");
        if let Ok(response) = response {
            assert_eq!(response.responses().len(), 2);
            assert_eq!(
                response
                    .check_for_cert(&leaf, &issuer, &at)
                    .map(crate::VerifiedStaple::into_status),
                Ok(OcspCertStatus::Good)
            );
        }
    }
}

/// The default ceiling applies only when nextUpdate is absent.
#[test]
fn missing_next_update_bounded_by_max_age() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let this_update = Time::utc(2026, 1, 1, 0, 0, 0);
    let resp = ResponseData::good(&leaf, &issuer, this_update, None)
        .unwrap()
        .sign(&signer)
        .unwrap();

    // Two days later.
    let later = Time::utc(2026, 1, 3, 0, 0, 0);
    let policy = SignaturePolicy::modern();

    // The ceiling taken off: accepted.
    let lenient = OcspCheckOptions::new(&policy, &later).without_max_age();
    assert_eq!(
        resp.check_for_cert_with_options(&leaf, &issuer, &lenient)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );

    // The default of one day: the two-day-old response is stale.
    let strict = OcspCheckOptions::new(&policy, &later);
    assert!(matches!(
        resp.check_for_cert_with_options(&leaf, &issuer, &strict)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::MaxAgeExceeded)
    ));

    // 7-day ceiling: still fresh.
    let generous = OcspCheckOptions::new(&policy, &later)
        .with_max_age(core::time::Duration::from_secs(7 * 86_400));
    assert_eq!(
        resp.check_for_cert_with_options(&leaf, &issuer, &generous)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );

    // `max_age` must not touch a response that states its own nextUpdate.
    let with_nu = ResponseData::good(
        &leaf,
        &issuer,
        this_update,
        Some(Time::utc(2026, 2, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&signer)
    .unwrap();
    assert_eq!(
        with_nu
            .check_for_cert_with_options(&leaf, &issuer, &strict)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );
}

/// A missing row is a matching failure. Nobody signs a response with a malformed nonce here.
#[test]
fn what_a_check_misses_is_told_as_that() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let signer = CertSigner::Rsa(&key);
    let good = ResponseData::good(&leaf, &issuer, at, None).unwrap();
    let data = good.build_tbs_response_data().unwrap();
    let mut fields = Reader::only_sequence(&data).unwrap();
    let responder = fields.read_element().unwrap().encoded();
    let produced = fields.read_element().unwrap().encoded();
    let rows = fields.read_element().unwrap().encoded();
    let respond = |rows: &[u8], tail: &[u8]| {
        let tbs = encode_sequence(&[responder, produced, rows, tail].concat());
        let signature = signer.sign(&tbs).unwrap();
        read_back(ocsp_der(
            tbs,
            &signer.algorithm_identifier(),
            &[],
            &signature,
        ))
    };
    let empty = respond(&encode_sequence(&[]), &[]).unwrap();
    assert!(empty.responses().is_empty());
    assert_eq!(
        empty
            .check_for_cert(&leaf, &issuer, &at)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::NoMatchingResponse)
    );

    let damaged = Extension {
        oid: oid::ID_PKIX_OCSP_NONCE.into(),
        critical: false,
        value: encode_octet_string(&[]),
    };
    let extensions = extension::encode_extensions(&[damaged]);
    let damaged = respond(rows, &encode_context::<1>(&extensions));
    assert_eq!(damaged, Err(Error::Malformed(Fault::ResponseNonceLength)));
}

/// A policy that has no use for a key or a signature refuses it as that. An algorithm that
/// nobody here knows is not refused by a policy, and is no bad signature either.
#[test]
fn who_cannot_check_a_signature_says_why() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let good = || ResponseData::good(&leaf, &issuer, at, None).unwrap();
    let response = good().sign(&CertSigner::Rsa(&key)).unwrap();
    let large = SignaturePolicy::modern().with_min_rsa_bits(4096);
    assert_eq!(
        response
            .check_for_cert_with_options(&leaf, &issuer, &OcspCheckOptions::new(&large, &at))
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::KeyPolicy)
    );

    let public = issuer.decoded_key().clone();
    let unknown = OcspResponse::from_der(ocsp_der(
        good().build_tbs_response_data().unwrap(),
        &algorithm_identifier(OID_ARCHIVE_CUTOFF, straumr_crypto::der::Parameters::Absent),
        &[],
        &[1],
    ))
    .unwrap();
    assert_eq!(unknown.signature_algorithm_oid(), OID_ARCHIVE_CUTOFF);
    let policy = SignaturePolicy::modern();
    let opts = OcspCheckOptions::new(&policy, &at);
    let pair = Pair::of(
        &leaf,
        issuer.subject_der(),
        issuer.spki_der(),
        &opts,
        Some(&issuer),
        issuer.key_usage(),
    )
    .unwrap();
    let check =
        |response: &OcspResponse, authority: &Authority<'_>, opts: &OcspCheckOptions<'_>| {
            let mut charges = 0;
            let result = authenticate(response, CandidateSigner::Issuer, authority, opts, || {
                charges += 1;
                Ok::<_, OcspCheckError>(())
            });
            (result.map(|_| ()), charges)
        };
    assert_eq!(check(&response, &pair.authority, &opts), (Ok(()), 1));
    assert_eq!(
        check(
            &response,
            &pair.authority,
            &OcspCheckOptions::new(&large, &at)
        ),
        (Err(OcspCheckError::KeyPolicy), 0)
    );
    assert_eq!(
        check(&unknown, &pair.authority, &opts),
        (Err(OcspCheckError::X509(Error::UnsupportedAlgorithm)), 0)
    );
    let other = Authority {
        key: Cow::Owned(AnyPublicKey::Ecdsa(
            straumr_test_crypto::p384_key(b"responder").public_key(),
        )),
        ..pair.authority
    };
    assert_eq!(
        check(&response, &other, &opts),
        (Err(OcspCheckError::InvalidSignature(Error::KeyMismatch)), 0)
    );
    let unsupported = Err(OcspCheckError::X509(Error::UnsupportedAlgorithm));
    assert_eq!(
        unknown
            .check_for_cert(&leaf, &issuer, &at)
            .map(crate::VerifiedStaple::into_status),
        unsupported
    );
    assert_eq!(
        unknown
            .verify_signature_with_policy(&public, &SignaturePolicy::modern())
            .map_err(OcspCheckError::from)
            .err(),
        unsupported.err()
    );
}

#[test]
fn check_for_cert_accepts_fresh_response() {
    // Baseline: a well-formed response with now inside
    // [thisUpdate, nextUpdate) is accepted.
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
    .sign(&signer)
    .unwrap();
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );
}

#[test]
fn check_for_cert_distinguishes_freshness_from_missing_and_invalid_signatures() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let start = Time::utc(2026, 1, 1, 0, 0, 0);
    let end = Time::utc(2026, 1, 8, 0, 0, 0);
    let resp = ResponseData::good(&leaf, &issuer, start, Some(end))
        .unwrap()
        .sign(&CertSigner::Rsa(&issuer_key))
        .unwrap();
    let before = Time::utc(2025, 12, 31, 23, 59, 59);
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &before)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::FutureThisUpdate)
    );
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &start)
            .map(crate::VerifiedStaple::into_status),
        Ok(OcspCertStatus::Good)
    );
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &end)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::Stale)
    );
    assert_eq!(
        resp.check_for_cert(&issuer, &issuer, &start)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::NoMatchingResponse)
    );

    // An unauthenticated response cannot give a trustworthy freshness verdict.
    let mut der = resp.to_der().to_vec();
    *der.last_mut().unwrap() ^= 1;
    let bad = OcspResponse::from_der(der).unwrap();
    assert_eq!(
        bad.check_for_cert(&leaf, &issuer, &end)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::InvalidSignature(Error::Rsa(
            straumr_crypto::rsa::VerifyError::Verification
        )))
    );
}

// Revocation-path signature-downgrade gate: the BasicOCSPResponse
// signature must be gated by the same SignaturePolicy the chain is. A
// policy that does not permit the staple's signature algorithm must reject
// the response even when the signature itself is cryptographically valid -
// exactly how a SHA-1/MD5-signed staple is refused under
// `SignaturePolicy::modern()` (which omits rsa-pkcs1-sha1). We can't sign
// SHA-1 with the in-tree CertSigner, so we drive the gate with a policy that
// has another algorithm for the same key.
#[test]
fn check_for_cert_rejects_staple_signature_outside_policy() {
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
    .sign(&signer)
    .unwrap();

    // A valid PKCS#1 signature, but the policy has PSS alone.
    let none =
        SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha256);
    assert!(matches!(
        resp.check_for_cert_with_options(&leaf, &issuer, &OcspCheckOptions::new(&none, &now))
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::SignaturePolicy)
    ));
    let opts = OcspCheckOptions::new(&none, &now);
    let pair = Pair::of(
        &leaf,
        issuer.subject_der(),
        issuer.spki_der(),
        &opts,
        Some(&issuer),
        issuer.key_usage(),
    )
    .unwrap();
    assert_eq!(
        resp.check_pair(&pair, &opts, || Err(OcspCheckError::SignatureLimit)),
        Err(OcspCheckError::SignaturePolicy)
    );
    // The direct policy-aware verifier rejects it for the same reason...
    assert!(matches!(
        resp.verify_signature_with_policy(&issuer.decoded_key().clone(), &none)
            .map_err(OcspCheckError::from),
        Err(OcspCheckError::SignaturePolicy)
    ));
    // ...while the policy-free verifier still accepts the (valid) signature,
    // proving the rejection is the policy gate, not a broken signature.
    resp.verify_signature_with(&issuer.decoded_key().clone())
        .unwrap();
    // And under the default modern() policy (which permits rsa-pkcs1-sha256)
    // the same response validates Good.
    assert_eq!(
        resp.check_for_cert(&leaf, &issuer, &now)
            .map(crate::VerifiedStaple::into_status)
            .unwrap(),
        OcspCertStatus::Good
    );
}
