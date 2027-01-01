pub(crate) mod delegation;
mod nonce;

use super::response::{PEM_LABEL, ResponderId, SUCCESSFUL, read_single_response};
use super::*;
use crate::OcspCheckOptions;
use crate::issue::fixtures::{ResponseData, ocsp_der, read_back};
use crate::test_dates::validity;
use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
use crate::x509::fault::{NameField, NameRule, TimeField, TimeRule};
use crate::x509::{
    CertSigner, Certificate, DistinguishedName, Error, Extension, Fault, RevocationReason,
    SignatureAlgorithm, Time, extension, oid,
};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::{
    Oid, Reader, algorithm_identifier, encode_bit_string, encode_context, encode_integer,
    encode_null, encode_octet_string, encode_oid, encode_sequence, encode_tlv, pem_encode, tag,
};
use straumr_crypto::hash::sha1;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rsa::RsaPrivateKey;

/// Build a self-signed issuer + a leaf certificate it signed. The pair
/// is the minimum substrate the OCSP code needs to compute CertID
/// fields and route the verification.
pub(crate) fn issuer_and_leaf() -> (Certificate, Certificate, RsaPrivateKey) {
    let issuer_key = rsa_test_key_a();
    let issuer_dn = DistinguishedName::common_name("OCSP test root");
    let issuer = Certificate::fixture_self_hosts(
        &CertSigner::Rsa(&issuer_key),
        &issuer_dn,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .expect("self-sign issuer");

    let leaf_key = rsa_test_key_b();
    let leaf_dn = DistinguishedName::common_name("OCSP test leaf");
    let signer = CertSigner::Rsa(&issuer_key);
    let leaf_extensions = vec![extension::basic_constraints(
        crate::x509::DeclaredRole::EndEntity,
    )];
    let leaf = Certificate::fixture(
        &signer,
        &issuer_dn,
        Ok(crate::issue::Profile::from_extensions(
            &leaf_dn,
            &AnyPublicKey::Rsa(leaf_key.public_key().clone()),
            &validity(),
            42,
            &leaf_extensions,
        )),
    )
    .expect("issue leaf");

    (issuer, leaf, issuer_key)
}

/// `from_pem` must apply the same trailing-bytes check as `from_der`.
#[test]
fn from_pem_rejects_trailing_bytes() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .sign(&CertSigner::Rsa(&issuer_key))
        .unwrap();
    let mut der = resp.to_der().to_vec();
    der.push(0x00);
    assert!(OcspResponse::from_der(der.clone()).is_err());
    assert!(OcspResponse::from_pem(&pem_encode(PEM_LABEL, &der)).is_err());
    OcspResponse::from_pem(&resp.to_pem()).unwrap();
}

#[test]
fn good_roundtrip_and_verify() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);

    let resp = ResponseData::good(
        &leaf,
        &issuer,
        Time::utc(2026, 1, 1, 0, 0, 0),
        Some(Time::utc(2026, 1, 8, 0, 0, 0)),
    )
    .unwrap()
    .sign(&signer)
    .unwrap();

    // Round-trip through DER + PEM.
    let from_der = OcspResponse::from_der(resp.to_der().to_vec()).unwrap();
    assert_eq!(from_der, resp);
    let pem = resp.to_pem();
    assert!(pem.contains("BEGIN OCSP RESPONSE"));
    let from_pem = OcspResponse::from_pem(&pem).unwrap();
    assert_eq!(from_pem, resp);

    // Locates the row + reports Good.
    let single = resp.responses_for(&leaf, &issuer).next().unwrap();
    assert_eq!(single.status, OcspCertStatus::Good);
    // OCSP carries GeneralizedTime (the 15-byte `YYYYMMDDHHMMSSZ` form);
    // `Time::utc` builds the 13-byte UTCTime repr. Same instant, different
    // string - compare on the underlying Unix epoch.
    assert_eq!(
        single.this_update.to_unix_checked().unwrap(),
        Time::utc(2026, 1, 1, 0, 0, 0).to_unix_checked().unwrap()
    );
    assert_eq!(
        single
            .next_update
            .as_ref()
            .map(|time| time.to_unix_checked().unwrap()),
        Some(Time::utc(2026, 1, 8, 0, 0, 0).to_unix_checked().unwrap())
    );

    // Signature verifies under the issuer key.
    resp.verify_signature_with(&signer.public_key()).unwrap();
}

// RFC 6960 §4.1.1: issuerNameHash must be the hash of the FULL
// DER `Name` TLV (tag + length + content), matching what OpenSSL / Let's
// Encrypt emit - NOT the hash of just the SEQUENCE content. This pins the
// emitted hash to the conformant value so a regression back to hashing the
// stripped body is caught.
#[test]
fn issuer_name_hash_is_over_full_name_tlv() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);

    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    let single = resp.responses_for(&leaf, &issuer).next().unwrap();

    // The full Name TLV (what subject_der returns) is the conformant input.
    let full_name_tlv = issuer.subject_der().as_bytes();
    let expected = sha1(full_name_tlv).to_vec();
    assert_eq!(single.id.issuer_name_hash, expected);

    // And it must NOT equal the hash over the stripped SEQUENCE content -
    // the old (self-consistent but non-interoperable) behavior.
    let mut r = Reader::new(full_name_tlv);
    let content = r.read_tlv(tag::SEQUENCE).unwrap();
    assert_ne!(single.id.issuer_name_hash, sha1(content).to_vec());

    // Matching still works end-to-end with the corrected hashing.
    assert_eq!(single.status, OcspCertStatus::Good);
}

#[test]
fn revoked_with_reason_roundtrip() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);

    let resp = ResponseData::revoked(
        &leaf,
        &issuer,
        Time::utc(2026, 6, 1, 0, 0, 0),
        None,
        Time::utc(2026, 5, 1, 0, 0, 0),
        Some(RevocationReason::KeyCompromise),
    )
    .unwrap()
    .sign(&signer)
    .unwrap();

    let single = resp.responses_for(&leaf, &issuer).next().unwrap();
    match &single.status {
        OcspCertStatus::Revoked {
            revocation_time,
            reason,
        } => {
            // GeneralizedTime round-trip - compare on the instant.
            assert_eq!(
                revocation_time.to_unix_checked().unwrap(),
                Time::utc(2026, 5, 1, 0, 0, 0).to_unix_checked().unwrap()
            );
            assert_eq!(*reason, Some(RevocationReason::KeyCompromise));
        }
        other => panic!("expected revoked, got {other:?}"),
    }
    resp.verify_signature_with(&signer.public_key()).unwrap();
}

#[test]
fn unknown_status_decodes() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);

    // No builder shortcut for Unknown - exercise it by injecting the
    // status directly through the with_status seam.
    let resp = ResponseData::with_status(
        &leaf,
        &issuer,
        Time::utc(2026, 1, 1, 0, 0, 0),
        None,
        OcspCertStatus::Unknown,
    )
    .unwrap()
    .sign(&signer)
    .unwrap();

    let single = resp.responses_for(&leaf, &issuer).next().unwrap();
    assert_eq!(single.status, OcspCertStatus::Unknown);
}

#[test]
fn responder_id_by_name() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);

    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .responder_id_by_name()
        .sign(&signer)
        .unwrap();

    resp.verify_signature_with(&signer.public_key()).unwrap();
    // And the row matches the same way.
    let single = resp.responses_for(&leaf, &issuer).next().unwrap();
    assert_eq!(single.status, OcspCertStatus::Good);
}

#[test]
fn verify_rejects_wrong_key_or_tamper() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .sign(&signer)
        .unwrap();

    // Wrong key (rsa_test_key_b vs issuer's rsa_test_key_a).
    let wrong = AnyPublicKey::Rsa(rsa_test_key_b().public_key().clone());
    assert!(resp.verify_signature_with(&wrong).is_err());

    // Tamper a TBS byte, in a hash so that all of it can still be read → signature no
    // longer covers it.
    let hash = &resp.responses()[0].id.issuer_name_hash;
    let mut der = resp.to_der().to_vec();
    let idx = der.windows(hash.len()).position(|w| w == hash).unwrap();
    der[idx] ^= 0x01;
    let tampered = OcspResponse::from_der(der).unwrap();
    assert!(
        tampered
            .verify_signature_with(&signer.public_key())
            .is_err()
    );
}

#[test]
fn two_phase_external_signing_matches_one_shot() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);

    // One-shot, in-process signing.
    let one_shot = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .sign(&signer)
        .unwrap();

    // Two-phase: the responder key is exercised only on the prepared TBS.
    let prepared = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .prepare(SignatureAlgorithm::RsaPkcs1(
            straumr_crypto::hash::HashId::Sha256,
        ))
        .unwrap();
    let sig = signer.sign(prepared.tbs()).unwrap();
    let two_phase = prepared.finish(&sig).unwrap();

    // RSA PKCS#1 v1.5 is deterministic → byte-identical to the one-shot path.
    assert_eq!(one_shot.to_der(), two_phase.to_der());
    // The externally assembled response verifies against the responder key.
    two_phase
        .verify_signature_with(&signer.public_key())
        .unwrap();
}

/// A status that no check would take at any time is not begun, and none is finished
/// without a signature.
#[test]
fn a_response_is_signed_and_has_its_time() {
    let (issuer, leaf, _) = issuer_and_leaf();
    let from = Time::utc(2026, 1, 1, 0, 0, 0);
    let before = Time::utc(2025, 12, 31, 23, 59, 59);
    let after = Time::utc(2026, 1, 1, 0, 0, 1);
    let (ancient, first) = (Time::utc(1969, 12, 31, 23, 59, 59), Time::from_unix(0));
    let too_early = Fault::Time(TimeField::ThisUpdate, TimeRule::BeforeEpoch);
    let next_too_early = Fault::Time(TimeField::NextUpdate, TimeRule::BeforeEpoch);
    for (this_update, next_update, fault) in [
        (&from, None, None),
        (&from, Some(&after), None),
        (&from, Some(&from), Some(Fault::OcspWindow)),
        (&from, Some(&before), Some(Fault::OcspWindow)),
        (&first, None, None),
        (&ancient, None, Some(too_early)),
        (&ancient, Some(&after), Some(too_early)),
        // What is before 1970 counts before what is in the wrong order.
        (&from, Some(&ancient), Some(next_too_early)),
    ] {
        let good = ResponseData::good(&leaf, &issuer, *this_update, next_update.copied());
        let revoked = ResponseData::revoked(
            &leaf,
            &issuer,
            *this_update,
            next_update.copied(),
            from,
            None,
        );
        for builder in [good, revoked] {
            let expected = fault.map(Error::Malformed);
            assert_eq!(builder.as_ref().err(), expected.as_ref());
            if let Ok(builder) = builder {
                let prepared = builder
                    .prepare(SignatureAlgorithm::RsaPkcs1(
                        straumr_crypto::hash::HashId::Sha256,
                    ))
                    .unwrap();
                assert_eq!(
                    prepared.finish(&[]).err(),
                    Some(Error::Malformed(Fault::EmptySignature))
                );
            }
        }
    }
}

/// A response of an unknown version says nothing, in whichever part it is
/// read. Version 1 may be left out or spelled out.
#[test]
fn only_version_1_of_a_response_is_read() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let plain = ResponseData::good(&leaf, &issuer, at, None)
        .unwrap()
        .build_tbs_response_data()
        .unwrap();
    let fields = Reader::new(&plain).read_tlv(tag::SEQUENCE).unwrap();
    let signer = CertSigner::Rsa(&key);
    let with_version = |version: &[u8]| {
        let tbs = encode_sequence(&[&encode_context::<0>(version)[..], fields].concat());
        let signature = signer.sign(&tbs).unwrap();
        ocsp_der(tbs, &signer.algorithm_identifier(), &[], &signature)
    };
    let v1 = encode_integer(&[0]);
    let spelled_out = OcspResponse::from_der(with_version(&v1)).unwrap();
    assert_eq!(
        spelled_out
            .check_for_cert(&leaf, &issuer, &at)
            .map(crate::VerifiedStaple::into_status),
        Ok(OcspCertStatus::Good)
    );
    assert_eq!(
        OcspResponse::from_der(with_version(&encode_integer(&[1]))),
        Err(OcspError::Invalid(Error::Malformed(Fault::OcspVersion)))
    );
    for version in [[&v1[..], &v1].concat(), Vec::new()] {
        assert!(matches!(
            OcspResponse::from_der(with_version(&version)),
            Err(OcspError::Invalid(Error::Der(_)))
        ));
    }
}

/// `id-pkix-ocsp-archive-cutoff` (RFC 6960 §4.4.4) - one of the
/// status-qualifying extensions that must not be silently dropped.
pub(crate) const OID_ARCHIVE_CUTOFF: Oid<'static> =
    straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 6);

/// Assembles a syntactically complete `OCSPResponse` carrying exactly one
/// `SingleResponse` (status `good`), optionally with `singleExtensions`
/// and/or `responseExtensions`. The signature bytes are filler: the
/// critical-extension gate under test lives in the parser, ahead of any
/// signature verification.
fn handmade_response(
    single_exts: &[Extension],
    response_exts: &[Extension],
) -> Result<OcspResponse, OcspError> {
    OcspResponse::from_der(handmade_der(
        algorithm_oid::ID_SHA1,
        single_exts,
        response_exts,
    ))
}

/// What [`handmade_response`] reads, with the hash algorithm `hash` in its `CertID`.
fn handmade_der(hash: Oid<'_>, single_exts: &[Extension], response_exts: &[Extension]) -> Vec<u8> {
    fn ext_block(exts: &[Extension]) -> Vec<u8> {
        let mut body = Vec::new();
        for e in exts {
            body.extend_from_slice(&e.to_der());
        }
        encode_sequence(&body)
    }

    let mut cert_id_body = algorithm_identifier(hash, straumr_crypto::der::Parameters::Null);
    cert_id_body.extend_from_slice(&encode_octet_string(&[0x11u8; 20]));
    cert_id_body.extend_from_slice(&encode_octet_string(&[0x22u8; 20]));
    cert_id_body.extend_from_slice(&encode_integer(&[0x2a]));
    let cert_id = encode_sequence(&cert_id_body);

    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    let mut sr = cert_id;
    sr.extend_from_slice(&encode_tlv(tag::context_primitive::<0>(), &[])); // good [0] IMPLICIT NULL
    sr.extend_from_slice(&now.to_generalized_time(TimeField::Time).unwrap()); // thisUpdate
    if !single_exts.is_empty() {
        sr.extend_from_slice(&encode_context::<1>(&ext_block(single_exts)));
    }
    let responses = encode_sequence(&encode_sequence(&sr));

    // responderID byKey [2] EXPLICIT KeyHash.
    let mut td = encode_context::<2>(&encode_octet_string(&[0x33u8; 20]));
    td.extend_from_slice(&now.to_generalized_time(TimeField::Time).unwrap()); // producedAt
    td.extend_from_slice(&responses);
    if !response_exts.is_empty() {
        td.extend_from_slice(&encode_context::<1>(&ext_block(response_exts)));
    }
    let tbs = encode_sequence(&td);

    let mut bocsp = tbs;
    bocsp.extend_from_slice(&CertSigner::Rsa(&rsa_test_key_a()).algorithm_identifier());
    bocsp.extend_from_slice(&encode_bit_string(&[0u8; 64]));
    let basic = encode_sequence(&bocsp);

    let mut rb = encode_oid(oid::ID_PKIX_OCSP_BASIC);
    rb.extend_from_slice(&encode_octet_string(&basic));
    let response_bytes = encode_sequence(&rb);

    let mut out = straumr_crypto::der::encode_enumerated(
        straumr_crypto::der::SmallCode::new(SUCCESSFUL).expect("small status or reason"),
    );
    out.extend_from_slice(&encode_context::<0>(&response_bytes));
    encode_sequence(&out)
}

fn ext(id: Oid<'_>, critical: bool) -> Extension {
    Extension {
        oid: id.into(),
        critical,
        // extnValue content - any DER; only criticality is under test.
        value: encode_octet_string(&[0u8; 4]),
    }
}

#[test]
fn a_damaged_sct_list_is_told_apart_from_none() {
    use crate::x509::ListedSct;

    let mut list = ext(
        straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 11129, 2, 4, 5),
        false,
    );
    list.value = encode_octet_string(&[0, 3, 0, 1, 42]);
    let response = handmade_response(core::slice::from_ref(&list), &[]).unwrap();
    let entries = response.responses()[0].sct_list().unwrap().unwrap();
    assert!(matches!(
        &entries[..],
        [ListedSct::Unsupported { version, .. }] if version.get()==42
    ));

    let misplaced =
        handmade_response(&[ext(oid::SCT_LIST, false)], core::slice::from_ref(&list)).unwrap();
    assert!(misplaced.responses()[0].sct_list().unwrap().is_none());
    assert_eq!(misplaced.check_extensions(), Ok(()));

    list.value = encode_octet_string(&[0, 0]);
    let damaged = handmade_response(core::slice::from_ref(&list), &[]).unwrap();
    let fault = Error::Malformed(Fault::EmptySctList);
    assert_eq!(damaged.responses()[0].sct_list(), Err(fault));
    assert_eq!(damaged.check_extensions(), Err(OcspError::Row(0, fault)));
    list.critical = true;
    assert_eq!(
        handmade_response(&[list], &[]),
        Err(OcspError::UnsupportedSingleExtension(
            0,
            oid::OCSP_SCT_LIST.into()
        ))
    );
}

/// RFC 6960 inherits the X.509 §4.2 rule that an unrecognized
/// CRITICAL extension MUST cause rejection. `archive-cutoff` scopes a
/// `good` to archived information about an already-expired certificate;
/// dropping it launders a qualified assertion into an unqualified one.
#[test]
fn critical_unknown_single_extension_rejected() {
    assert_eq!(
        handmade_response(&[ext(OID_ARCHIVE_CUTOFF, true)], &[]),
        Err(OcspError::UnsupportedSingleExtension(
            0,
            OID_ARCHIVE_CUTOFF.into()
        ))
    );
}

/// Same rule on the `responseExtensions` side.
#[test]
fn critical_unknown_response_extension_rejected() {
    let refused = OcspError::UnsupportedExtension(OID_ARCHIVE_CUTOFF.into());
    assert_eq!(
        handmade_response(&[], &[ext(OID_ARCHIVE_CUTOFF, true)]),
        Err(refused.clone())
    );
    // The identifier is there for who asks, and the reason never speaks of an algorithm.
    let said = alloc::format!("{refused} {refused:?}");
    assert!(
        !said.contains("algorithm") && !said.contains("48.1.6"),
        "{said}"
    );
}

/// The gate must not over-reject: non-critical unknown extensions are
/// explicitly ignorable, and the one critical extension we DO process
/// (`id-pkix-ocsp-nonce`) stays acceptable.
#[test]
fn non_critical_and_nonce_extensions_accepted() {
    let resp = handmade_response(
        &[ext(OID_ARCHIVE_CUTOFF, false)],
        &[ext(OID_ARCHIVE_CUTOFF, false)],
    );
    assert_eq!(resp.unwrap().responses().len(), 1);

    let nonce_ok = handmade_response(&[], &[ext(oid::ID_PKIX_OCSP_NONCE, true)]);
    assert_eq!(nonce_ok.unwrap().responses().len(), 1);
}

/// A nonce that is critical can be read, or there is no response. Of one that is not the fault
/// is kept. A nonce beside one status is not the response nonce.
#[test]
fn a_nonce_is_read_where_it_counts() {
    let nonce = |critical, value: &[u8]| Extension {
        oid: oid::ID_PKIX_OCSP_NONCE.into(),
        critical,
        value: value.to_vec(),
    };
    let long = |length| encode_octet_string(&vec![7; length]);
    for (value, bytes) in [
        (long(1), Some(1)),
        (long(128), Some(128)),
        (long(0), None),
        (long(129), None),
        (Vec::new(), None),
        (vec![7; 16], None),
        ([long(8), encode_null()].concat(), None),
    ] {
        for critical in [false, true] {
            let response = handmade_response(&[], &[nonce(critical, &value)]);
            assert_eq!(
                response.is_ok(),
                bytes.is_some() || !critical,
                "{value:02x?}"
            );
            match response {
                Ok(response) => {
                    let read = response.nonce().map(|nonce| nonce.unwrap().len());
                    assert_eq!(read.ok(), bytes, "{value:02x?}");
                    let checked = response.check_extensions();
                    assert_eq!(checked.is_ok(), bytes.is_some(), "{value:02x?}");
                }
                Err(error) => assert!(matches!(error, OcspError::Invalid(_)), "{error:?}"),
            }

            let beside = handmade_response(&[nonce(critical, &value)], &[]);
            if critical {
                let nonce = oid::ID_PKIX_OCSP_NONCE.into();
                let refused = OcspError::UnsupportedSingleExtension(0, nonce);
                assert_eq!(beside, Err(refused));
            } else {
                assert_eq!(beside.unwrap().nonce(), Ok(None));
            }
        }
    }
}

/// What nobody here knows is passed over or refused by what it is, not by how large
/// an arc of it is.
#[test]
fn identifiers_can_be_of_any_size() {
    for id in oid::of_any_size() {
        let of = |critical| [ext(id.as_oid(), critical)];
        let der = handmade_der(id.as_oid(), &of(false), &of(false));
        let response = OcspResponse::from_der(der).unwrap();
        assert_eq!(response.responses()[0].id.hash_alg_oid, id);
        assert_eq!(
            handmade_response(&of(true), &[]),
            Err(OcspError::UnsupportedSingleExtension(0, id.as_oid().into()))
        );
        assert_eq!(
            handmade_response(&[], &of(true)),
            Err(OcspError::UnsupportedExtension(id.as_oid().into()))
        );
    }
}

/// A name has to be one, whoever is asked for. A value in it that this crate does not
/// read is still a value.
#[test]
fn the_name_of_a_responder_is_a_name() {
    let (issuer, leaf, key) = issuer_and_leaf();
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let good = ResponseData::good(&leaf, &issuer, at, None).unwrap();
    let data = good.build_tbs_response_data().unwrap();
    let mut fields = Reader::only_sequence(&data).unwrap();
    fields.read_element().unwrap().encoded();
    let rest = fields.remaining();
    let signer = CertSigner::Rsa(&key);
    let read = |named: &[u8]| {
        let responder = encode_context::<1>(named);
        let tbs = encode_sequence(&[&responder[..], rest].concat());
        OcspResponse::from_der(ocsp_der(tbs, &signer.algorithm_identifier(), &[], &[1])).map(drop)
    };
    let with = |id: Oid<'_>, value: &[u8]| {
        let attribute = encode_sequence(&[&encode_oid(id)[..], value].concat());
        encode_sequence(&encode_tlv(tag::SET, &attribute))
    };
    let private = straumr_crypto::oid!(1, 2, 3, 4);
    let foreign = with(private, &encode_sequence(&encode_null()));
    // What is not read hides nothing after it in the same name.
    let rdns = Reader::only_sequence(&foreign).unwrap().remaining();
    let hiding = encode_sequence(&[rdns, &encode_tlv(tag::SET, &[])].concat());
    for fine in [
        issuer.subject_der().as_bytes(),
        &foreign,
        &with(private, &[0x9f, 0x1f, 1, 0]),
    ] {
        assert_eq!(read(fine), Ok(()), "{fine:02x?}");
    }
    for (bad, rule) in [
        (Vec::new(), None),
        (encode_integer(&[1]), None),
        (
            encode_sequence(&encode_tlv(tag::SET, &[])),
            Some(NameRule::EmptyRdn),
        ),
        (
            with(oid::COMMON_NAME, &encode_tlv(tag::UTF8_STRING, b"\n")),
            Some(NameRule::Control),
        ),
        (
            with(oid::COMMON_NAME, &encode_null()),
            Some(NameRule::NotText),
        ),
        ([foreign, encode_null()].concat(), None),
        (hiding, Some(NameRule::EmptyRdn)),
    ] {
        let Err(OcspError::Invalid(refused)) = read(&bad) else {
            panic!("{bad:02x?}");
        };
        match rule {
            Some(rule) => assert_eq!(refused, NameField::Responder.breaks(rule)),
            None => assert!(matches!(refused, Error::Der(_)), "{bad:02x?} {refused:?}"),
        }
    }
    let neither = encode_context::<3>(&encode_sequence(&[]));
    assert_eq!(
        ResponderId::read(&mut Reader::new(&neither)).err(),
        Some(Error::Malformed(Fault::ResponderChoice))
    );
}

/// Each part of a row by the rule that it breaks.
#[test]
fn a_broken_row_says_what_is_wrong_with_it() {
    let hash = encode_octet_string(&[1; 20]);
    let id = [
        algorithm_identifier(
            algorithm_oid::ID_SHA1,
            straumr_crypto::der::Parameters::Null,
        ),
        hash.clone(),
        hash,
        encode_integer(&[7]),
    ];
    let id = encode_sequence(&id.concat());
    let read = |parts: &[&[u8]]| {
        let row = encode_sequence(&[&id[..], &parts.concat()].concat());
        match read_single_response(&mut Reader::new(&row), 0) {
            Ok(_) => None,
            Err(OcspError::Invalid(error)) => Some(error),
            Err(error) => panic!("{error:?}"),
        }
    };
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    // The same moment in the type that certificates use, and OCSP does not.
    let short = at.to_der_choice(TimeField::Time).unwrap();
    let at = at.to_generalized_time(TimeField::Time).unwrap();
    let good = [0x80, 0];
    assert_eq!(read(&[&good, &at]), None);
    let with_reason = |code| {
        let reason = encode_context::<0>(&[0x0a, 1, code]);
        let status = encode_context::<1>(&[&at[..], &reason].concat());
        let row = encode_sequence(&[&id[..], &status, &at].concat());
        read_single_response(&mut Reader::new(&row), 0).map(|row| row.status)
    };
    assert!(matches!(
        with_reason(0),
        Ok(OcspCertStatus::Revoked { reason: None, .. })
    ));
    assert_eq!(
        with_reason(8),
        Err(OcspError::Invalid(Error::Malformed(Fault::RemoveFromCrl)))
    );
    let wrong_type = |field| Fault::Time(field, TimeRule::Type);
    let reason = encode_context::<0>(&straumr_crypto::der::encode_enumerated(
        straumr_crypto::der::SmallCode::new(7).expect("small status or reason"),
    ));
    let revoked = [
        encode_context::<1>(&short),
        encode_context::<1>(&[&at[..], &reason].concat()),
    ];
    let next = encode_context::<0>(&short);
    for (parts, fault) in [
        (vec![&[0x80, 1, 0][..], &at], Fault::OcspGoodContents),
        (vec![&[0x82, 1, 0], &at], Fault::OcspUnknownContents),
        (vec![&[0x83, 0], &at], Fault::OcspCertStatus),
        (
            vec![&revoked[0], &at],
            wrong_type(TimeField::RevocationTime),
        ),
        (vec![&revoked[1], &at], Fault::RevocationReason),
        (vec![&good, &short], wrong_type(TimeField::ThisUpdate)),
        (vec![&good, &at, &next], wrong_type(TimeField::NextUpdate)),
    ] {
        assert_eq!(read(&parts), Some(Error::Malformed(fault)), "{parts:02x?}");
    }
}

#[test]
fn unknown_response_status_rejected() {
    // ENUMERATED 4 is reserved per the RFC 6960 ASN.1 module.
    let body = encode_sequence(&encode_tlv(0x0a, &[4]));
    assert_eq!(
        OcspResponse::from_der(body),
        Err(OcspError::Invalid(Error::Malformed(
            Fault::OcspResponseStatus
        )))
    );
}

/// An error of the responder is no response, and says which it is.
#[test]
fn an_unsuccessful_answer_is_told_as_what_it_is() {
    use OcspErrorStatus::*;
    for status in [
        MalformedRequest,
        InternalError,
        TryLater,
        SigRequired,
        Unauthorized,
    ] {
        let body = encode_sequence(&encode_tlv(0x0a, &[status as u8]));
        assert_eq!(
            OcspResponse::from_der(body),
            Err(OcspError::Unsuccessful(status))
        );
    }
}

/// The outermost structure is read to its end, and a status with nothing in it is none.
#[test]
fn a_response_has_a_body_if_it_is_successful_and_then_alone() {
    use straumr_crypto::der::Error::TrailingData;
    let good = handmade_response(&[], &[]).unwrap();
    let status = |code| encode_tlv(0x0a, &[code]);
    let mut fields = Reader::only_sequence(good.to_der()).unwrap();
    fields.read_enumerated().unwrap();
    let body = fields.remaining();
    let bytes = |response_type, tail: &[u8]| {
        let fields = [
            encode_oid(response_type),
            encode_octet_string(&[5, 0]),
            tail.to_vec(),
        ];
        encode_sequence(&fields.concat())
    };
    let other = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 99);
    let null = encode_null();
    let trailing = || Some(OcspError::from(TrailingData));
    for (what, parts, refused) in [
        ("fine", [&status(0)[..], body, &[]], None),
        (
            "nothing in it",
            [&status(0), &[], &[]],
            Some(OcspError::Invalid(Error::Malformed(Fault::OcspNoResponse))),
        ),
        ("more after it", [&status(0), body, &null], trailing()),
        ("an error with a body", [&status(3), body, &[]], trailing()),
        (
            "of another type",
            [&status(0), &encode_context::<0>(&bytes(other, &[])), &[]],
            Some(OcspError::UnsupportedType(OcspResponseType(Arc::new(
                other.into(),
            )))),
        ),
        (
            "of another type, and damaged",
            [&status(0), &encode_context::<0>(&bytes(other, &null)), &[]],
            trailing(),
        ),
        (
            "two in the wrapper",
            [
                &status(0),
                &encode_context::<0>(&[bytes(other, &[]), null.clone()].concat()),
                &[],
            ],
            trailing(),
        ),
    ] {
        let response = OcspResponse::from_der(encode_sequence(&parts.concat()));
        assert_eq!(response.err(), refused, "{what}");
    }
}

#[test]
fn next_update_optional() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    let single = resp.responses_for(&leaf, &issuer).next().unwrap();
    assert!(single.next_update.is_none());
}

#[test]
fn sha256_certid_path() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let resp = ResponseData::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .unwrap()
        .hash_algorithm(OcspHash::Sha256)
        .sign(&signer)
        .unwrap();
    let single = resp.responses_for(&leaf, &issuer).next().unwrap();
    assert_eq!(single.id.hash_alg_oid, algorithm_oid::ID_SHA256);
    // 32-byte SHA-256 outputs.
    assert_eq!(single.id.issuer_name_hash.len(), 32);
    assert_eq!(single.id.issuer_key_hash.len(), 32);
}

#[test]
fn impossible_times_are_refused() {
    let (issuer, leaf, issuer_key) = issuer_and_leaf();
    let signer = CertSigner::Rsa(&issuer_key);
    let now = Time::utc(2026, 1, 2, 0, 0, 0);
    for (field, at) in [
        (b"20260102000000Z", TimeField::ProducedAt),
        (b"20260101000000Z", TimeField::ThisUpdate),
        (b"20260108000000Z", TimeField::NextUpdate),
    ] {
        let mut prepared = ResponseData::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .produced_at(now)
        .prepare(SignatureAlgorithm::RsaPkcs1(
            straumr_crypto::hash::HashId::Sha256,
        ))
        .unwrap();
        // Sign an impossible month so refusal cannot be due to a bad signature.
        let offset = prepared
            .tbs
            .windows(field.len())
            .position(|w| w == field)
            .unwrap();
        prepared.tbs[offset + 4..offset + 6].copy_from_slice(b"13");
        let signature = signer.sign(prepared.tbs()).unwrap();
        assert_eq!(
            prepared.finish(&signature).err(),
            Some(Error::Malformed(Fault::Time(at, TimeRule::Month)))
        );
    }
}
