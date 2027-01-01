use super::*;
use crate::x509::fault::{TimeField, TimeRule};

/// Regression: the accessors treated any tag other than `[3]` after
/// the SPKI as "no extensions" and never checked that TBSCertificate
/// ended after them. A `[4] NULL` spliced in before `[3]` silently
/// dropped basicConstraints and the SAN while `check_well_formed`
/// passed, and junk after `[3]` was accepted. Both must be rejected as
/// structurally invalid: `Malformed` for an unexpected element where
/// `[3]` belongs, the DER layer's `TrailingData` for bytes after it.
#[test]
fn tbs_certificate_is_parsed_to_the_end() {
    let exts = [
        extension::basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        extension::subject_alt_name(&[GeneralName::Dns("spliced.example".into())]).unwrap(),
    ];
    // `[4] { NULL }` - a constructed context tag no TBSCertificate
    // field uses - and a bare NULL as trailing junk.
    let stray = [0xA4u8, 0x02, 0x05, 0x00];
    let junk = [0x05u8, 0x00];
    fn structural<T>(r: &Result<T, Error>) -> bool {
        matches!(
            r,
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Unexpected
            )) | Error::Der(straumr_crypto::der::Error::TrailingData))
        )
    }
    let assert_malformed = |cert: &CertificateInspection, what: &str| {
        assert!(
            structural(&Certificate::decode_checked(cert.to_der())),
            "{what}"
        );
        assert!(structural(&cert.ca_status()), "{what}");
        assert!(structural(&cert.subject_alt_names()), "{what}");
        assert!(structural(&cert.critical_extension_oids()), "{what}");
        assert!(structural(&cert.check_well_formed()), "{what}");
    };

    // Baseline: the same forge path without splices parses.
    let ok = forge_v3_cert_with_splices(&[], &exts, &[]);
    ok.check_well_formed().unwrap();
    assert_eq!(ok.ca_status().unwrap(), CaStatus::Ca { path_len: None });
    assert_eq!(ok.subject_alt_names().unwrap(), ["spliced.example"]);
    // Both unique IDs, once each and in order, are still legal in v3.
    let uids = [0x81u8, 0x02, 0x00, 0xAA, 0x82, 0x02, 0x00, 0xBB];
    let with_uids = forge_v3_cert_with_splices(&uids, &exts, &[]);
    assert_eq!(
        with_uids.ca_status().unwrap(),
        CaStatus::Ca { path_len: None }
    );

    assert_malformed(
        &forge_v3_cert_with_splices(&stray, &exts, &[]),
        "[4] before [3]",
    );
    assert_malformed(
        &forge_v3_cert_with_splices(&[], &exts, &junk),
        "junk after [3]",
    );
    assert_malformed(
        &forge_v3_cert_with_splices(&[], &exts, &stray),
        "[4] after [3]",
    );
    // With no extensions at all the trailing element is just as stray.
    assert_malformed(
        &forge_v3_cert_with_splices(&stray, &[], &[]),
        "[4] with no [3]",
    );
    // A repeated or out-of-order unique ID is a stray element too.
    let repeated = [0x81u8, 0x02, 0x00, 0xAA, 0x81, 0x02, 0x00, 0xAA];
    assert_malformed(
        &forge_v3_cert_with_splices(&repeated, &exts, &[]),
        "repeated issuerUniqueID",
    );
    let swapped = [0x82u8, 0x02, 0x00, 0xBB, 0x81, 0x02, 0x00, 0xAA];
    assert_malformed(
        &forge_v3_cert_with_splices(&swapped, &exts, &[]),
        "subjectUniqueID before issuerUniqueID",
    );
    let repeated = [&uids[..], &[0x82, 0x02, 0x00, 0xBB]].concat();
    assert_malformed(
        &forge_v3_cert_with_splices(&repeated, &exts, &[]),
        "repeated subjectUniqueID",
    );
}

/// Either unique ID can be there from v2 on, and is a BIT STRING as DER has it.
#[test]
fn a_unique_id_is_a_bit_string_of_v2_or_later() {
    for version in 0..=2 {
        let read = |ids: &[u8]| {
            let cert = forge_cert_with_splices(version, ids, &[], &[]);
            let strict = Certificate::decode_checked(cert.to_der()).map(drop);
            assert_eq!(cert.check_well_formed(), strict, "{ids:02x?}");
            assert_eq!(cert.extensions().map(drop), strict, "{ids:02x?}");
            strict
        };
        assert_eq!(read(&[]), Ok(()));
        for (tag, too_old, no_bits) in [
            (
                0x81,
                Fault::IssuerUniqueIdVersion,
                Fault::IssuerUniqueIdBits,
            ),
            (
                0x82,
                Fault::SubjectUniqueIdVersion,
                Fault::SubjectUniqueIdBits,
            ),
        ] {
            // Empty, whole octets, and three bits of an octet that are not used.
            for good in [&[0][..], &[0, 0xaa], &[3, 0xa0]] {
                let expected = if version == 0 {
                    Err(Error::Malformed(too_old))
                } else {
                    Ok(())
                };
                let id = straumr_crypto::der::encode_tlv(
                    straumr_crypto::der::tag::Tag::new(tag).unwrap(),
                    good,
                );
                assert_eq!(read(&id), expected, "v{} {id:02x?}", version + 1);
            }
            for bad in [&[][..], &[1], &[3, 0xa1], &[8, 0]] {
                let id = straumr_crypto::der::encode_tlv(
                    straumr_crypto::der::tag::Tag::new(tag).unwrap(),
                    bad,
                );
                assert_eq!(
                    read(&id),
                    Err(Error::Malformed(if version == 0 {
                        too_old
                    } else {
                        no_bits
                    })),
                    "{id:02x?}"
                );
            }
        }
    }
}

// X509-2: RFC 5280 §4.1.2.2 - serial magnitude must fit in 20 octets.
// Build a TBSCertificate with a 21-octet INTEGER body and confirm
// `serial_number` rejects it. Negative serials are already rejected at the
// DER layer by `Reader::read_unsigned_integer`, but exercise that
// path here too so the check stays exercised.
#[test]
fn serial_with_21_octet_magnitude_is_rejected() {
    use straumr_crypto::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("serial-test");
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

    // 21 magnitude bytes all = 0x01: high bit clear so no sign-byte pad
    // is added by encode_integer; the INTEGER body itself is 21 bytes.
    let serial_body = [0x01u8; 21];
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&encode_context::<0>(&encode_integer(&[2])));
    body.extend_from_slice(&encode_integer(&serial_body));
    body.extend_from_slice(&algid);
    body.extend_from_slice(&name.to_der());
    body.extend_from_slice(&validity().to_der().unwrap());
    body.extend_from_slice(&name.to_der());
    body.extend_from_slice(&spki);
    body.extend_from_slice(&extension::encode_extensions_field(&[
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
    ]));
    let tbs = encode_sequence(&body);
    let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
    let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
    let cert = CertificateInspection::owned(der);
    assert!(matches!(
        cert.serial_number(),
        Err(Error::Malformed(Fault::SerialTooLong))
    ));
}

#[test]
fn serial_with_20_octet_magnitude_and_leading_zero_is_accepted() {
    use straumr_crypto::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("serial-test");
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

    // 20 magnitude bytes with the high bit set on the first; encode_integer
    // will prepend a 0x00 sign byte → 21-byte INTEGER body, of which 20 are
    // magnitude. RFC 5280 permits this.
    let mut serial_body = [0xCCu8; 20];
    serial_body[0] = 0x80;
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&encode_context::<0>(&encode_integer(&[2])));
    body.extend_from_slice(&encode_integer(&serial_body));
    body.extend_from_slice(&algid);
    body.extend_from_slice(&name.to_der());
    body.extend_from_slice(&validity().to_der().unwrap());
    body.extend_from_slice(&name.to_der());
    body.extend_from_slice(&spki);
    body.extend_from_slice(&extension::encode_extensions_field(&[
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
    ]));
    let tbs = encode_sequence(&body);
    let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
    let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
    let cert = CertificateInspection::owned(der);
    let serial = cert.serial_number().unwrap();
    assert_eq!(serial.magnitude(), serial_body);
}

#[test]
fn negative_serial_is_rejected() {
    use straumr_crypto::der::{
        encode_bit_string, encode_context, encode_sequence, encode_tlv, tag,
    };

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("neg-serial");
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

    // Forge a negative INTEGER serial (high bit set, no leading 0x00).
    // `Reader::read_unsigned_integer` (called from `serial_number`)
    // must reject this as malformed per X.690.
    let neg = encode_tlv(tag::Tag::INTEGER, &[0xFF, 0x42]);
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&encode_context::<0>(&straumr_crypto::der::encode_integer(
        &[2],
    )));
    body.extend_from_slice(&neg);
    body.extend_from_slice(&algid);
    body.extend_from_slice(&name.to_der());
    body.extend_from_slice(&validity().to_der().unwrap());
    body.extend_from_slice(&name.to_der());
    body.extend_from_slice(&spki);
    body.extend_from_slice(&extension::encode_extensions_field(&[
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
    ]));
    let tbs = encode_sequence(&body);
    let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
    let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
    let cert = CertificateInspection::owned(der);
    assert!(cert.serial_number().is_err());
}

#[test]
fn inspection_order_does_not_hide_readable_fields() {
    use straumr_crypto::der::{encode_bit_string, encode_sequence};
    let algorithm = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let der = encode_sequence(&[encode_sequence(&[]), algorithm, encode_bit_string(&[1])].concat());
    let broken = CertificateInspection::from_der(der.clone()).unwrap();
    assert!(broken.subject().is_err());
    assert!(broken.check_well_formed().is_err());
    let fresh = CertificateInspection::from_der(der).unwrap();
    assert_eq!(broken, fresh);
    assert_eq!(
        broken.signature_algorithm_oid(),
        Ok(algorithm_oid::SHA256_WITH_RSA)
    );
    assert_eq!(
        fresh.signature_algorithm_oid(),
        broken.signature_algorithm_oid()
    );
    assert_eq!(fresh.subject(), broken.subject());

    let ext = extension::basic_constraints(crate::x509::DeclaredRole::EndEntity);
    for entries in [vec![ext.clone()], vec![ext.clone(), ext]] {
        let cert = forge_cert_with_version_and_exts(2, &entries);
        let other = CertificateInspection::from_der(cert.to_der().to_vec()).unwrap();
        assert!(cert.document.inspection.get().is_none());
        let early = cert.clone();
        assert!(core::ptr::eq(cert.to_der(), early.to_der()));
        let concurrent = std::thread::spawn(move || early.extensions());
        let result = cert.extensions();
        assert_eq!(concurrent.join().unwrap(), result);
        assert_eq!(result.is_ok(), entries.len() == 1);
        let cloned = cert.clone();
        assert!(core::ptr::eq(
            cert.inspection().unwrap(),
            cloned.inspection().unwrap()
        ));
        assert_eq!(other.subject().unwrap(), cloned.subject().unwrap());
        assert_eq!(
            other.serial_number().unwrap(),
            cert.serial_number().unwrap()
        );
        assert_eq!(other.spki_der().unwrap(), cert.spki_der().unwrap());
        assert_eq!(other.check_well_formed(), cert.check_well_formed());
        assert_eq!(other.extensions(), result);
        assert_eq!(cloned.extensions(), result);
        assert_eq!(other, cert);
    }
}

/// Whatever was looked at before, and in whichever order, a certificate is refused for its
/// first fault by the order of the strict reader. An inspection goes as far as what it
/// needs is sound, and that it got somewhere says nothing for the certificate.
#[test]
fn inspection_does_not_change_what_is_refused_first() {
    use crate::x509::fault::PssField;
    use straumr_crypto::der::{encode_context, encode_integer, encode_null, encode_string};
    use straumr_crypto::keys::PssRule;
    // What this crate does not read.
    let unsupported = [Error::UnsupportedName, Error::UnsupportedName];
    first_refusals(
        &encode_null(),
        unsupported,
        &[],
        Error::UnsupportedPssParameters,
    );
    // What breaks a rule. A rule names the field that broke it, also to whoever asked for
    // another field.
    let digest = algorithm_identifier(
        algorithm_oid::ID_SHA256,
        straumr_crypto::der::Parameters::Null,
    );
    let mask = [encode_oid(algorithm_oid::ID_MGF1), digest.clone()].concat();
    let default_salt = [
        encode_context::<0>(&digest),
        encode_context::<1>(&encode_sequence(&mask)),
        encode_context::<2>(&encode_integer(&[20])),
    ];
    first_refusals(
        &encode_string(tag::TextTag::UTF8_STRING, "\n"),
        [NameField::Issuer, NameField::Subject].map(|field| field.breaks(NameRule::Control)),
        &encode_sequence(&default_salt.concat()),
        PssField::Signature.breaks(PssRule::ExplicitDefaultSaltLength),
    );
}

/// [`inspection_does_not_change_what_is_refused_first`] for one value that spoils a name, the
/// issuer and the subject in turn, and one that spoils the parameters of the algorithm.
fn first_refusals(
    spoilt: &[u8],
    [issuer, subject]: [Error; 2],
    spoilt_parameters: &[u8],
    parameters: Error,
) {
    use crate::{RootCertStore, StoreError};
    use straumr_crypto::der::{Error as DerError, encode_string, encode_tlv};
    use straumr_crypto::mldsa;

    const SERIAL: usize = 0;
    const MISMATCH: usize = 1;
    const ISSUER: usize = 2;
    const DATE: usize = 3;
    const SUBJECT: usize = 4;
    const PARAMETERS: usize = 5;
    const KEY: usize = 6;
    // In the order in which they are found. No two neighbours have the same error.
    let faults = [
        Error::Der(DerError::At {
            position: 0,
            expected: Some(straumr_crypto::der::tag::INTEGER),
            fault: straumr_crypto::der::Fault::NegativeInteger,
        }),
        Error::Malformed(Fault::SignatureAlgorithms),
        issuer,
        Error::Malformed(Fault::Time(TimeField::NotAfter, TimeRule::Month)),
        subject,
        parameters,
        Error::MlDsaKey(mldsa::Error::InvalidKey {
            set: mldsa::ParameterSet::MlDsa44,
            form: mldsa::KeyForm::Public,
            fault: mldsa::ImportFault::Length,
        }),
    ];

    let key = rsa_test_key_a();
    let build = |has: &dyn Fn(usize) -> bool| {
        let name = DistinguishedName::common_name("faults").to_der();
        let foreign = [&encode_oid(straumr_crypto::oid!(1, 2, 3, 6))[..], spoilt];
        let foreign = encode_tlv(tag::Tag::SET, &encode_sequence(&foreign.concat()));
        let foreign = encode_sequence(&foreign);
        let name = |bad| if bad { foreign.clone() } else { name.clone() };
        let dates = if has(DATE) {
            let first = encode_string(tag::TextTag::UTC_TIME, "240101000000Z");
            let last = encode_string(tag::TextTag::UTC_TIME, "341301000000Z");
            encode_sequence(&[first, last].concat())
        } else {
            validity().to_der().unwrap()
        };
        let algorithm = if has(PARAMETERS) {
            let id = encode_oid(algorithm_oid::ID_RSASSA_PSS);
            encode_sequence(&[&id[..], spoilt_parameters].concat())
        } else {
            algorithm_identifier(
                algorithm_oid::SHA256_WITH_RSA,
                straumr_crypto::der::Parameters::Null,
            )
        };
        let inner = if has(MISMATCH) {
            algorithm_identifier(
                algorithm_oid::SHA384_WITH_RSA,
                straumr_crypto::der::Parameters::Null,
            )
        } else {
            algorithm.clone()
        };
        let spki = if has(KEY) {
            let id = algorithm_identifier(
                mldsa::ParameterSet::MlDsa44.oid(),
                straumr_crypto::der::Parameters::Absent,
            );
            encode_sequence(&[id, encode_bit_string(&[1])].concat())
        } else {
            AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der()
        };
        let tbs = [
            encode_tlv(tag::Tag::INTEGER, if has(SERIAL) { &[0x80] } else { &[1] }),
            inner,
            name(has(ISSUER)),
            dates,
            name(has(SUBJECT)),
            spki,
        ];
        let tbs = encode_sequence(&tbs.concat());
        let signature = encode_bit_string(&key.sign_pkcs1v15::<Sha256>(&tbs).unwrap());
        encode_sequence(&[tbs, algorithm, signature].concat())
    };

    type Look = fn(&CertificateInspection) -> Result<(), Error>;
    const LOOKS: [Look; 7] = [
        |cert| cert.serial_number().map(drop),
        |cert| cert.issuer().map(drop),
        |cert| cert.validity().map(drop),
        |cert| cert.subject().map(drop),
        |cert| cert.spki_der().map(drop),
        |cert| cert.signature_algorithm().map(drop),
        |cert| cert.signature_algorithm_oid().map(drop),
    ];
    // What each fault hides, by the place in `LOOKS`.
    let hidden: [&[usize]; 7] = [&[0], &[], &[1], &[2], &[3], &[5], &[]];

    let judge = |present: &[usize]| {
        let der = build(&|fault| present.contains(&fault));
        let first = present.iter().min().copied();
        let refusal = first.map(|fault| faults[fault].clone());
        // Structure alone has nothing to say of the last two.
        let framing = refusal.clone().filter(|_| first < Some(PARAMETERS));
        let cert = || CertificateInspection::from_der(der.clone()).unwrap();
        let (forwards, backwards, untouched) = (cert(), cert(), cert());
        let there = LOOKS.map(|look| look(&forwards));
        let mut back = LOOKS;
        back.reverse();
        let mut back = back.map(|look| look(&backwards));
        back.reverse();
        assert_eq!(there, back, "{present:?}");
        for (at, found) in there.into_iter().enumerate() {
            let hides = |&&fault: &&usize| hidden[fault].contains(&at);
            let reason = present.iter().filter(hides).min();
            assert_eq!(
                found.err(),
                reason.map(|&fault| faults[fault].clone()),
                "{at}"
            );
        }
        for cert in [&forwards, &backwards, &untouched] {
            assert_eq!(cert.check_well_formed().err(), framing, "{present:?}");
            let strict = Certificate::from_der((cert.to_der()).to_vec()).err();
            assert_eq!(strict, refusal, "{present:?}");
            let mut roots = RootCertStore::new();
            let trusted = roots.add_der(cert.to_der()).err();
            assert_eq!(trusted, refusal.clone().map(StoreError::Certificate));
            assert_eq!(roots.is_empty(), refusal.is_some());
        }
    };
    judge(&[]);
    for fault in SERIAL..=KEY {
        judge(&[fault]);
        for later in fault + 1..=KEY {
            judge(&[fault, later]);
        }
    }

    // A signature is checked over a certificate that no strict reader takes. What says
    // under which algorithm it is counts first, then the policy, then the signature.
    let own = AnyPublicKey::Rsa(key.public_key().clone());
    let other = AnyPublicKey::Rsa(rsa_test_key_b().public_key().clone());
    let modern = crate::signature_registry::SignaturePolicy::modern();
    let nothing = crate::signature_registry::SignaturePolicy::empty();
    let verify = |present: &[usize], by: &AnyPublicKey, policy| {
        let cert =
            CertificateInspection::from_der(build(&|fault| present.contains(&fault))).unwrap();
        let inspected = cert.serial_number();
        assert_eq!(inspected.is_err(), present.contains(&SERIAL));
        cert.verify_signature_with_policy(by, policy)
    };
    for fault in [SERIAL, ISSUER, DATE, SUBJECT, KEY] {
        assert_eq!(verify(&[fault], &own, &modern), Ok(()));
    }
    use crate::x509::Unverified::{Failed, Unchecked};
    for policy in [&modern, &nothing] {
        let both = [MISMATCH, PARAMETERS];
        assert_eq!(
            verify(&both, &other, policy),
            Err(Unchecked(Error::Malformed(Fault::SignatureAlgorithms)))
        );
        assert_eq!(
            verify(&[PARAMETERS], &other, policy),
            Err(Unchecked(faults[PARAMETERS].clone()))
        );
    }
    let refused = Err(crate::x509::Unverified::DisallowedAlgorithm);
    assert_eq!(verify(&[], &other, &nothing), refused);
    assert!(matches!(
        verify(&[], &other, &modern),
        Err(Failed(Error::Rsa(_)))
    ));
}

/// Both dates are read before it is asked whether there is an issuer, and only then in which
/// order they are.
#[test]
fn an_empty_issuer_comes_between_the_dates_and_their_order() {
    use straumr_crypto::der::{encode_context, encode_integer, encode_string};
    let algorithm = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let read = |issuer: &DistinguishedName, dates: [&str; 2]| {
        let dates = dates.map(|date| encode_string(tag::TextTag::UTC_TIME, date));
        let tbs = [
            encode_context::<0>(&encode_integer(&[2])),
            encode_integer(&[1]),
            algorithm.clone(),
            issuer.to_der(),
            encode_sequence(&dates.concat()),
            DistinguishedName::common_name("leaf").to_der(),
            AnyPublicKey::Rsa(rsa_test_key_a().public_key().clone()).to_spki_der(),
        ];
        let signature = encode_bit_string(&[1]);
        let der = [encode_sequence(&tbs.concat()), algorithm.clone(), signature].concat();
        let cert = CertificateInspection::from_der(encode_sequence(&der)).unwrap();
        let strict = Certificate::from_der((cert.to_der()).to_vec()).err();
        assert_eq!(cert.check_well_formed().err(), strict);
        strict
    };
    let (first, last) = ("240101000000Z", "340101000000Z");
    let impossible = "241301000000Z";
    let month = |field: TimeField| Some(field.breaks(TimeRule::Month));
    let nobody = Some(NameField::Issuer.breaks(NameRule::Empty));
    let order = Some(Error::Malformed(Fault::ValidityOrder));
    let (empty, named) = (
        DistinguishedName::new(),
        DistinguishedName::common_name("ca"),
    );
    for (dates, with_none, with_one) in [
        ([first, last], nobody.clone(), None),
        ([last, first], nobody, order),
        (
            [impossible, impossible],
            month(TimeField::NotBefore),
            month(TimeField::NotBefore),
        ),
        (
            [last, impossible],
            month(TimeField::NotAfter),
            month(TimeField::NotAfter),
        ),
    ] {
        assert_eq!(read(&empty, dates), with_none, "{dates:?}");
        assert_eq!(read(&named, dates), with_one, "{dates:?}");
    }
}
