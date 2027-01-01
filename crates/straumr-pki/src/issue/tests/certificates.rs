use super::*;
use crate::issue::fixtures::{build_tbs_raw, legacy_extensions};
use crate::test_dates::validity;
use crate::x509::fault::{
    ExtensionsField, NameField, NameRule, PartyNameField, PartyNameRule, TextName,
};
use alloc::vec::Vec;
use straumr_base::time::UnixSecond;
use straumr_crypto::der::{Oid, encode_bit_string, encode_integer, encode_sequence};
use straumr_crypto::keys::AnyPublicKey;

#[test]
fn issuance_counts_the_sign_pad_and_keeps_wide_serials() {
    let key = straumr_test_crypto::p384_key(b"serial");
    let signer = CertSigner::Ecdsa(&key);
    let name = DistinguishedName::common_name("issuer");
    let dates = Validity::new(
        Time::from_unix(UnixSecond::new(0)),
        Time::from_unix(UnixSecond::new(1000)),
    )
    .unwrap();
    let issue = |serial| {
        Certificate::fixture_self_hosts(
            &signer,
            &name,
            &dates,
            serial,
            crate::x509::DeclaredRole::EndEntity,
            &[],
        )
    };
    for bytes in [&[0x80; 16][..], &[0xff; 19], &[0x7f; 20]] {
        let number = SerialNumber::from_magnitude(bytes);
        let cert = issue(number.clone()).unwrap();
        assert_eq!(cert.serial_number(), number);
        cert.verify_signature_with(&signer.public_key()).unwrap();
    }
    for (bytes, fault) in [
        (&[0][..], Fault::SerialZero),
        (&[0x80; 20], Fault::SerialTooWide),
        (&[1; 21], Fault::SerialTooWide),
    ] {
        let number = SerialNumber::from_magnitude(bytes);
        assert_eq!(issue(number.clone()), Err(Error::Malformed(fault)));
        assert!(matches!(
            Certificate::fixture_tbs(SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),&name,Ok(crate::issue::Profile::from_extensions(&name,&signer.public_key(),&dates,number,&[]))),
            Err(Error::Malformed(refused)) if refused == fault
        ));
    }
}

/// Whoever signs certificates or CRLs is found by its subject, so a
/// `subjectAltName` does not stand in for it.
#[test]
fn an_authority_has_a_subject() {
    use crate::x509::KeyUsageBits as Ku;
    let key = straumr_test_crypto::p384_key(b"authority");
    let signer = CertSigner::Ecdsa(&key);
    let public = signer.public_key();
    let validity = validity();
    let cn = DistinguishedName::common_name;
    let (ca, empty) = (cn("ca"), DistinguishedName::new());
    let mut san = extension::subject_alt_name(&[GeneralName::Dns("host.example".into())]).unwrap();
    san.critical = true;
    let read = |subject: &DistinguishedName, extensions: &[Extension]| {
        let algorithm = signer.algorithm_identifier();
        let spki = public.to_spki_der();
        let (issuer, subject) = (ca.to_der(), subject.to_der());
        let tbs = build_tbs_raw(
            1, &issuer, &subject, &validity, &spki, &algorithm, extensions,
        )
        .unwrap();
        let der = [tbs, algorithm, encode_bit_string(&[1])].concat();
        let cert = crate::x509::CertificateInspection::from_der(encode_sequence(&der)).unwrap();
        // It leaves out what extensions say.
        assert_eq!(cert.check_well_formed(), Ok(()));
        Certificate::from_der((cert.to_der()).to_vec()).map(|_| ())
    };
    let issue = |subject: &DistinguishedName, extensions: &[Extension]| {
        Certificate::fixture(
            &signer,
            &ca,
            Ok(crate::issue::Profile::from_extensions(
                subject, &public, &validity, 1, extensions,
            )),
        )
        .map(|_| ())
    };
    let usage = |bits| extension::key_usage(bits).unwrap();
    let basic = |ca, limit| {
        extension::basic_constraints(if ca {
            crate::x509::DeclaredRole::Ca { path_len: limit }
        } else {
            crate::x509::DeclaredRole::EndEntity
        })
    };
    for (extra, signs) in [
        (alloc::vec![], false),
        (alloc::vec![basic(false, None)], false),
        (alloc::vec![usage(Ku::DIGITAL_SIGNATURE)], false),
        (alloc::vec![basic(true, None)], true),
        (
            alloc::vec![
                basic(true, Some(crate::x509::CertificateCount(0))),
                usage(Ku::DIGITAL_SIGNATURE)
            ],
            true,
        ),
        (
            alloc::vec![
                basic(false, None),
                usage(Ku::DIGITAL_SIGNATURE | Ku::CRL_SIGN)
            ],
            true,
        ),
        (alloc::vec![usage(Ku::KEY_CERT_SIGN)], true),
    ] {
        let extensions = [&extra[..], core::slice::from_ref(&san)].concat();
        let expected = if signs {
            Err(Error::Malformed(Fault::NamelessAuthority))
        } else {
            Ok(())
        };
        assert_eq!(issue(&empty, &extensions), expected, "{extra:?}");
        assert_eq!(read(&empty, &extensions), expected, "{extra:?}");
        assert_eq!(issue(&cn("named"), &extensions), Ok(()));
        assert_eq!(read(&cn("named"), &extensions), Ok(()));
    }
    // The same decoder judges a named subject and an empty one.
    for oid in [oid::BASIC_CONSTRAINTS, oid::KEY_USAGE] {
        let unreadable = Extension {
            oid: oid.into(),
            critical: true,
            value: straumr_crypto::der::encode_null(),
        };
        let extensions = [unreadable, san.clone()];
        for subject in [&empty, &cn("named")] {
            let expected = read(subject, &extensions);
            assert!(expected.is_err());
            assert_eq!(issue(subject, &extensions), expected);
        }
    }

    let hosts = ["host.example"];
    let request = CertificationRequest::request_hosts(&signer, &empty, &hosts).unwrap();
    for is_ca in [false, true] {
        for issued in [
            Certificate::fixture(
                &signer,
                &ca,
                crate::issue::Profile::new(
                    &empty,
                    &public,
                    &validity,
                    1,
                    if is_ca {
                        crate::x509::DeclaredRole::Ca { path_len: None }
                    } else {
                        crate::x509::DeclaredRole::EndEntity
                    },
                )
                .fixture_names(&hosts),
            ),
            Certificate::fixture(
                &signer,
                &ca,
                crate::issue::Profile::from_request(
                    request
                        .verify_self_signed()
                        .unwrap()
                        .review(if is_ca {
                            crate::x509::DeclaredRole::Ca { path_len: None }
                        } else {
                            crate::x509::DeclaredRole::EndEntity
                        })
                        .unwrap()
                        .authorize(|_| true)
                        .unwrap(),
                    &validity,
                    1,
                ),
            ),
        ] {
            assert_eq!(
                issued.err(),
                is_ca.then_some(Error::Malformed(Fault::NamelessAuthority))
            );
        }
    }
}

/// What names nobody, or no reader takes, is not signed beside a subject
/// either. Beyond that the names are the caller's.
#[test]
fn a_san_names_somebody() {
    use GeneralName::{Dns, Email, Ip, Uri};
    use alloc::string::String;
    use straumr_crypto::der::{encode_oid, encode_string, encode_tlv, tag};
    let key = straumr_test_crypto::p384_key(b"san");
    let signer = CertSigner::Ecdsa(&key);
    let public = signer.public_key();
    let validity = validity();
    let cn = DistinguishedName::common_name;
    let issue = |extensions: &[Extension]| {
        Certificate::fixture(
            &signer,
            &cn("ca"),
            Ok(crate::issue::Profile::from_extensions(
                &cn("leaf"),
                &public,
                &validity,
                1,
                extensions,
            )),
        )
    };
    let raw = |critical, entries: &[Vec<u8>]| Extension {
        oid: oid::SUBJECT_ALT_NAME.into(),
        critical,
        value: encode_sequence(&entries.concat()),
    };
    // The reader looks at the structure and verifies no signature.
    let read = |san: &Extension| {
        let algorithm = signer.algorithm_identifier();
        let spki = public.to_spki_der();
        let (issuer, subject) = (cn("ca").to_der(), cn("leaf").to_der());
        let extensions = core::slice::from_ref(san);
        let tbs = build_tbs_raw(
            1, &issuer, &subject, &validity, &spki, &algorithm, extensions,
        )
        .unwrap();
        let der = [tbs, algorithm, encode_bit_string(&[1])].concat();
        Certificate::from_der(encode_sequence(&der)).map(|_| ())
    };

    let host = || Dns("host.example".into());
    let empty = DistinguishedName::new().to_name().unwrap();
    let mapped = core::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
    let blank = Fault::AltNameBlank;
    for (bad, fault) in [
        (Dns(String::new().into()), blank(TextName::Dns)),
        (Dns(" ".into()), blank(TextName::Dns)),
        (Dns("::1".into()), Fault::DnsNameIsAddress),
        (Dns("10.0.0.1".into()), Fault::DnsNameIsAddress),
        (Dns("a..example".into()), Fault::DnsNameLabel),
        (Dns("a\nb".into()), Fault::AltNameText(TextName::Dns)),
        (Email(String::new().into()), blank(TextName::Email)),
        (Email("  ".into()), blank(TextName::Email)),
        (Uri(String::new().into()), blank(TextName::Uri)),
        (Uri(" ".into()), blank(TextName::Uri)),
        (Ip(mapped.into()), Fault::MappedAltAddress),
        (
            GeneralName::DirectoryName(empty),
            Fault::Name(NameField::AltName, NameRule::Empty),
        ),
    ] {
        assert_eq!(
            extension::subject_alt_name(&[host(), bad.clone()]),
            Err(Error::Malformed(fault))
        );
        for critical in [false, true] {
            let san = raw(critical, &[host().to_der(), bad.to_der()]);
            let refused = issue(core::slice::from_ref(&san)).err();
            assert_eq!(refused, Some(Error::Malformed(fault)), "{bad:?}");
            assert_eq!(read(&san), Err(Error::Malformed(fault)), "{bad:?}");
        }
    }
    assert!(issue(&[raw(false, &[])]).is_err());

    // A form or an attribute that only this crate cannot read.
    let rdn = |id: Oid<'_>, value: Vec<u8>| {
        encode_tlv(
            tag::Tag::SET,
            &encode_sequence(&[encode_oid(id), value].concat()),
        )
    };
    let line = encode_string(tag::TextTag::UTF8_STRING, "1 Street");
    let postal_address = rdn(straumr_crypto::oid!(2, 5, 4, 16), encode_sequence(&line));
    let directory = |rdns: &[u8]| {
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa4>(),
            &encode_sequence(rdns),
        )
    };
    let id = [&[0x69, 0x83][..], &[0xff; 17], &[0x7f]].concat();
    // Forms by their type, with a value beside an `otherName`'s OID.
    let type_id = [6, 3, 0x2a, 3, 4];
    let other = |value: &[u8]| {
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa0>(),
            &[&type_id[..], value].concat(),
        )
    };
    let party = |value: &[u8]| encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xa5>(), value);
    // The type "a" with the value "b", and the common name "x".
    let domain_defined = [0x30, 8, 0x30, 6, 0x13, 1, b'a', 0x13, 1, b'b'];
    let extended = [0x31, 10, 0x30, 8, 0x80, 1, 1, 0xa1, 3, 0x13, 1, b'x'];
    let unread = [
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x88>(),
            &[0x2b, 6, 1],
        ),
        encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x88>(), &id),
        other(&[0xa0, 3, tag::UTF8_STRING, 1, b'x']),
        // Its type can have a tag number that nothing here uses.
        other(&[0xa0, 3, 0x9f, 0x1f, 0]),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa0>(),
            &[&encode_tlv(tag::Tag::OID, &id)[..], &[0xa0, 2, 5, 0]].concat(),
        ),
        encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xa3>(), &[0x30, 0]),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
            &[&[0x30, 0][..], &domain_defined, &extended].concat(),
        ),
        party(&[0xa1, 3, tag::UTF8_STRING, 1, b'x']),
        party(&[0xa0, 3, 0x13, 1, b'x', 0xa1, 4, 0x1e, 2, 0, b'x']),
    ]
    .map(|entry| (entry, Ok(())));
    let unread_value = (directory(&postal_address), Err(Error::UnsupportedName));
    // Whether the extension is critical is for whoever relies on the certificate.
    for (entry, expected) in unread.into_iter().chain([unread_value]) {
        for is_critical in [false, true] {
            let san = raw(is_critical, core::slice::from_ref(&entry));
            assert_eq!(
                issue(core::slice::from_ref(&san)).map(drop),
                expected,
                "{entry:02x?}"
            );
            assert_eq!(read(&san), expected, "{entry:02x?}");
            // It hides nothing that is wrong on either side of it.
            let bad = Dns(String::new().into()).to_der();
            for entries in [[entry.clone(), bad.clone()], [bad, entry.clone()]] {
                let hiding = raw(is_critical, &entries);
                assert_eq!(
                    read(&hiding),
                    Err(Error::Malformed(Fault::AltNameBlank(TextName::Dns)))
                );
                assert_eq!(
                    issue(&[hiding]).err(),
                    Some(Error::Malformed(Fault::AltNameBlank(TextName::Dns)))
                );
            }
            let mut trailing = san;
            trailing.value.extend([5, 0]);
            let expected = Error::Der(straumr_crypto::der::Error::TrailingData);
            assert_eq!(read(&trailing), Err(expected.clone()));
            assert_eq!(issue(&[trailing]).err(), Some(expected));
        }
    }
    let empty_rdn = encode_tlv(tag::Tag::SET, &[]);
    for bad in [
        directory(&[&postal_address[..], &empty_rdn].concat()),
        directory(&[&empty_rdn[..], &postal_address].concat()),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x88>(),
            &[0x2b, 0x80, 1],
        ),
        encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xa0>(), &[0xff]),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa0>(),
            &[6, 2, 0x2b, 0x80, 0xa0, 2, 5, 0],
        ),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa0>(),
            &[0x30, 9, 6, 3, 0x2a, 3, 4, 0xa0, 2, 5, 0],
        ),
        other(&[]),
        other(&[0xa0, 0]),
        other(&[0xa0, 4, 5, 0, 5, 0]),
        other(&[0xa0, 2, 5, 0, 5, 0]),
        other(&[0xa1, 2, 5, 0]),
        encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xa3>(), &[5, 0]),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
            &[0x30, 0, 0x30, 0],
        ),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
            &[0x30, 0, 0x31, 0],
        ),
        // An extended attribute is a SEQUENCE.
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
            &[0x30, 0, 0x31, 3, 2, 1, 1],
        ),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
            &[0x30, 0, 0x31, 3, 0x9f, 0x1f, 0],
        ),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
            &[0x30, 0, 5, 0],
        ),
        party(&[0x30, 0]),
        party(&[0xa1, 3, tag::PRINTABLE_STRING, 1, 0]),
        // U+1F600 is beyond the plane that a BMPString has.
        party(&[0xa1, 6, 0x1e, 4, 0xd8, 0x3d, 0xde, 0]),
        party(&[0xa0, 3, tag::UTF8_STRING, 1, b'x']),
        party(&[0xa1, 2, 5, 0]),
        party(&[0xa1, 2, tag::UTF8_STRING, 0]),
        party(&[0xa1, 3, tag::UTF8_STRING, 1, 0xff]),
        party(&[0xa1, 3, tag::IA5_STRING, 1, b'x']),
        party(&[0xa1, 3, tag::UTF8_STRING, 1, b'x', 5, 0]),
    ] {
        for is_critical in [false, true] {
            let san = raw(is_critical, core::slice::from_ref(&bad));
            let refused = read(&san).unwrap_err();
            assert_ne!(refused, Error::UnsupportedName, "{bad:02x?}");
            assert_eq!(issue(&[san]).err(), Some(refused), "{bad:02x?}");
        }
    }
    // An identifier that is none is the same defect as anywhere else.
    for bad in [
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x88>(),
            &[0x2b, 0x80, 1],
        ),
        encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa0>(),
            &[6, 2, 0x2b, 0x80, 0xa0, 2, 5, 0],
        ),
    ] {
        let san = raw(false, &[bad]);
        let expected = Error::Der(straumr_crypto::der::Error::Malformed);
        assert_eq!(read(&san), Err(expected));
    }
    // A rule that is broken is told, in each way to read the list and beside a name that
    // is only unsupported.
    let name = |rule| Fault::Name(NameField::AltName, rule);
    let part = |field, rule| Fault::PartyName(field, rule);
    let party_name = |rule| part(PartyNameField::PartyName, rule);
    for (bad, fault) in [
        (directory(&empty_rdn), name(NameRule::EmptyRdn)),
        (
            directory(&rdn(
                oid::COMMON_NAME,
                encode_string(tag::TextTag::UTF8_STRING, "\n"),
            )),
            name(NameRule::Control),
        ),
        (
            encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
                &[0x30, 0, 0x30, 0],
            ),
            Fault::X400Attributes,
        ),
        (
            encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0xa3>(),
                &[0x30, 0, 0x31, 0],
            ),
            Fault::X400Extensions,
        ),
        (
            party(&[0xa0, 2, tag::UTF8_STRING, 0, 0xa1, 2, tag::UTF8_STRING, 0]),
            part(PartyNameField::NameAssigner, PartyNameRule::Empty),
        ),
        (
            party(&[0xa1, 3, tag::PRINTABLE_STRING, 1, 0]),
            party_name(PartyNameRule::Control),
        ),
        (
            party(&[0xa1, 6, 0x1e, 4, 0xd8, 0x3d, 0xde, 0]),
            party_name(PartyNameRule::Supplementary),
        ),
        (
            party(&[0xa1, 2, tag::UTF8_STRING, 0]),
            party_name(PartyNameRule::Empty),
        ),
        (
            party(&[0xa1, 3, tag::UTF8_STRING, 1, 0xff]),
            party_name(PartyNameRule::Encoding),
        ),
        (
            party(&[0xa1, 3, tag::IA5_STRING, 1, b'x']),
            party_name(PartyNameRule::Type),
        ),
        (
            encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x89>(), b"x"),
            Fault::AltNameForm,
        ),
        (
            encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x87>(), &[10, 0, 0]),
            Fault::AltAddressLength,
        ),
    ] {
        let foreign = directory(&postal_address);
        for entries in [
            alloc::vec![bad.clone()],
            alloc::vec![foreign.clone(), bad.clone()],
            alloc::vec![bad, foreign],
        ] {
            let san = raw(false, &entries);
            assert_eq!(read(&san), Err(Error::Malformed(fault)));
            assert_eq!(issue(&[san]).err(), Some(Error::Malformed(fault)));
        }
    }
    for (form, fault) in [
        (0xa0, Fault::EmptyAltName(GeneralNameForm::Other)),
        (0x81, blank(TextName::Email)),
        (0x82, blank(TextName::Dns)),
        (0xa3, Fault::EmptyAltName(GeneralNameForm::X400)),
        (0xa5, Fault::EmptyAltName(GeneralNameForm::EdiParty)),
        (0x86, blank(TextName::Uri)),
        (0x87, Fault::AltAddressLength),
        (0x88, Fault::EmptyAltName(GeneralNameForm::RegisteredId)),
    ] {
        for is_critical in [false, true] {
            let san = raw(
                is_critical,
                &[encode_tlv(
                    straumr_crypto::der::tag::Tag::new(form).unwrap(),
                    &[],
                )],
            );
            assert_eq!(read(&san), Err(Error::Malformed(fault)), "{form:02x}");
            assert_eq!(
                issue(&[san]).err(),
                Some(Error::Malformed(fault)),
                "{form:02x}"
            );
        }
    }

    // It can be read and names nobody.
    let blank = cn(" ").to_der();
    let san = raw(
        false,
        &[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa4>(),
            &blank,
        )],
    );
    assert_eq!(read(&san), Ok(()));
    assert_eq!(
        issue(&[san]).err(),
        Some(Error::Malformed(Fault::Name(
            NameField::AltName,
            NameRule::Blank
        )))
    );

    let trailing = [
        encode_sequence(&postal_address),
        straumr_crypto::der::encode_null(),
    ]
    .concat();
    let san = raw(
        false,
        &[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa4>(),
            &trailing,
        )],
    );
    let expected = Some(Error::Der(straumr_crypto::der::Error::TrailingData));
    assert_eq!(issue(core::slice::from_ref(&san)).err(), expected);
    assert_eq!(read(&san).err(), expected);

    // Which of two would count is open.
    let san = extension::subject_alt_name(&[host()]).unwrap();
    assert!(issue(&[san.clone(), san]).is_err());
    let general = |host: &str| {
        Certificate::fixture(
            &signer,
            &cn("ca"),
            crate::issue::Profile::new(
                &cn("leaf"),
                &public,
                &validity,
                1,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[host]),
        )
    };
    assert!(general("10.0.0.1").is_ok());
    assert!(general("*.host.example").is_ok());
    assert!(general("::1").is_ok());
    assert!(general("10.1").is_err());
}

/// Both ways to a signature refuse what no verifier would take, and what
/// they let through can be read.
#[test]
fn an_identity_that_no_reader_takes_is_not_signed() {
    let key = straumr_test_crypto::p384_key(b"identity");
    let signer = CertSigner::Ecdsa(&key);
    let public = signer.public_key();
    let validity = validity();
    let issue = |issuer: &DistinguishedName, subject: &DistinguishedName, serial, exts: &[_]| {
        let prepared = Certificate::fixture_tbs(
            SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            issuer,
            Ok(crate::issue::Profile::from_extensions(
                subject, &public, &validity, serial, exts,
            )),
        );
        let issued = Certificate::fixture(
            &signer,
            issuer,
            Ok(crate::issue::Profile::from_extensions(
                subject, &public, &validity, serial, exts,
            )),
        );
        assert_eq!(prepared.is_ok(), issued.is_ok());
        issued.map(|cert| Certificate::from_der((cert.to_der()).to_vec()).unwrap())
    };
    let (empty, cn) = (DistinguishedName::new(), DistinguishedName::common_name);
    let (ca, leaf) = (cn("ca"), cn("leaf"));
    issue(&ca, &leaf, 1, &[]).unwrap();
    for (issuer, subject, serial) in [
        (&ca, &leaf, 0),
        (&empty, &leaf, 1),
        (&ca, &empty, 1),
        (&ca, &cn("two\nlines"), 1),
        (&cn("nul\0"), &leaf, 1),
        (&ca, &cn("leaf").with_country("Ø"), 1),
        (
            &ca,
            &cn("leaf").with_email_address("a@bücher.example".into()),
            1,
        ),
    ] {
        assert!(issue(issuer, subject, serial, &[]).is_err(), "{subject:?}");
    }
    let mut san = extension::subject_alt_name(&[GeneralName::Dns("host.example".into())]).unwrap();
    assert!(issue(&ca, &empty, 1, core::slice::from_ref(&san)).is_err());
    san.critical = true;
    let san = core::slice::from_ref(&san);
    issue(&ca, &empty, 1, san).unwrap();

    // A blank name is no empty one, so nothing takes its place. One that was
    // read is no better than one that would be written.
    assert!(issue(&ca, &cn(""), 1, san).is_err());
    assert!(issue(&ca, &cn("leaf").with_organization(" "), 1, san).is_err());
    let blank = Name::from_der(&cn("").to_der()).unwrap();
    let ca = ca.to_name().unwrap();
    for (issuer, subject, field) in [
        (&ca, &blank, NameField::Subject),
        (&blank, &ca, NameField::Issuer),
    ] {
        let issued = Certificate::fixture(
            &signer,
            issuer,
            Ok(crate::issue::Profile::from_extensions(
                subject, &public, &validity, 1, san,
            )),
        );
        assert_eq!(
            issued.err(),
            Some(Error::Malformed(Fault::Name(field, NameRule::Blank)))
        );
        let algorithm = SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384);
        let prepared = Certificate::fixture_tbs(
            algorithm,
            issuer,
            Ok(crate::issue::Profile::from_extensions(
                subject, &public, &validity, 1, san,
            )),
        );
        assert_eq!(
            prepared.err(),
            Some(Error::Malformed(Fault::Name(field, NameRule::Blank)))
        );
    }
    // It is still read.
    let algorithm = signer.algorithm_identifier();
    let spki = public.to_spki_der();
    let tbs = build_tbs_raw(
        1,
        blank.to_der(),
        blank.to_der(),
        &validity,
        &spki,
        &algorithm,
        &[],
    )
    .unwrap();
    let der = encode_sequence(&[tbs, algorithm, encode_bit_string(&[1])].concat());
    let read = Certificate::from_der(der.clone()).unwrap();
    assert_eq!(read.to_der(), der);
    assert_eq!(read.subject(), blank);
}

/// What an extension holds is the caller's affair, and nothing else becomes it over an
/// extension that this crate cannot read: whoever signs elsewhere is not handed a
/// certificate that no reader takes either.
#[test]
fn an_unreadable_extension_hides_nothing() {
    use crate::x509::{ParseLimit, fault::ExtensionsRule};
    use straumr_crypto::der::encode_null;
    use straumr_crypto::rsa::{ModulusSizes, RsaPublicKey};

    #[derive(Clone)]
    struct Order {
        issuer: DistinguishedName,
        validity: Validity,
        public: AnyPublicKey,
        serial: u64,
        extensions: Vec<Extension>,
    }
    let key = straumr_test_crypto::p384_key(b"hiding");
    let signer = CertSigner::Ecdsa(&key);
    let subject = DistinguishedName::common_name("leaf");
    let issue = |order: &Order| {
        let prepared = Certificate::fixture_tbs(
            SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            &order.issuer,
            Ok(crate::issue::Profile::from_extensions(
                &subject,
                &order.public,
                &order.validity,
                order.serial,
                &order.extensions,
            )),
        );
        let issued = Certificate::fixture(
            &signer,
            &order.issuer,
            Ok(crate::issue::Profile::from_extensions(
                &subject,
                &order.public,
                &order.validity,
                order.serial,
                &order.extensions,
            )),
        );
        assert_eq!(prepared.err(), issued.as_ref().err().cloned());
        issued
    };
    // No key is smaller than what the reader of certificates takes.
    let smallest = {
        let bits = ModulusSizes::SUPPORTED.min();
        let modulus = alloc::vec![0xff; usize::try_from(bits / 8).unwrap()];
        let der = encode_sequence(&[encode_integer(&modulus), encode_integer(&[3])].concat());
        let key = RsaPublicKey::from_pkcs1_der_with_sizes(&der, ModulusSizes::SUPPORTED).unwrap();
        assert_eq!(key.modulus_bits(), bits);
        AnyPublicKey::Rsa(key)
    };
    let at = |year| Time::utc(year, 1, 1, 0, 0, 0);
    // There are enough of them that nobody knows.
    let filled = |mut extensions: Vec<Extension>, count: usize| {
        for last in 0..100 {
            if extensions.len() < count {
                extensions.push(Extension {
                    oid: Oid::from_body(&[0x2a, 3, last]).unwrap().into(),
                    critical: false,
                    value: encode_null(),
                });
            }
        }
        extensions
    };

    let san = |critical, entry: &[u8]| Extension {
        oid: oid::SUBJECT_ALT_NAME.into(),
        critical,
        value: encode_sequence(entry),
    };
    let unreadable = Extension {
        oid: oid::BASIC_CONSTRAINTS.into(),
        critical: true,
        value: encode_null(),
    };
    let host = GeneralName::Dns("host.example".into()).to_der();
    for (extension, readable) in [
        (san(false, &host), true),
        // A `registeredID`, which only whoever relies on it has to know.
        (san(true, &[0x88, 3, 0x2b, 6, 1]), true),
        (unreadable, false),
    ] {
        let sound = Order {
            issuer: DistinguishedName::common_name("ca"),
            validity: Validity::new(at(2024), at(2034)).unwrap(),
            public: signer.public_key(),
            serial: 1,
            extensions: alloc::vec![extension],
        };
        assert!(matches!(
            Validity::new(at(2034), at(2024)),
            Err(Error::Malformed(Fault::ValidityOrder))
        ));
        let instant = Validity::new(at(2024), at(2024)).unwrap();
        let cap = crate::x509::ParseLimit::Extensions.max();
        let most = filled(sound.extensions.clone(), cap);
        for order in [
            sound.clone(),
            Order {
                validity: instant,
                ..sound.clone()
            },
            Order {
                extensions: most,
                ..sound.clone()
            },
            Order {
                public: smallest.clone(),
                ..sound.clone()
            },
        ] {
            let issued = issue(&order);
            assert_eq!(issued.is_ok(), readable);
            let cert = issued
                .map(|c| crate::x509::CertificateInspection::from_der(c.to_der().to_vec()).unwrap())
                .unwrap_or_else(|error| {
                    let fixture = Certificate::fixture_with_extensions(
                        &signer,
                        &order.issuer,
                        &subject,
                        &order.public,
                        &order.validity,
                        order.serial,
                        &order.extensions,
                    );
                    assert_eq!(
                        Certificate::from_der((fixture.to_der()).to_vec()).unwrap_err(),
                        error
                    );
                    fixture
                });
            assert_eq!(cert.check_well_formed(), Ok(()));
            assert_eq!(
                Certificate::from_der((cert.to_der()).to_vec()).is_ok(),
                readable
            );
        }

        let twice = [&sound.extensions[..], &sound.extensions].concat();
        let too_many = filled(sound.extensions.clone(), cap + 1);
        // The repeated one is the last of them, beyond where the count is over.
        let both = [&too_many[..], &too_many[cap..]].concat();
        for (order, expected) in [
            (
                Order {
                    extensions: too_many,
                    ..sound.clone()
                },
                Error::ExtensionLimit(ExtensionsField::Certificate, ParseLimit::Extensions.max()),
            ),
            (
                Order {
                    extensions: both,
                    ..sound.clone()
                },
                Error::ExtensionLimit(ExtensionsField::Certificate, ParseLimit::Extensions.max()),
            ),
            (
                Order {
                    extensions: twice,
                    ..sound.clone()
                },
                Error::Malformed(Fault::Extensions(
                    ExtensionsField::Certificate,
                    ExtensionsRule::Duplicate,
                )),
            ),
            (
                Order {
                    issuer: DistinguishedName::new(),
                    ..sound.clone()
                },
                Error::Malformed(Fault::Name(NameField::Issuer, NameRule::Empty)),
            ),
            (
                Order {
                    serial: 0,
                    ..sound.clone()
                },
                Error::Malformed(Fault::SerialZero),
            ),
        ] {
            assert_eq!(issue(&order).err(), Some(expected));
        }

        if !readable {
            continue;
        }
        // One that never got a signature is none.
        let prepared = Certificate::fixture_tbs(
            SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            &sound.issuer,
            Ok(crate::issue::Profile::from_extensions(
                &subject,
                &sound.public,
                &sound.validity,
                sound.serial,
                &sound.extensions,
            )),
        );
        assert_eq!(
            prepared.unwrap().finish(&[]).err(),
            Some(Error::Malformed(Fault::EmptySignature))
        );
    }
}

/// A CA whose name this crate would not write itself keeps it in all that is
/// issued under what its certificate says, and verifiers find the CA and its
/// CRL by it.
#[test]
fn what_a_ca_issues_has_its_exact_name() {
    use crate::issue::fixtures::CrlFixture;
    use crate::x509::KeyUsageBits;
    use crate::{CertificatePolicy, CertificateReason, CrlStore, RootCertStore};
    use straumr_crypto::der::{encode_oid, encode_string, encode_tlv, tag};
    const LOCALITY: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 7);
    const SERIAL_NUMBER: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 5);
    let atv = |id: Oid<'_>, tag, text: &str| {
        encode_sequence(
            &[
                encode_oid(id),
                encode_string(straumr_crypto::der::tag::TextTag::new(tag).unwrap(), text),
            ]
            .concat(),
        )
    };
    let rdn = |atvs: &[Vec<u8>]| encode_tlv(tag::Tag::SET, &atvs.concat());
    let der = encode_sequence(
        &[
            rdn(&[atv(oid::COMMON_NAME, tag::PRINTABLE_STRING, "ca")]),
            rdn(&[atv(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "North")]),
            rdn(&[
                atv(SERIAL_NUMBER, tag::PRINTABLE_STRING, "7"),
                atv(LOCALITY, tag::UTF8_STRING, "Oslo"),
            ]),
            rdn(&[atv(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "South")]),
        ]
        .concat(),
    );
    let ca_key = straumr_test_crypto::p384_key(b"exact ca");
    let leaf_key = straumr_test_crypto::p384_key(b"exact leaf");
    let (ca, holder) = (CertSigner::Ecdsa(&ca_key), CertSigner::Ecdsa(&leaf_key));
    let public = holder.public_key();
    let from = Time::utc(2024, 1, 1, 0, 0, 0);
    let until = Time::utc(2034, 1, 1, 0, 0, 0);
    let validity = Validity::new(from, until).unwrap();
    let written = Name::from_der(&der).unwrap();
    let root = Certificate::fixture_self_hosts(
        &ca,
        &written,
        &validity,
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let extended =
        Certificate::fixture_self(&ca, &written, &validity, 1, &legacy_extensions(true, &[]))
            .unwrap();
    for cert in [&root, &extended] {
        assert_eq!(cert.subject_der().as_bytes(), der);
        assert_eq!(cert.issuer_der().as_bytes(), der);
    }

    let name = root.subject();
    let host = DistinguishedName::common_name("host.example");
    let sans = ["host.example"];
    let extensions = legacy_extensions(false, &sans);
    let request = CertificationRequest::request_hosts(&holder, &host, &sans).unwrap();
    let prepared = Certificate::fixture_tbs(
        SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),
        &name,
        Ok(crate::issue::Profile::from_extensions(
            &host,
            &public,
            &validity,
            4,
            &extensions,
        )),
    )
    .unwrap();
    let signature = ca.sign(prepared.tbs()).unwrap();
    let issued = [
        Certificate::fixture(
            &ca,
            &name,
            crate::issue::Profile::new(
                &host,
                &public,
                &validity,
                2,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&sans),
        )
        .unwrap(),
        Certificate::fixture(
            &ca,
            &name,
            crate::issue::Profile::from_request(
                request
                    .verify_self_signed()
                    .unwrap()
                    .review(crate::x509::DeclaredRole::EndEntity)
                    .unwrap()
                    .authorize(|_| true)
                    .unwrap(),
                &validity,
                3,
            ),
        )
        .unwrap(),
        prepared.finish(&signature).unwrap(),
    ];
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();
    let policy = CertificatePolicy::new(roots);
    let now = Time::utc(2027, 1, 1, 0, 0, 0);
    for (cert, serial) in issued.iter().zip(2..) {
        assert_eq!(cert.issuer(), name);
        let chain = [cert.to_der().to_vec()];
        policy.verify_server_path(&chain, &now).unwrap();

        let mut list = CrlFixture::new(&name, 1.into(), from, until).unwrap();
        list.revoke(
            crate::x509::SerialNumber::from_magnitude(&[serial]),
            from,
            None,
        );
        let list = list.sign(&ca).unwrap();
        assert_eq!(*list.issuer(), name);
        let mut lists = CrlStore::new();
        lists.add(list).unwrap();
        let refused = policy
            .clone()
            .with_crls(lists)
            .verify_server_path(&chain, &now);
        assert_eq!(refused.unwrap_err().reason(), &CertificateReason::Revoked);
    }

    // It holds as a subject, in a request and in extensions too.
    let request = CertificationRequest::request_hosts(&holder, &name, &[]).unwrap();
    assert_eq!(*request.subject(), name);
    let exts = [
        extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        extension::subject_alt_name(&[GeneralName::DirectoryName(name.clone())]).unwrap(),
    ];
    let cert = Certificate::fixture(
        &ca,
        &host,
        Ok(crate::issue::Profile::from_extensions(
            &name, &public, &validity, 5, &exts,
        )),
    )
    .unwrap();
    assert_eq!(cert.subject(), name);
    assert_eq!(
        cert.subject_alt_directory_names(),
        core::slice::from_ref(&name)
    );

    // The same words written anew are another name, and nobody finds the CA.
    let anew = DistinguishedName::common_name("ca").with_organizational_unit("South");
    let astray = Certificate::fixture(
        &ca,
        &anew,
        crate::issue::Profile::new(
            &host,
            &public,
            &validity,
            6,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&sans),
    )
    .unwrap();
    let chain = [astray.to_der().to_vec()];
    assert!(policy.verify_server_path(&chain, &now).is_err());
}

/// A source of one's own changes the signature at most, and with it nothing that the
/// certificate or the request says.
#[test]
fn what_is_prepared_is_what_is_issued() {
    let key = straumr_test_crypto::p384_key(b"both ways");
    let signer = CertSigner::Ecdsa(&key);
    let public = signer.public_key();
    let mut rng = straumr_test_crypto::drbg(b"both ways", b"n");
    let validity = validity();
    let root = Issuer::self_signed(
        signer,
        Profile::new(
            &DistinguishedName::common_name("ca"),
            &signer.public_key(),
            &validity,
            10,
            DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let ca = Issuer::from_certificate(&root, signer).unwrap();
    let hosts = ["BÜCHER.example.", "*.EXAMPLE.org", "::1"];
    for subject in [
        DistinguishedName::new(),
        DistinguishedName::common_name("leaf"),
    ] {
        let request = CertificationRequest::request_hosts(&signer, &subject, &hosts).unwrap();
        assert_eq!(
            CertificationRequest::create_with_rng(
                &signer,
                &subject,
                &GeneralName::hosts(hosts).unwrap(),
                &mut rng
            ),
            Ok(request.clone())
        );
        let proof = request.verify_self_signed().unwrap();
        let direct = || {
            Profile::new(&subject, &public, &validity, 7, DeclaredRole::EndEntity)
                .with_names(&GeneralName::hosts(hosts).unwrap())
                .unwrap()
        };
        let approved = || {
            Profile::from_request(
                proof
                    .review(DeclaredRole::EndEntity)
                    .unwrap()
                    .authorize(|_| true)
                    .unwrap(),
                &validity,
                7,
            )
            .unwrap()
        };
        let expected = ca.issue(direct()).unwrap();
        for (prepared, issued) in [
            (ca.prepare(direct()), ca.issue(direct())),
            (ca.prepare(approved()), ca.issue(approved())),
        ] {
            let prepared = prepared.unwrap();
            let signature = signer.sign_with_rng(prepared.tbs(), &mut rng).unwrap();
            assert_eq!(prepared.finish(&signature).unwrap(), expected);
            assert_eq!(issued.unwrap(), expected);
        }
    }
}

/// A request that names its host in the SAN alone, as ACME clients write
/// them, gives a certificate that verifiers take.
#[test]
fn a_san_in_place_of_the_subject_is_critical() {
    let key = straumr_test_crypto::p384_key(b"no subject");
    let signer = CertSigner::Ecdsa(&key);
    let validity = validity();
    let root = Issuer::self_signed(
        signer,
        Profile::new(
            &DistinguishedName::common_name("ca"),
            &signer.public_key(),
            &validity,
            10,
            DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let ca = Issuer::from_certificate(&root, signer).unwrap();
    for (subject, critical) in [
        (DistinguishedName::new(), true),
        (DistinguishedName::common_name("leaf"), false),
    ] {
        let request =
            CertificationRequest::request_hosts(&signer, &subject, &["host.example"]).unwrap();
        let public = signer.public_key();
        let proof = request.verify_self_signed().unwrap();
        let grant = proof
            .review(DeclaredRole::EndEntity)
            .unwrap()
            .authorize(|_| true)
            .unwrap();
        for cert in [
            ca.issue(Profile::from_request(grant, &validity, 1).unwrap())
                .unwrap(),
            ca.issue(
                Profile::new(&subject, &public, &validity, 1, DeclaredRole::EndEntity)
                    .with_names(&[GeneralName::dns("host.example").unwrap()])
                    .unwrap(),
            )
            .unwrap(),
        ] {
            let cert = Certificate::from_der((cert.to_der()).to_vec()).unwrap();
            assert_eq!(cert.subject_alt_names(), ["host.example"]);
            let extensions = cert.extensions();
            let san = extensions.iter().find(|e| e.oid == oid::SUBJECT_ALT_NAME);
            assert_eq!(san.unwrap().critical, critical);
        }
    }
    let bare =
        CertificationRequest::request_hosts(&signer, &DistinguishedName::new(), &[]).unwrap();
    let proof = bare.verify_self_signed().unwrap();
    let grant = proof
        .review(DeclaredRole::EndEntity)
        .unwrap()
        .authorize(|_| true)
        .unwrap();
    assert!(matches!(
        ca.issue(Profile::from_request(grant, &validity, 1).unwrap()),
        Err(IssueError::Invalid(Error::Malformed(Fault::EmptySubject)))
    ));
}

#[test]
fn extension_rules_apply_before_local_and_external_signing() {
    use crate::x509::fault::ExtensionsRule;
    let key = straumr_test_crypto::p384_key(b"extensions");
    let signer = CertSigner::Ecdsa(&key);
    let public = signer.public_key();
    let name = DistinguishedName::common_name("named");
    let dates = validity();
    let refuse = |ext: Extension, expected| {
        let extensions = &[ext];
        let issued = Certificate::fixture(
            &signer,
            &name,
            Ok(crate::issue::Profile::from_extensions(
                &name, &public, &dates, 1, extensions,
            )),
        );
        let prepared = Certificate::fixture_tbs(
            signer.algorithm(),
            &name,
            Ok(crate::issue::Profile::from_extensions(
                &name, &public, &dates, 1, extensions,
            )),
        );
        assert_eq!(issued.unwrap_err(), expected);
        assert_eq!(prepared.err(), Some(expected));
    };
    for (id, fault) in [
        (oid::EXT_KEY_USAGE, Fault::EmptyExtendedKeyUsage),
        (oid::CERTIFICATE_POLICIES, Fault::EmptyPolicies),
        (oid::NAME_CONSTRAINTS, Fault::EmptyNameConstraints),
        (oid::POLICY_MAPPINGS, Fault::EmptyPolicyMappings),
        (oid::POLICY_CONSTRAINTS, Fault::EmptyPolicyConstraints),
    ] {
        for critical in [false, true] {
            refuse(
                Extension {
                    oid: id.into(),
                    critical,
                    value: encode_sequence(&[]),
                },
                Error::Malformed(fault),
            );
        }
    }
    for mut ext in [
        extension::subject_key_identifier(&crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap()),
        extension::authority_key_identifier(&crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap()),
    ] {
        Certificate::fixture_self(&signer, &name, &dates, 1, core::slice::from_ref(&ext)).unwrap();
        ext.critical = true;
        refuse(
            ext,
            ExtensionsField::Certificate.breaks(ExtensionsRule::Critical),
        );
    }
}
