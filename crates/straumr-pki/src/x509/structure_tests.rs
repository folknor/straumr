//! Certificates, requests, CRLs and OCSP responses have the same envelope and the same lists of
//! extensions. Here the same faults are put into each of them, and each has to give the same
//! answer.

use super::fault::{ExtensionsField, ExtensionsRule, TimeField};
use super::{
    Certificate, CertificationRequest, CrlError, DistinguishedName, Error, Fault, OcspError,
    OcspResponse, ParseLimit, Time, Validity, oid,
};
use alloc::vec;
use alloc::vec::Vec;
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::{
    Oid, OidBuf, algorithm_identifier, encode_bit_string, encode_boolean, encode_context,
    encode_enumerated, encode_integer, encode_null, encode_octet_string, encode_oid,
    encode_sequence, encode_tlv, tag,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Certificate,
    Request,
    Crl,
    Response,
}

const KINDS: [Kind; 4] = [Kind::Certificate, Kind::Request, Kind::Crl, Kind::Response];

/// The parts, as they are encoded, that a test puts something else into.
#[derive(Clone)]
struct Object {
    kind: Kind,
    /// Of the element that the signature is over.
    tag: u8,
    version: Vec<u8>,
    /// Inside of what is signed, for a certificate and a CRL.
    inner: Vec<u8>,
    /// What comes last in what is signed.
    field: Vec<u8>,
    /// What comes last in the one entry of a CRL or the one row of a response.
    entry: Vec<u8>,
    outer: Vec<u8>,
    signature: Vec<u8>,
    /// What comes after the signature.
    tail: Vec<u8>,
}

fn at(day: u8) -> Time {
    Time::utc(2026, 1, day, 0, 0, 0)
}

/// An identifier that nobody here knows.
fn private(last: u128) -> OidBuf {
    OidBuf::from_arcs(&[1, 3, 6, 1, 4, 1, 99_999, last]).unwrap()
}

fn algorithm(parameters: &[u8]) -> Vec<u8> {
    encode_sequence(&[&encode_oid(private(1).as_oid())[..], parameters].concat())
}

impl Object {
    /// One that is in order, without extensions and with a version that can have them.
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            tag: tag::SEQUENCE,
            version: match kind {
                Kind::Certificate => encode_context::<0>(&encode_integer(&[2])),
                Kind::Request => encode_integer(&[0]),
                Kind::Crl => encode_integer(&[1]),
                Kind::Response => Vec::new(),
            },
            inner: algorithm(&[]),
            field: match kind {
                Kind::Request => encode_context::<0>(&[]),
                Kind::Certificate | Kind::Crl | Kind::Response => Vec::new(),
            },
            entry: Vec::new(),
            outer: algorithm(&[]),
            signature: encode_bit_string(&[1]),
            tail: Vec::new(),
        }
    }

    fn to_der(&self) -> Vec<u8> {
        let name = DistinguishedName::common_name("structure").to_der();
        let key = encode_sequence(&[algorithm(&[]), encode_bit_string(&[4, 5])].concat());
        let generalized = at(1).to_generalized_time(TimeField::Time).unwrap();
        let date = at(1).to_der_choice(TimeField::Time).unwrap();
        let list = |fields: &[&[u8]]| encode_sequence(&encode_sequence(&fields.concat()));
        let (version, inner, field, entry) = (
            &self.version[..],
            &self.inner[..],
            &self.field[..],
            &self.entry[..],
        );
        let fields = match self.kind {
            Kind::Certificate => {
                let validity = Validity::new(at(1), at(2)).unwrap().to_der().unwrap();
                let serial = encode_integer(&[1]);
                [
                    version, &serial, inner, &name, &validity, &name, &key, field,
                ]
                .concat()
            }
            Kind::Request => [version, &name, &key, field].concat(),
            Kind::Crl => {
                let entries = list(&[&encode_integer(&[7]), &date, entry]);
                [version, inner, &name, &date, &entries, field].concat()
            }
            Kind::Response => {
                let hash = encode_octet_string(&[3; 20]);
                let id = [
                    algorithm_identifier(
                        algorithm_oid::ID_SHA1,
                        straumr_crypto::der::Parameters::Null,
                    ),
                    hash.clone(),
                    hash.clone(),
                    encode_integer(&[7]),
                ];
                let good = encode_tlv(tag::Tag::primitive::<0>(), &[]);
                let rows = list(&[&encode_sequence(&id.concat()), &good, &generalized, entry]);
                let responder = encode_context::<2>(&hash);
                [version, &responder, &generalized, &rows, field].concat()
            }
        };
        let signed = encode_sequence(
            &[
                encode_tlv(
                    straumr_crypto::der::tag::Tag::new(self.tag).unwrap(),
                    &fields,
                ),
                self.outer.clone(),
                self.signature.clone(),
                self.tail.clone(),
            ]
            .concat(),
        );
        if self.kind != Kind::Response {
            return signed;
        }
        let bytes = [
            encode_oid(oid::ID_PKIX_OCSP_BASIC),
            encode_octet_string(&signed),
        ];
        let bytes = encode_context::<0>(&encode_sequence(&bytes.concat()));
        encode_sequence(
            &[
                encode_enumerated(
                    straumr_crypto::der::SmallCode::new(0).expect("small status or reason"),
                ),
                bytes,
            ]
            .concat(),
        )
    }

    /// Compare structural refusals even when a fixture has an unsupported key.
    /// A strict certificate must also refuse each structural fault.
    fn read(&self) -> Result<(), Error> {
        let der = self.to_der();
        match self.kind {
            Kind::Certificate => {
                let cert = crate::x509::CertificateInspection::from_der(der.clone())?;
                let read = cert.check_well_formed();
                if let Err(error) = read.clone() {
                    assert_eq!(Certificate::from_der(der.clone()).err(), Some(error));
                }
                if !self.field.is_empty() {
                    assert_eq!(cert.extensions().err(), read.clone().err());
                    assert_eq!(cert.ca_status().err(), read.clone().err());
                    assert_eq!(cert.subject_alt_names().err(), read.clone().err());
                }
                read
            }
            Kind::Request => CertificationRequest::from_der(der).map(drop),
            Kind::Crl => {
                super::CrlInspection::from_der(der)
                    .map(drop)
                    .map_err(|error| match error {
                        CrlError::Entry(0, error)
                        | CrlError::Invalid(error)
                        | CrlError::Issuer(error) => error,
                        CrlError::AlgorithmMismatch => Error::Malformed(Fault::SignatureAlgorithms),
                        error => panic!("{error:?}"),
                    })
            }
            Kind::Response => OcspResponse::from_der(der)
                .map(drop)
                .map_err(|error| match error {
                    OcspError::Embedded(crate::x509::ocsp::EmbeddedIndex(0), error)
                    | OcspError::Row(0, error)
                    | OcspError::Invalid(error) => error,
                    error => panic!("{error:?}"),
                }),
        }
    }
}

/// Everywhere there is a list of extensions.
#[derive(Clone, Copy, Debug)]
enum Place {
    Certificate,
    Request,
    Crl,
    CrlEntry,
    Response,
    Row,
}

const PLACES: [Place; 6] = [
    Place::Certificate,
    Place::Request,
    Place::Crl,
    Place::CrlEntry,
    Place::Response,
    Place::Row,
];

impl Place {
    fn field(self) -> ExtensionsField {
        match self {
            Self::Certificate => ExtensionsField::Certificate,
            Self::Request => ExtensionsField::Request,
            Self::Crl => ExtensionsField::Crl,
            Self::CrlEntry => ExtensionsField::CrlEntry,
            Self::Response => ExtensionsField::OcspResponse,
            Self::Row => ExtensionsField::OcspSingleResponse,
        }
    }

    /// An object with `list` where the extensions go, inside what wraps them, and `after`
    /// next to that.
    fn with(self, list: &[u8], after: &[u8]) -> Object {
        let wrapped = |number| {
            [
                &straumr_crypto::der::encode_tlv(
                    straumr_crypto::der::tag::Tag::new(
                        straumr_crypto::der::tag::ShortTag::new(number)
                            .unwrap()
                            .constructed(),
                    )
                    .unwrap(),
                    list,
                )[..],
                after,
            ]
            .concat()
        };
        let field = |kind, field| Object {
            field,
            ..Object::new(kind)
        };
        let entry = |kind, entry| Object {
            entry,
            ..Object::new(kind)
        };
        match self {
            Self::Certificate => field(Kind::Certificate, wrapped(3)),
            Self::Request => {
                let values = encode_tlv(tag::Tag::SET, list);
                let id = encode_oid(oid::EXTENSION_REQUEST);
                let attribute = encode_sequence(&[id, values].concat());
                field(
                    Kind::Request,
                    [&encode_context::<0>(&attribute)[..], after].concat(),
                )
            }
            Self::Crl => field(Kind::Crl, wrapped(0)),
            Self::CrlEntry => entry(Kind::Crl, [list, after].concat()),
            Self::Response => field(Kind::Response, wrapped(1)),
            Self::Row => entry(Kind::Response, wrapped(1)),
        }
    }
}

/// An `Extension` of these fields after its identifier.
fn extension(id: Oid<'_>, fields: &[&[u8]]) -> Vec<u8> {
    encode_sequence(&[&encode_oid(id)[..], &fields.concat()].concat())
}

/// Two parsers that disagree about the extensions read a different policy from the same signed
/// bytes. There is one rule for what a list of them is.
#[test]
fn a_list_of_extensions_is_the_same_everywhere() {
    /// The answer about the list in this place, which names the place.
    #[derive(Clone, Copy)]
    enum Answer {
        Fine,
        Breaks(ExtensionsRule),
        TooMany,
        /// No DER, and which error of it that is does not matter here.
        NoDer,
    }
    use Answer::{Breaks, Fine, NoDer, TooMany};
    use ExtensionsRule::{CriticalFalse, Duplicate, Empty};
    let value = encode_octet_string(&[5, 0]);
    let null = encode_null();
    let plain = |id| extension(private(id).as_oid(), &[&value]);
    let cap = crate::x509::ParseLimit::Extensions.max() as u128;
    let many = |ids: &mut dyn Iterator<Item = u128>| ids.flat_map(plain).collect::<Vec<u8>>();
    let long = oid::of_any_size().map(|id| extension(id.as_oid(), &[&value]));
    let odd = |fields: &[&[u8]]| extension(private(1).as_oid(), fields);
    for (what, list, expected) in [
        ("one", plain(1), Fine),
        ("two", many(&mut [2, 1].into_iter()), Fine),
        ("none", vec![], Breaks(Empty)),
        (
            "the same twice",
            many(&mut [1, 1].into_iter()),
            Breaks(Duplicate),
        ),
        (
            "twice, apart",
            many(&mut [1, 2, 1].into_iter()),
            Breaks(Duplicate),
        ),
        (
            "twice at the end",
            many(&mut [1, 2, 2].into_iter()),
            Breaks(Duplicate),
        ),
        (
            "not critical, spelled out",
            odd(&[&encode_boolean(false), &value]),
            Breaks(CriticalFalse),
        ),
        (
            "critical in another spelling",
            odd(&[&encode_tlv(tag::Tag::BOOLEAN, &[1]), &value]),
            NoDer,
        ),
        (
            "critical twice",
            odd(&[&[1, 1, 0xff, 1, 1, 0xff], &value]),
            NoDer,
        ),
        ("no value", odd(&[]), NoDer),
        ("no OCTET STRING", odd(&[&null]), NoDer),
        ("more after the value", odd(&[&value, &null]), NoDer),
        ("no SEQUENCE", encode_tlv(tag::Tag::SET, &plain(1)), NoDer),
        (
            "no extension after one",
            [plain(1), null.clone()].concat(),
            NoDer,
        ),
        ("as many as are read", many(&mut (0..cap)), Fine),
        ("one more", many(&mut (0..=cap)), TooMany),
        // The limit is ours and the repetition a defect.
        (
            "one more, a repeated one",
            many(&mut (0..cap).chain([0])),
            Breaks(Duplicate),
        ),
        // An extension is read to its end before it is compared with the others.
        (
            "one more, a repeated one, not critical, spelled out",
            [many(&mut (0..cap)), odd(&[&encode_boolean(false), &value])].concat(),
            Breaks(CriticalFalse),
        ),
        (
            "three that end in the same octet, two of one length",
            many(&mut [1, 129, 257].into_iter()),
            Fine,
        ),
        ("long identifiers", long.concat(), Fine),
        (
            "a long one twice",
            [&long.concat()[..], &long[0]].concat(),
            Breaks(Duplicate),
        ),
    ] {
        let list = encode_sequence(&list);
        let answers = PLACES.map(|place| place.with(&list, &[]).read());
        for (place, answer) in PLACES.into_iter().zip(answers.clone()) {
            let expected = match expected {
                Fine => Ok(()),
                Breaks(rule) => {
                    let fault = Fault::Extensions(place.field(), rule);
                    Err(Error::Malformed(fault))
                }
                TooMany => Err(Error::ExtensionLimit(
                    place.field(),
                    ParseLimit::Extensions.max(),
                )),
                NoDer => {
                    assert!(matches!(answer, Err(Error::Der(_))), "{what} in {place:?}");
                    let mut same = answers[0].clone();
                    // The wrappers have different lengths. Compare the rule and tag
                    // at the BOOLEAN in each reader's own input.
                    if let (
                        Err(Error::Der(straumr_crypto::der::Error::At { position, .. })),
                        Err(Error::Der(straumr_crypto::der::Error::At { position: at, .. })),
                    ) = (&mut same, &answer)
                    {
                        assert!(*at >= *position);
                        *position = *at;
                    }
                    same
                }
            };
            assert_eq!(answer, expected, "{what} in {place:?}");
        }
    }

    let list = encode_sequence(&plain(1));
    for place in PLACES {
        let twice = place.with(&[&list[..], &list].concat(), &[]).read();
        assert!(twice.is_err(), "two lists in {place:?}");
        let junk = place.with(&[&list[..], &null].concat(), &[]).read();
        assert!(junk.is_err(), "more beside the list in {place:?}");
        assert!(place.with(&[], &[]).read().is_err() || matches!(place, Place::CrlEntry));
        for after in [
            &null[..],
            &encode_context::<5>(&null),
            &encode_context::<1>(&list),
        ] {
            let after = place.with(&list, after).read();
            assert!(after.is_err(), "more after the field in {place:?}");
        }
        // Something else in place of the field hides none.
        let hidden = |number: u8, field: Vec<u8>| {
            let mut object = place.with(&list, &[]);
            let target = match place {
                Place::CrlEntry | Place::Row => &mut object.entry,
                _ => &mut object.field,
            };
            *target = [
                straumr_crypto::der::encode_tlv(
                    straumr_crypto::der::tag::Tag::new(
                        straumr_crypto::der::tag::ShortTag::new(number)
                            .unwrap()
                            .constructed(),
                    )
                    .unwrap(),
                    &null,
                ),
                field,
            ]
            .concat();
            object.read()
        };
        for hidden in [hidden(6, Vec::new()), hidden(6, encode_context::<3>(&list))] {
            match place {
                // Neither has a field of its own for the list.
                Place::Request | Place::CrlEntry => assert!(hidden.is_err(), "{place:?}"),
                _ => {
                    let fault = Fault::Extensions(place.field(), ExtensionsRule::Unexpected);
                    assert_eq!(hidden, Err(Error::Malformed(fault)));
                }
            }
        }
    }
}

/// Everybody has to agree on what is signed, by which algorithm, and whether it is at all.
#[test]
fn an_envelope_is_the_same_everywhere() {
    let null = encode_null();
    for kind in KINDS {
        let read = |change: &dyn Fn(&mut Object)| {
            let mut object = Object::new(kind);
            change(&mut object);
            object.read()
        };
        assert_eq!(read(&|_| {}), Ok(()), "{kind:?}");
        // One thing of whatever kind, or nothing.
        let both = |algorithm: &[u8]| {
            read(&|object| {
                object.inner = algorithm.to_vec();
                object.outer = algorithm.to_vec();
            })
        };
        for parameters in [
            &[][..],
            &null,
            &encode_sequence(&null),
            // The tag of this one has three octets.
            &[0x9f, 0x81, 1, 0],
        ] {
            let read = both(&algorithm(parameters));
            let expected =
                if matches!(kind, Kind::Request | Kind::Response) && !parameters.is_empty() {
                    Err(Error::Der(straumr_crypto::der::Error::TrailingData))
                } else {
                    Ok(())
                };
            assert_eq!(read, expected, "{kind:?} {parameters:02x?}");
        }
        for bad in [
            algorithm(&[null.clone(), null.clone()].concat()),
            algorithm(&[5]),
            encode_sequence(&[]),
            encode_sequence(&null),
            null.clone(),
        ] {
            assert!(both(&bad).is_err(), "{kind:?} {bad:02x?}");
        }
        // They are compared as they are spelled, where there are two.
        for (inner, outer) in [(&[][..], &null[..]), (&null, &[])] {
            let mixed = read(&|object| {
                object.inner = algorithm(inner);
                object.outer = algorithm(outer);
            });
            let expected = match kind {
                Kind::Certificate | Kind::Crl => Err(Error::Malformed(Fault::SignatureAlgorithms)),
                Kind::Request | Kind::Response if !outer.is_empty() => {
                    Err(Error::Der(straumr_crypto::der::Error::TrailingData))
                }
                Kind::Request | Kind::Response => Ok(()),
            };
            assert_eq!(mixed, expected, "{kind:?}");
        }

        assert!(read(&|object| object.tag = tag::SET).is_err(), "{kind:?}");
        assert_eq!(
            read(&|object| object.signature = encode_bit_string(&[])),
            Err(Error::Malformed(Fault::EmptySignature)),
            "{kind:?}"
        );
        for signature in [
            encode_tlv(tag::Tag::BIT_STRING, &[1, 2]),
            encode_tlv(tag::Tag::BIT_STRING, &[]),
            encode_octet_string(&[1]),
            Vec::new(),
        ] {
            let read = read(&|object| object.signature = signature.clone());
            assert!(read.is_err(), "{kind:?} {signature:02x?}");
        }

        // Only a response can bring certificates, and nobody judges them here.
        let certs = |elements: &[u8]| encode_context::<0>(&encode_sequence(elements));
        for (tail, fine) in [
            (certs(&[]), true),
            (certs(&encode_sequence(&[])), true),
            (certs(&[0x30, 5]), false),
            // This is no certificate, damaged or not.
            (certs(&encode_integer(&[1])), false),
            (null.clone(), false),
            (encode_context::<1>(&encode_sequence(&[])), false),
            ([certs(&[]), null.clone()].concat(), false),
            ([certs(&[]), certs(&[])].concat(), false),
            (
                encode_context::<0>(&[encode_sequence(&[]), null.clone()].concat()),
                false,
            ),
            (encode_context::<0>(&null), false),
        ] {
            let read = read(&|object| object.tail = tail.clone());
            assert_eq!(
                read.is_ok(),
                fine && kind == Kind::Response,
                "{kind:?} {tail:02x?}"
            );
        }
    }
}

/// What the fields after it mean is up to the version. A default is not written in DER, but
/// for a response, where some do.
#[test]
fn only_versions_that_are_known_are_read() {
    let number = |number| encode_integer(&[number]);
    let wrapped = |version: &[u8]| encode_context::<0>(version);
    let two = [number(0), number(0)].concat();
    for (kind, version, fine) in [
        (Kind::Certificate, vec![], true),
        (Kind::Certificate, wrapped(&number(0)), false),
        (Kind::Certificate, wrapped(&number(1)), true),
        (Kind::Certificate, wrapped(&number(2)), true),
        (Kind::Certificate, wrapped(&number(3)), false),
        (Kind::Certificate, wrapped(&two), false),
        (Kind::Certificate, wrapped(&[]), false),
        (Kind::Certificate, number(2), false),
        (Kind::Request, vec![], false),
        (Kind::Request, number(0), true),
        (Kind::Request, number(1), false),
        (Kind::Request, wrapped(&number(0)), false),
        (Kind::Crl, vec![], true),
        (Kind::Crl, number(0), false),
        (Kind::Crl, number(1), true),
        (Kind::Crl, number(2), false),
        (Kind::Crl, wrapped(&number(1)), false),
        (Kind::Response, vec![], true),
        (Kind::Response, wrapped(&number(0)), true),
        (Kind::Response, wrapped(&number(1)), false),
        (Kind::Response, wrapped(&two), false),
        (Kind::Response, wrapped(&[]), false),
        (Kind::Response, number(0), false),
    ] {
        let read = Object {
            version: version.clone(),
            ..Object::new(kind)
        };
        assert_eq!(read.read().is_ok(), fine, "{kind:?} {version:02x?}");
    }

    for (kind, version, fault) in [
        (
            Kind::Certificate,
            wrapped(&number(0)),
            Fault::CertificateVersion,
        ),
        (
            Kind::Certificate,
            wrapped(&number(3)),
            Fault::CertificateVersion,
        ),
        (Kind::Request, number(1), Fault::RequestVersion),
        (Kind::Crl, number(0), Fault::CrlVersion),
        (Kind::Crl, number(2), Fault::CrlVersion),
        (Kind::Response, wrapped(&number(1)), Fault::OcspVersion),
    ] {
        let object = Object {
            version,
            ..Object::new(kind)
        };
        assert_eq!(object.read(), Err(Error::Malformed(fault)), "{kind:?}");
    }

    // Extensions came with v3 of a certificate and v2 of a CRL.
    let list = encode_sequence(&extension(
        private(1).as_oid(),
        &[&encode_octet_string(&[])],
    ));
    let (old_certificate, old_crl) = (Fault::ExtensionsVersion, Fault::CrlExtensionsVersion);
    for (place, version, fault) in [
        (Place::Certificate, vec![], old_certificate),
        (Place::Certificate, wrapped(&number(1)), old_certificate),
        (Place::Crl, vec![], old_crl),
        (Place::CrlEntry, vec![], old_crl),
    ] {
        let object = place.with(&list, &[]);
        assert_eq!(object.read(), Ok(()), "{place:?}");
        let old = Object { version, ..object };
        assert_eq!(old.read(), Err(Error::Malformed(fault)), "{place:?}");
    }
}

/// A certificate without a signature (RFC 9925) can be looked at, and nobody takes it for one
/// that has been checked.
#[test]
fn an_unsigned_certificate_can_be_inspected_and_not_verified() {
    let list = encode_sequence(&extension(
        private(1).as_oid(),
        &[&encode_octet_string(&[])],
    ));
    let mut object = Place::Certificate.with(&list, &[]);
    object.signature = encode_bit_string(&[]);
    let der = object.to_der();
    let cert = crate::x509::CertificateInspection::from_der(der.clone()).unwrap();
    let name = DistinguishedName::common_name("structure")
        .to_name()
        .unwrap();
    assert_eq!(cert.subject(), Ok(name.clone()));
    assert_eq!(cert.issuer(), Ok(name));
    assert_eq!(cert.extensions().unwrap().len(), 1);
    assert_eq!(cert.validity().unwrap().not_after(), at(2));
    assert_eq!(cert.signature_algorithm_oid().unwrap(), private(1));
    let key = straumr_test_crypto::rsa_test_key_a();
    let key = straumr_crypto::keys::AnyPublicKey::Rsa(key.public_key().clone());
    assert_eq!(
        cert.verify_signature_with(&key),
        Err(Error::Malformed(Fault::EmptySignature))
    );
    assert_eq!(
        cert.check_well_formed(),
        Err(Error::Malformed(Fault::EmptySignature))
    );
    assert_eq!(
        Certificate::from_der(der.clone()),
        Err(Error::Malformed(Fault::EmptySignature))
    );
}

/// The log signed what the certificate says without its SCTs, down to the byte (RFC 6962
/// §3.2). What else there is stays as it is, on both sides of where a length gets longer.
#[test]
fn a_precertificate_has_everything_but_the_scts() {
    let unique = [&[0x81, 2, 0, 0xaa][..], &[0x82, 2, 0, 0xbb]].concat();
    let scts = extension(oid::SCT_LIST, &[&encode_octet_string(&[7; 90])]);
    for length in [1, 100, 200, 300] {
        let kept = extension(
            private(1).as_oid(),
            &[&encode_octet_string(&vec![5; length])],
        );
        for before in [&[][..], &unique] {
            let with = |extensions: &[&[u8]]| {
                let list = encode_context::<3>(&encode_sequence(&extensions.concat()));
                let object = Object {
                    field: [before, &list].concat(),
                    ..Object::new(Kind::Certificate)
                };
                crate::x509::CertificateInspection::from_der(object.to_der()).unwrap()
            };
            let expected = with(&[&kept]);
            for cert in [with(&[&scts, &kept]), with(&[&kept, &scts]), with(&[&kept])] {
                assert_eq!(
                    {
                        let (fields, list) = cert.split_at_extensions().unwrap();
                        super::sct::rebuild(fields, list.iter())
                    }
                    .as_bytes(),
                    expected.tbs_der().unwrap()
                );
            }
        }
    }
}
