use super::*;
use crate::x509::Fault;

fn decode(reader: &mut Reader<'_>) -> Result<Name, Error> {
    Name::decode(NameField::Subject, reader)
}

/// The text of the last attribute of this type.
fn last(name: &Name, id: Oid<'_>) -> Option<String> {
    let of_type = |a: &NameAttribute<'_>| a.oid() == id;
    match name.attributes().filter(of_type).last()?.value() {
        NameValue::Text(text) => Some(text),
        NameValue::Bits(_) => None,
    }
}

/// Every reader accepts the same names and consumes the same bytes, and all
/// of a name that was read can be listed: checked on hand-built names in
/// every string type, then on every single-byte corruption of them and a
/// random multi-byte sweep.
#[test]
fn the_readers_agree() {
    fn atv(tag_byte: u8, value: &[u8]) -> Vec<u8> {
        let a = encode_sequence(
            &[
                encode_oid(oid::COMMON_NAME),
                encode_tlv(straumr_crypto::der::tag::Tag::new(tag_byte).unwrap(), value),
            ]
            .concat(),
        );
        encode_sequence(&encode_tlv(tag::Tag::SET, &a))
    }
    let mut names = alloc::vec![
        DistinguishedName::common_name("x")
            .with_organization("Corp")
            .with_country("FR")
            .with_organizational_unit("Unit")
            .with_email_address("a@example.com".into())
            .to_der(),
        atv(tag::UTF8_STRING, "h\u{e9}llo".as_bytes()),
        atv(tag::UTF8_STRING, b"bad\x01ctl"),
        atv(tag::UTF8_STRING, b"\xff\xfe"),
        atv(tag::PRINTABLE_STRING, b"ok"),
        atv(tag::IA5_STRING, b"tab\there"),
        atv(tag::IA5_STRING, "h\u{e9}".as_bytes()),
        atv(tag::PRINTABLE_STRING, "h\u{e9}".as_bytes()),
        atv(tag::BMP_STRING, &[0x00, 0x41, 0xd8, 0x00]),
        atv(tag::BMP_STRING, &[0x00, 0x41, 0x00]),
        atv(tag::BMP_STRING, &[0x00, 0x41, 0x00, 0x42]),
        atv(tag::UNIVERSAL_STRING, &[0, 0, 0, 0x41, 0, 0x11, 0, 0]),
        atv(tag::UNIVERSAL_STRING, &[0, 0, 0, 0x41]),
        atv(tag::TELETEX_STRING, &[0x41, 0xe9, 0x85]),
        atv(tag::TELETEX_STRING, &[0x41, 0xe9]),
        atv(0x04, b"octets"),
        name_with(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[4, 0xa0]),
        name_with(oid::X500_UNIQUE_IDENTIFIER, 0x04, b"octets"),
        encode_sequence(&encode_tlv(tag::Tag::SET, &[])),
    ];
    names.push([names[0].clone(), alloc::vec![0x00]].concat());
    let agree = |der: &[u8]| {
        let mut a = Reader::new(der);
        let mut b = Reader::new(der);
        let d = decode(&mut a);
        let s = Name::skip(NameField::Subject, &mut b);
        assert_eq!(d.is_ok(), s.is_ok(), "name {der:02x?}");
        if let Ok(d) = d {
            let (common_name, emails) = d.identities();
            assert_eq!(common_name.last(), last(&d, oid::COMMON_NAME).as_ref());
            assert_eq!(emails.last(), last(&d, oid::EMAIL_ADDRESS).as_ref());
            assert_eq!(Name::from_der(d.to_der()).as_ref(), Ok(&d));
            assert_eq!(d.is_empty(), d.attributes().next().is_none());
            assert_eq!(a.is_empty(), b.is_empty());
            assert_eq!(
                a.read_element()
                    .map(straumr_crypto::der::DerElement::encoded)
                    .ok(),
                b.read_element()
                    .map(straumr_crypto::der::DerElement::encoded)
                    .ok()
            );
        }
    };
    let mut x = straumr_test_support::random::Stream::seeded(0x9e37_79b9_7f4a_7c15u64);
    let mut next = move || x.word();
    for der in &names {
        agree(der);
        for i in 0..der.len() {
            for v in [0x00u8, 0x01, 0x1f, 0x7f, 0x80, 0xff, der[i] ^ 0x20] {
                let mut m = der.clone();
                m[i] = v;
                agree(&m);
            }
        }
        for _ in 0..500 {
            let mut m = der.clone();
            for _ in 0..1 + next() % 3 {
                let i = usize::try_from(next() & usize::MAX as u64).unwrap() % m.len();
                m[i] = next().to_le_bytes()[0];
            }
            agree(&m);
        }
    }
}

/// A name of one attribute.
fn name_with(id: Oid<'_>, tag_byte: u8, value: &[u8]) -> Vec<u8> {
    let atv = encode_sequence(
        &[
            encode_oid(id),
            encode_tlv(straumr_crypto::der::tag::Tag::new(tag_byte).unwrap(), value),
        ]
        .concat(),
    );
    encode_sequence(&encode_tlv(tag::Tag::SET, &atv))
}

/// Which values are read, and whose fault it is if one is not.
#[test]
fn values_that_are_no_strings() {
    const UID: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 45);
    const PRIVATE: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99_999, 1);
    for (id, tag_byte, value, expected) in [
        (UID, tag::BIT_STRING, &[0, 0x80][..], Ok(())),
        (UID, tag::BIT_STRING, &[7, 0x80], Ok(())),
        (UID, tag::BIT_STRING, &[0], Ok(())),
        (
            UID,
            tag::BIT_STRING,
            &[7, 0x81],
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::BitString,
            ))),
        ),
        (
            UID,
            tag::BIT_STRING,
            &[8, 0],
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::BitString,
            ))),
        ),
        (
            UID,
            tag::BIT_STRING,
            &[1],
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::BitString,
            ))),
        ),
        (
            UID,
            tag::BIT_STRING,
            &[],
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::BitString,
            ))),
        ),
        (UID, tag::UTF8_STRING, b"as text", Ok(())),
        (
            UID,
            tag::UTF8_STRING,
            b"\n",
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::Control,
            ))),
        ),
        (UID, tag::INTEGER, &[1], Err(Error::UnsupportedName)),
        (PRIVATE, tag::UTF8_STRING, b"text", Ok(())),
        (
            PRIVATE,
            tag::UTF8_STRING,
            b"\xff",
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::Encoding,
            ))),
        ),
        (
            PRIVATE,
            tag::BIT_STRING,
            &[0, 1],
            Err(Error::UnsupportedName),
        ),
        (PRIVATE, tag::SEQUENCE, &[], Err(Error::UnsupportedName)),
        (
            oid::COMMON_NAME,
            tag::BIT_STRING,
            &[0, 1],
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::NotText,
            ))),
        ),
        (
            oid::EMAIL_ADDRESS,
            tag::OCTET_STRING,
            b"a@b",
            Err(Error::Malformed(Fault::Name(
                NameField::Name,
                NameRule::NotText,
            ))),
        ),
    ] {
        let der = name_with(id, tag_byte, value);
        let case = alloc::format!("{id:?} {tag_byte:#x} {value:02x?}");
        let name = match Name::from_der(&der) {
            Ok(name) => name,
            Err(e) => {
                assert_eq!(Err(e), expected, "{case}");
                continue;
            }
        };
        assert_eq!(expected, Ok(()), "{case}");
        let attribute = name.attributes().next().unwrap();
        assert_eq!((attribute.oid(), attribute.tag()), (id, tag_byte));
        assert_eq!(
            attribute.value_der(),
            encode_tlv(straumr_crypto::der::tag::Tag::new(tag_byte).unwrap(), value)
        );
        let shown = match tag_byte {
            tag::BIT_STRING => NameValue::Bits(value),
            _ => NameValue::Text(core::str::from_utf8(value).unwrap().into()),
        };
        assert_eq!(attribute.value(), shown, "{case}");
    }
}

#[test]
fn types_can_be_of_any_size() {
    for id in oid::of_any_size() {
        let name = Name::from_der(&name_with(id.as_oid(), tag::UTF8_STRING, b"x")).unwrap();
        assert_eq!(name.attributes().next().unwrap().oid(), id);
        let other = Name::from_der(&name_with(id.as_oid(), tag::INTEGER, &[1]));
        assert_eq!(other, Err(Error::UnsupportedName));
    }
}

/// What cannot be read hides nothing that is wrong, on either side of it.
#[test]
fn a_malformed_name_is_never_just_unsupported() {
    const POSTAL_ADDRESS: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 16);
    let one = |id: Oid<'_>, tag_byte, value: &[u8]| {
        let atv = encode_sequence(
            &[
                encode_oid(id),
                encode_tlv(straumr_crypto::der::tag::Tag::new(tag_byte).unwrap(), value),
            ]
            .concat(),
        );
        encode_tlv(tag::Tag::SET, &atv)
    };
    let line = encode_string(tag::TextTag::UTF8_STRING, "1 Street");
    let foreign = one(POSTAL_ADDRESS, tag::SEQUENCE, &line);
    let read = |rdns: &[&[u8]]| Name::from_der(&encode_sequence(&rdns.concat())).err();
    let good = one(oid::COMMON_NAME, tag::UTF8_STRING, b"x");
    assert_eq!(read(&[&foreign]), Some(Error::UnsupportedName));
    assert_eq!(read(&[&foreign, &good]), Some(Error::UnsupportedName));
    // A tag number of 31 and more is another type too, but a common name is a string.
    let high = |id: Oid<'_>, value: &[u8]| {
        let atv = encode_sequence(&[&encode_oid(id)[..], value].concat());
        encode_tlv(tag::Tag::SET, &atv)
    };
    let far = high(POSTAL_ADDRESS, &[0x9f, 0x1f, 1, 0]);
    assert_eq!(read(&[&far, &good]), Some(Error::UnsupportedName));
    for (bad, rule) in [
        (
            high(oid::COMMON_NAME, &[0x9f, 0x1f, 1, 0]),
            NameRule::NotText,
        ),
        (encode_tlv(tag::Tag::SET, &[]), NameRule::EmptyRdn),
        (
            one(oid::COMMON_NAME, tag::UTF8_STRING, b"\n"),
            NameRule::Control,
        ),
        (
            one(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[8, 0]),
            NameRule::BitString,
        ),
    ] {
        assert_eq!(
            read(&[&foreign, &bad]),
            Some(Error::Malformed(Fault::Name(NameField::Name, rule)))
        );
        assert_eq!(
            read(&[&bad, &foreign]),
            Some(Error::Malformed(Fault::Name(NameField::Name, rule)))
        );
    }
}

/// All that a name holds is listed, in its order: a type that comes twice,
/// one that nobody knows, what shares a relative distinguished name, and
/// the encoding of each value.
#[test]
fn a_name_lists_all_of_it() {
    const LOCALITY: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 7);
    const PRIVATE: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99_999, 1);
    let atv = |id: Oid<'_>, tag, value: &[u8]| {
        encode_sequence(
            &[
                encode_oid(id),
                encode_tlv(straumr_crypto::der::tag::Tag::new(tag).unwrap(), value),
            ]
            .concat(),
        )
    };
    let ou = |tag, value| atv(oid::ORGANIZATIONAL_UNIT, tag, value);
    let der = encode_sequence(
        &[
            encode_tlv(tag::Tag::SET, &ou(tag::PRINTABLE_STRING, b"North")),
            encode_tlv(
                tag::Tag::SET,
                &[
                    atv(LOCALITY, tag::BMP_STRING, &[0, b'O']),
                    atv(PRIVATE, tag::UTF8_STRING, b"n"),
                ]
                .concat(),
            ),
            encode_tlv(tag::Tag::SET, &ou(tag::UTF8_STRING, b"North")),
            encode_tlv(
                tag::Tag::SET,
                &atv(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[4, 0xa0]),
            ),
        ]
        .concat(),
    );
    let name = Name::from_der(&der).unwrap();
    assert_eq!(name.to_der(), der);
    let text = |s: &str| NameValue::Text(s.into());
    let listed: Vec<Vec<_>> = name
        .rdns()
        .map(|rdn| rdn.iter().map(|a| (a.oid(), a.tag(), a.value())).collect())
        .collect();
    let expected = [
        alloc::vec![(
            oid::ORGANIZATIONAL_UNIT,
            tag::PRINTABLE_STRING,
            text("North")
        )],
        alloc::vec![
            (LOCALITY, tag::BMP_STRING, text("O")),
            (PRIVATE, tag::UTF8_STRING, text("n")),
        ],
        alloc::vec![(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, text("North"))],
        alloc::vec![(
            oid::X500_UNIQUE_IDENTIFIER,
            tag::BIT_STRING,
            NameValue::Bits(&[4, 0xa0]),
        )],
    ];
    assert_eq!(listed, expected);
    assert!(name.attributes().eq(name.rdns().flatten()));
    assert_eq!(
        alloc::format!("{name:?}"),
        "[[2.5.4.11], [2.5.4.7, 1.3.6.1.4.1.99999.1], [2.5.4.11], [2.5.4.45]]"
    );
    // One name and nothing else.
    assert!(Name::from_der(&[&der[..], &[0]].concat()).is_err());
    assert!(Name::from_der(&[]).is_err());
}

/// The parts are written in one order, however they were set, and a part
/// that no reader takes makes no name.
#[test]
fn a_name_is_written_from_its_parts() {
    let dn = DistinguishedName::common_name("x")
        .with_email_address("alice@example.com".into())
        .with_organization("Corp")
        .with_country("NO")
        .with_organizational_unit("Unit");
    let name = dn.to_name().unwrap();
    let types: Vec<Oid<'_>> = name.attributes().map(|a| a.oid()).collect();
    assert_eq!(
        types,
        [
            oid::COUNTRY,
            oid::ORGANIZATION,
            oid::ORGANIZATIONAL_UNIT,
            oid::COMMON_NAME,
            oid::EMAIL_ADDRESS
        ]
    );
    assert!(name.to_der().ends_with(&encode_string(
        tag::TextTag::IA5_STRING,
        "alice@example.com"
    )));
    assert!(DistinguishedName::new().to_name().unwrap().is_empty());
    use NameRule::{Control, Encoding};
    let cn = DistinguishedName::common_name;
    for (bad, rule) in [
        (cn("two\nlines"), Control),
        (DistinguishedName::new().with_country("\u{d8}"), Encoding),
        (
            DistinguishedName::new().with_email_address("a@b\u{fc}cher.example".into()),
            Encoding,
        ),
    ] {
        let named = |field| Err(Error::Malformed(Fault::Name(field, rule)));
        assert_eq!(bad.to_name(), named(NameField::Name));
        for written in [&bad as &dyn ToName, &&bad] {
            assert_eq!(ToName::to_name(written), named(NameField::Name));
            assert_eq!(
                written.to_field(NameField::Subject),
                named(NameField::Subject)
            );
        }
    }
    for bad in [
        cn(""),
        cn(" \u{a0}"),
        dn.clone().with_country(""),
        dn.clone().with_organization(""),
        dn.clone().with_organizational_unit(" "),
        dn.with_email_address("".into()),
    ] {
        // Whoever writes it for a field hears of the field.
        let named = |field| Err(Error::BlankNamePart(field));
        assert_eq!(bad.to_name(), named(NameField::Name));
        for written in [&bad as &dyn ToName, &&bad] {
            assert_eq!(ToName::to_name(written), named(NameField::Name));
            let subject = written.to_field(NameField::Subject);
            assert_eq!(subject, named(NameField::Subject));
        }
    }
}

/// A blank name can be read and not signed. Beside something that names
/// somebody a blank attribute is let through as it was read.
#[test]
fn a_blank_name_is_not_signed() {
    const UID: Oid<'_> = oid::X500_UNIQUE_IDENTIFIER;
    let one = |id: Oid<'_>, tag_byte, value: &[u8]| {
        let atv = encode_sequence(
            &[
                encode_oid(id),
                encode_tlv(straumr_crypto::der::tag::Tag::new(tag_byte).unwrap(), value),
            ]
            .concat(),
        );
        encode_tlv(tag::Tag::SET, &atv)
    };
    let cn = |tag_byte, value: &[u8]| one(oid::COMMON_NAME, tag_byte, value);
    let empty = cn(tag::UTF8_STRING, b"");
    let read = |rdns: &[&[u8]]| Name::from_der(&encode_sequence(&rdns.concat())).unwrap();
    for blank in [
        read(&[&empty]),
        read(&[
            &empty,
            &one(oid::ORGANIZATION, tag::PRINTABLE_STRING, b"  "),
        ]),
        read(&[&cn(tag::BMP_STRING, &[0, b' '])]),
        read(&[&cn(tag::UNIVERSAL_STRING, &[0, 0, 0, b' '])]),
    ] {
        assert!(!blank.is_empty());
        assert_eq!(
            blank.check_for_signing(NameField::Issuer),
            Err(Error::Malformed(Fault::Name(
                NameField::Issuer,
                NameRule::Blank
            )))
        );
    }
    for named in [
        read(&[]),
        read(&[&one(oid::ORGANIZATION, tag::UTF8_STRING, b"Corp"), &empty]),
        read(&[&one(UID, tag::BIT_STRING, &[0])]),
    ] {
        assert_eq!(
            named.check_for_signing(NameField::Issuer),
            Ok(()),
            "{named:?}"
        );
    }
}

/// Every address and common name of a subject counts.
#[test]
fn a_subject_is_read_with_every_address() {
    let der = encode_sequence(
        &[
            rdn(oid::COMMON_NAME, tag::TextTag::UTF8_STRING, "x"),
            rdn(
                oid::EMAIL_ADDRESS,
                tag::TextTag::IA5_STRING,
                "a@example.com",
            ),
            rdn(oid::COMMON_NAME, tag::TextTag::UTF8_STRING, "y"),
            rdn(
                oid::EMAIL_ADDRESS,
                tag::TextTag::IA5_STRING,
                "b@example.org",
            ),
        ]
        .concat(),
    );
    let (common_name, emails) = Name::from_der(&der).unwrap().identities();
    assert_eq!(common_name, ["x", "y"]);
    assert_eq!(emails, ["a@example.com", "b@example.org"]);
    // Malformed names are refused, not read as "no addresses".
    assert!(Name::from_der(&[0x30, 0x02, 0x31, 0x00]).is_err());
    assert!(Name::from_der(&[0x04, 0x00]).is_err());
}

/// Builds a one-attribute `Name` (RDNSequence) DER whose single
/// commonName carries `value` as a UTF8String body (verbatim bytes, so a
/// NUL or control char survives into the encoding).
fn name_with_cn(value: &[u8]) -> Vec<u8> {
    // commonName OID 2.5.4.3.
    let mut atv = alloc::vec![0x06u8, 0x03, 0x55, 0x04, 0x03];
    // value: UTF8String (0x0c) wrapping the raw bytes.
    atv.push(0x0c);
    atv.push(u8::try_from(value.len()).unwrap());
    atv.extend_from_slice(value);
    let atv = encode_sequence(&atv); // AttributeTypeAndValue SEQUENCE
    let set = encode_tlv(tag::Tag::SET, &atv); // RelativeDistinguishedName SET
    encode_sequence(&set) // Name SEQUENCE OF RDN
}

#[test]
fn decode_accepts_clean_common_name() {
    let der = name_with_cn(b"example.com");
    let mut r = Reader::new(&der);
    let dn = decode(&mut r).unwrap();
    assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("example.com"));
}

/// Encodes one AttributeTypeAndValue SEQUENCE with `id` as the type and
/// a UTF8String `value`.
fn atv(id: Oid<'_>, value: &str) -> Vec<u8> {
    encode_sequence(
        &[
            encode_oid(id),
            encode_string(tag::TextTag::UTF8_STRING, value),
        ]
        .concat(),
    )
}

#[test]
fn decode_parses_multi_valued_rdn() {
    // One SET carrying two AttributeTypeAndValues (CN + O). Both must be
    // surfaced - dropping the trailing one would let two distinct names
    // render identically.
    let set = encode_tlv(
        tag::Tag::SET,
        &[atv(oid::COMMON_NAME, "leaf"), atv(oid::ORGANIZATION, "org")].concat(),
    );
    let unsorted = encode_sequence(&set);
    assert!(decode(&mut Reader::new(&unsorted)).is_err());
    let set = encode_tlv(
        tag::Tag::SET,
        &[atv(oid::ORGANIZATION, "org"), atv(oid::COMMON_NAME, "leaf")].concat(),
    );
    let der = encode_sequence(&set);
    let mut r = Reader::new(&der);
    let dn = decode(&mut r).unwrap();
    assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("leaf"));
    assert_eq!(last(&dn, oid::ORGANIZATION).as_deref(), Some("org"));
}

#[test]
fn decode_rejects_empty_rdn_set() {
    // RelativeDistinguishedName ::= SET SIZE (1..MAX): an empty SET is
    // malformed.
    let set = encode_tlv(tag::Tag::SET, &[]);
    let der = encode_sequence(&set);
    let mut r = Reader::new(&der);
    assert!(decode(&mut r).is_err());
}

#[test]
fn decode_rejects_trailing_bytes_inside_atv() {
    // An AttributeTypeAndValue with trailing garbage after the value must
    // be rejected, not silently accepted.
    let mut inner = [
        encode_oid(oid::COMMON_NAME),
        encode_string(straumr_crypto::der::tag::TextTag::fixed::<0x0c>(), "x"),
    ]
    .concat();
    inner.push(0x00); // trailing junk inside the ATV SEQUENCE
    let set = encode_tlv(tag::Tag::SET, &encode_sequence(&inner));
    let der = encode_sequence(&set);
    let mut r = Reader::new(&der);
    assert!(decode(&mut r).is_err());
}

/// Builds a one-attribute commonName `Name` whose value carries the raw
/// `body` under the given ASN.1 string `tag`.
fn name_with_cn_tag(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut atv = alloc::vec![0x06u8, 0x03, 0x55, 0x04, 0x03];
    atv.push(tag);
    atv.push(u8::try_from(body.len()).unwrap());
    atv.extend_from_slice(body);
    let atv = encode_sequence(&atv);
    let set = encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<{ straumr_crypto::der::tag::SET }>(),
        &atv,
    );
    encode_sequence(&set)
}

#[test]
fn decode_transcodes_bmp_string() {
    // BMPString (0x1e) = UTF-16BE. "Aé" = 0x0041 0x00E9.
    let der = name_with_cn_tag(0x1e, &[0x00, 0x41, 0x00, 0xE9]);
    let mut r = Reader::new(&der);
    let dn = decode(&mut r).unwrap();
    assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("Aé"));
}

#[test]
fn decode_transcodes_universal_string() {
    // UniversalString (0x1c) = UTF-32BE. "A" = 0x00000041.
    let der = name_with_cn_tag(0x1c, &[0x00, 0x00, 0x00, 0x41]);
    let mut r = Reader::new(&der);
    let dn = decode(&mut r).unwrap();
    assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("A"));
}

#[test]
fn decode_teletex_as_latin1() {
    // TeletexString (0x14): byte 0xE9 is Latin-1 'é'.
    let der = name_with_cn_tag(0x14, &[0x41, 0xE9]);
    let mut r = Reader::new(&der);
    let dn = decode(&mut r).unwrap();
    assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("Aé"));
}

/// The bytes of `é` in UTF-8 are two characters in Latin-1. In a string of
/// ASCII they are neither.
#[test]
fn decode_rejects_bytes_beyond_ascii_in_ascii_strings() {
    for (tag, body, name) in [
        (0x0c, "Aé".as_bytes(), Some("Aé")),
        (0x13, "Aé".as_bytes(), None),
        (0x16, "Aé".as_bytes(), None),
        (0x16, b"A\xe9", None),
        (0x13, b"*.a_b & c@d", Some("*.a_b & c@d")),
    ] {
        let der = name_with_cn_tag(tag, body);
        let dn = decode(&mut Reader::new(&der));
        assert_eq!(
            dn.ok()
                .and_then(|dn| last(&dn, oid::COMMON_NAME))
                .as_deref(),
            name
        );
    }
}

#[test]
fn decode_rejects_bmp_string_odd_length() {
    // An odd-length BMPString body is not valid UTF-16BE.
    let der = name_with_cn_tag(0x1e, &[0x00, 0x41, 0x00]);
    let mut r = Reader::new(&der);
    assert!(decode(&mut r).is_err());
}

#[test]
fn decode_rejects_non_string_value_tag() {
    // An INTEGER (0x02) is not a directory string and must be rejected,
    // not byte-cast as UTF-8.
    let der = name_with_cn_tag(0x02, &[0x01]);
    let mut r = Reader::new(&der);
    assert!(decode(&mut r).is_err());
}

#[test]
fn decode_rejects_control_chars_in_value() {
    for bad in [
        b"evil\x00name".as_slice(),
        b"line1\nline2".as_slice(),
        b"tab\there".as_slice(),
    ] {
        let der = name_with_cn(bad);
        let mut r = Reader::new(&der);
        assert!(decode(&mut r).is_err(), "should reject {bad:?}");
    }
}
