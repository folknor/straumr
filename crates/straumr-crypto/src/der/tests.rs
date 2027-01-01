use super::*;
use alloc::vec;

#[test]
fn debug_omits_the_unread_key() {
    let key = encode_octet_string(b"private");
    let der = encode_sequence(&[encode_integer(&[0]), key].concat());
    let mut fields = Reader::only_sequence(&der).unwrap();
    fields.read_unsigned_integer().unwrap().body();
    assert_eq!(alloc::format!("{fields:?}"), "Reader { .. }");
}

#[test]
fn high_context_number_requires_long_form() {
    assert!(tag::ShortTag::new(31).is_none());
    assert_eq!(tag::context::<30>(), 0xbe);
    assert_eq!(tag::context_primitive::<30>(), 0x9e);
}

#[test]
fn enumerated_status_range() {
    for value in [0, 127] {
        let value = SmallCode::new(value).unwrap();
        let der = encode_enumerated(value);
        assert_eq!(Reader::new(&der).read_enumerated(), Ok(value));
    }
    assert!(SmallCode::new(128).is_none());
    for body in [&[][..], &[0, 1], &[128]] {
        let der = encode_tlv(tag::Tag::ENUMERATED, body);
        assert!(Reader::new(&der).read_enumerated().is_err());
    }
}

#[test]
fn roundtrip_sequence_of_integers() {
    let seq =
        encode_sequence(&[encode_integer(&[1]), encode_integer(&[0x01, 0x00, 0x01])].concat());
    // SEQUENCE { INTEGER 1, INTEGER 65537 }
    assert_eq!(
        seq,
        vec![0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01]
    );

    let mut r = Reader::new(&seq);
    let mut inner = r.read_sequence().unwrap();
    assert_eq!(inner.read_integer_body().unwrap(), &[0x01]);
    assert_eq!(inner.read_integer_body().unwrap(), &[0x01, 0x00, 0x01]);
    inner.finish().unwrap();
    r.finish().unwrap();
}

#[test]
fn integer_high_bit_gets_zero_prefix() {
    // 0x80 has its top bit set, so DER prepends 0x00 to keep it positive.
    assert_eq!(encode_integer(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
    // Leading zeros are stripped.
    assert_eq!(encode_integer(&[0x00, 0x00, 0x2a]), vec![0x02, 0x01, 0x2a]);
}

/// Where the type is unknown a high tag number is one element like any other,
/// in its one encoding.
#[test]
fn reads_an_element_of_any_tag() {
    for good in [
        &[0x05u8, 0][..],
        &[0x9f, 0x1f, 0],
        &[0xbf, 0x81, 0x00, 2, 5, 0],
    ] {
        let mut r = Reader::new(good);
        assert_eq!(
            r.read_unknown().map(crate::der::DerElement::encoded),
            Ok(good),
            "{good:02x?}"
        );
        assert!(r.is_empty());
    }
    for bad in [
        &[][..],
        &[0x00, 0],
        &[0x9f],
        &[0x9f, 0x1e, 0],
        &[0x9f, 0x80, 0x1f, 0],
        &[0x9f, 0x81],
        &[0x9f, 0x1f],
        &[0x9f, 0x1f, 1],
        &[0x9f, 0x1f, 0x80, 0, 0],
    ] {
        assert!(Reader::new(bad).read_unknown().is_err(), "{bad:02x?}");
    }
}

#[test]
fn long_form_length() {
    let content = vec![0xabu8; 200];
    let tlv = encode_octet_string(&content);
    // 200 = 0xC8 needs long form: 0x81 0xC8.
    assert_eq!(&tlv[..2], &[0x04, 0x81]);
    assert_eq!(tlv[2], 200);
    let mut r = Reader::new(&tlv);
    assert_eq!(r.read_octet_string().unwrap(), &content[..]);
}

#[test]
fn rejects_non_minimal_long_form_length() {
    // X.690 §8.1.3.5 / DER §10.1: a long-form length whose leading length
    // octet is 0x00 is non-canonical. `0x04 0x82 0x00 0xFF` encodes length
    // 255 in two octets when `0x81 0xFF` is the only valid form - reject it.
    assert_eq!(
        Reader::new(&[0x04, 0x82, 0x00, 0xFF]).read_octet_string(),
        Err(Error::InvalidLength)
    );
    // The canonical `0x81 0xFF` form for the same length is accepted.
    let content = vec![0xabu8; 255];
    let mut tlv = vec![0x04, 0x81, 0xFF];
    tlv.extend_from_slice(&content);
    assert_eq!(Reader::new(&tlv).read_octet_string().unwrap(), &content[..]);
    // A long form encoding a value that fits in short form is still
    // rejected (existing rule, unchanged): `0x81 0x7F`.
    assert_eq!(
        Reader::new(&[0x04, 0x81, 0x7F]).read_octet_string(),
        Err(Error::InvalidLength)
    );
}

/// X.690 §8.1.3 / §10.1: the only length forms DER permits are the short
/// form and a minimal definite long form. Everything else - the
/// indefinite marker `0x80`, the reserved `0xFF`, more length octets than
/// `usize` can hold, and a length that overruns the enclosing element -
/// must be an error, never a panic or a silent re-slice.
#[test]
fn rejects_indefinite_reserved_and_oversized_lengths() {
    // Indefinite form (BER only).
    assert_eq!(
        Reader::new(&[0x30, 0x80, 0x00, 0x00])
            .read_sequence()
            .map(|_| ()),
        Err(Error::InvalidLength)
    );
    // 0xFF is reserved for future extension.
    assert_eq!(
        Reader::new(&[0x04, 0xff, 0x00]).read_octet_string(),
        Err(Error::InvalidLength)
    );
    // Nine length octets never fit a usize.
    assert_eq!(
        Reader::new(&[0x04, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]).read_octet_string(),
        Err(Error::InvalidLength)
    );
    // Four length octets encoding 2^32 − 1: representable (on every
    // target), but far past the end of the input - no overflow, just
    // truncation.
    assert_eq!(
        Reader::new(&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]).read_octet_string(),
        Err(Error::Truncated)
    );
    // Eight length octets of 0xFF: either too wide for the target's
    // usize (32-bit) or a length beyond the buffer (64-bit); both are
    // errors and neither wraps.
    let huge = [0x04, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(matches!(
        Reader::new(&huge).read_octet_string(),
        Err(Error::InvalidLength) | Err(Error::Truncated)
    ));
    // An inner element may not extend past its enclosing SEQUENCE: the
    // OCTET STRING claims 5 octets, the SEQUENCE only holds 3.
    let mut inner = Reader::new(&[0x30, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00])
        .read_sequence()
        .unwrap();
    assert_eq!(inner.read_octet_string(), Err(Error::Truncated));
}

/// X.690 §8.3 (INTEGER), §8.2 / §11.1 (BOOLEAN), §8.8 (NULL), §8.6 (BIT
/// STRING) canonical-form rules on the strict readers.
#[test]
fn framed_views() {
    let e = DerElement::from_der(&[0x9f, 31, 1, 7]).unwrap();
    assert_eq!(e.tag(), &[0x9f, 31]);
    assert_eq!(e.body(), &[7]);
    assert!(DerElement::from_der(&[5, 0, 5, 0]).is_err());
    let n = unsigned_integer(&[0, 128]).unwrap();
    assert_eq!(n.magnitude(), &[128]);
    assert_eq!(n.bit_len(), 8);
    assert_eq!(unsigned_u32(&[1, 0, 0, 0, 0]), Ok(None));
    assert_eq!(
        unsigned_u32(&[0, 0]),
        Err(Error::invalid(0, tag::INTEGER, Fault::NonMinimalInteger))
    );
}
#[test]
fn rejects_non_canonical_primitive_values() {
    // INTEGER: empty, negative, and non-minimal leading zero all fail the
    // unsigned reader; a needed leading zero and plain zero pass.
    for (bad, fault) in [
        (&[0x02u8, 0x00][..], Fault::EmptyInteger),
        (&[0x02, 0x01, 0x80], Fault::NegativeInteger),
        (&[0x02, 0x02, 0x00, 0x7f], Fault::NonMinimalInteger),
    ] {
        assert_eq!(
            Reader::new(bad)
                .read_unsigned_integer()
                .map(crate::der::UnsignedInteger::body),
            Err(Error::invalid(0, tag::INTEGER, fault)),
            "{bad:02x?}"
        );
    }
    assert_eq!(
        Reader::new(&[0x02, 0x02, 0x00, 0x80])
            .read_unsigned_integer()
            .unwrap()
            .body(),
        &[0x00, 0x80]
    );
    assert_eq!(
        Reader::new(&[0x02, 0x01, 0x00])
            .read_unsigned_integer()
            .unwrap()
            .body(),
        &[0x00]
    );
    // BOOLEAN: DER TRUE is exactly 0xFF; any other non-zero octet, or a
    // multi-octet body, is rejected.
    assert_eq!(Reader::new(&[0x01, 0x01, 0xff]).read_boolean(), Ok(true));
    assert_eq!(Reader::new(&[0x01, 0x01, 0x00]).read_boolean(), Ok(false));
    for bad in [
        &[0x01u8, 0x01, 0x01][..],
        &[0x01, 0x02, 0x00, 0x00],
        &[0x01, 0x00],
    ] {
        assert_eq!(
            Reader::new(bad).read_boolean(),
            Err(Error::invalid(0, tag::BOOLEAN, Fault::Boolean)),
            "{bad:02x?}"
        );
    }
    // NULL carries no content.
    assert_eq!(
        Reader::new(&[0x05, 0x01, 0x00]).read_null(),
        Err(Error::Malformed)
    );
    // BIT STRING: the unused-bits octet is mandatory, and this reader only
    // accepts zero unused bits (all key / signature uses).
    assert_eq!(
        Reader::new(&[0x03, 0x00]).read_bit_string(),
        Err(Error::Malformed)
    );
    assert_eq!(
        Reader::new(&[0x03, 0x02, 0x01, 0xfe]).read_bit_string(),
        Err(Error::Malformed)
    );
}

/// Nobody gets an identifier from here that is not in its one encoding.
#[test]
fn an_identifier_is_checked_as_it_is_read() {
    let read = |body: &[u8]| {
        Reader::new(&encode_tlv(tag::Tag::OID, body))
            .read_oid()
            .map(drop)
    };
    assert_eq!(read(&[0x2a, 3]), Ok(()));
    for body in [&[][..], &[0x2a, 0x80, 1], &[0x2a, 0x86]] {
        assert_eq!(read(body), Err(Error::Malformed), "{body:02x?}");
    }
}

#[test]
fn rejects_malformed() {
    // Truncated: claims 5 bytes but only 2 follow.
    assert_eq!(
        Reader::new(&[0x04, 0x05, 0x01, 0x02]).read_octet_string(),
        Err(Error::Truncated)
    );
    // Wrong tag.
    assert_eq!(
        Reader::new(&[0x02, 0x01, 0x01]).read_octet_string(),
        Err(Error::UnexpectedTag {
            expected: tag::OCTET_STRING,
            found: tag::INTEGER
        })
    );
    // Trailing data.
    let mut r = Reader::new(&[0x02, 0x01, 0x01, 0xff]);
    r.read_integer_body().unwrap();
    assert_eq!(r.finish(), Err(Error::TrailingData));
}

#[test]
fn bit_string_and_null() {
    let bs = encode_bit_string(&[0xde, 0xad]);
    assert_eq!(bs, vec![0x03, 0x03, 0x00, 0xde, 0xad]);
    assert_eq!(Reader::new(&bs).read_bit_string().unwrap(), &[0xde, 0xad]);

    let n = encode_null();
    assert_eq!(n, vec![0x05, 0x00]);
    Reader::new(&n).read_null().unwrap();
}

#[test]
fn rejects_reserved_universal_tags() {
    for tag in [0, 15, 0x20, 0x2f] {
        assert_eq!(
            Reader::new(&[tag, 0])
                .read_element()
                .map(crate::der::DerElement::encoded),
            Err(Error::At {
                position: 0,
                expected: None,
                fault: Fault::ReservedTag
            })
        );
        assert!(Reader::new(&[tag | 0x80, 0]).read_element().is_ok());
    }
}

/// X.690 §8.1.2.4: an identifier octet with the low five bits all set
/// introduces the high-tag-number form, where the tag number continues in
/// further octets. This reader models a tag as one byte, so accepting the
/// form would make it read the first continuation octet as the LENGTH and
/// carve a *different* element than a conformant parser - and
/// `read_element` is what scopes the bytes a signature covers. Reject it.
#[test]
fn rejects_high_tag_number_form() {
    // `[0x3f, 0x81, 0x00, ...]`: conformant readers see tag number 128 with
    // length 4; this reader would see length 0x81 -> 0x00 (long form).
    // Either way, the two disagree, so it must not be parsed at all.
    let ambiguous: &[u8] = &[0x3f, 0x81, 0x00, 0x02, 0x01, 0x01, 0xff];
    assert_eq!(
        Reader::new(ambiguous)
            .read_element()
            .map(crate::der::DerElement::parts),
        Err(Error::At {
            position: 0,
            expected: None,
            fault: Fault::HighTag
        })
    );
    assert_eq!(
        Reader::new(ambiguous)
            .read_element()
            .map(crate::der::DerElement::encoded),
        Err(Error::At {
            position: 0,
            expected: None,
            fault: Fault::HighTag
        })
    );
    assert_eq!(
        Reader::new(ambiguous).read_tlv(tag::SEQUENCE),
        Err(Error::At {
            position: 0,
            expected: Some(tag::SEQUENCE),
            fault: Fault::HighTag
        })
    );

    // Every class/constructedness combination of the form is rejected.
    for tag in [0x1fu8, 0x3f, 0x5f, 0x7f, 0x9f, 0xbf, 0xdf, 0xff] {
        let buf = [tag, 0x01, 0x00, 0x00];
        assert_eq!(
            Reader::new(&buf)
                .read_element()
                .map(crate::der::DerElement::parts),
            Err(Error::At {
                position: 0,
                expected: None,
                fault: Fault::HighTag
            }),
            "tag {tag:#04x}"
        );
    }

    // A high-tag element nested inside a SEQUENCE is rejected too, rather
    // than silently mis-slicing the members.
    let seq = encode_sequence(&[0x3f, 0x81, 0x00, 0x02, 0x01, 0x01]);
    let mut r = Reader::new(&seq).read_sequence().unwrap();
    assert_eq!(
        r.read_element().map(crate::der::DerElement::encoded),
        Err(Error::At {
            position: 2,
            expected: None,
            fault: Fault::HighTag
        })
    );

    // Low-tag-number tags are unaffected.
    let ok = encode_integer(&[0x2a]);
    assert_eq!(
        Reader::new(&ok).read_element().unwrap().parts(),
        (tag::INTEGER, &[0x2a][..])
    );
    assert_eq!(Reader::new(&ok).read_element().unwrap().encoded(), &ok[..]);
}

#[test]
fn nested_sequence_positions_include_headers() {
    let bytes = [0x30, 7, 0x30, 3, 2, 1, 4, 5, 0];
    let mut seq = Reader::only_sequence(&bytes).unwrap();
    assert_eq!(seq.position(), 2);
    let mut inner = seq.read_sequence().unwrap();
    assert_eq!(inner.position(), 4);
    assert_eq!(inner.read_integer_body().unwrap(), [4]);
    assert_eq!(inner.position(), 7);
    assert_eq!(seq.position(), 7);
}

#[test]
fn nested_set_order_points_to_the_first_out_of_order_element() {
    let set = encode_tlv(
        tag::Tag::SET,
        &[encode_integer(&[2]), encode_integer(&[1])].concat(),
    );
    let der = encode_sequence(&set);
    let mut fields = Reader::only_sequence(&der).unwrap();
    assert_eq!(
        fields.read_set_of().unwrap_err(),
        Error::invalid(7, tag::SET, Fault::SetOrder)
    );
}

#[test]
fn short_tags_have_the_same_domain_in_both_directions() {
    for byte in 0..=u8::MAX {
        let expected = byte & 31 != 31 && !matches!(byte, 0 | 15 | 32 | 47);
        assert_eq!(tag::Tag::new(byte).is_some(), expected);
        assert_eq!(Reader::new(&[byte, 0]).read_element().is_ok(), expected);
        if let Some(tag) = tag::Tag::new(byte) {
            assert_eq!(encode_tlv(tag, &[]), [byte, 0]);
        }
    }
}
