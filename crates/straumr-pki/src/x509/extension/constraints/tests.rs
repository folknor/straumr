use super::*;
use crate::x509::fault::NameRule;
use crate::x509::general_name::GeneralNameForm as Form;
use crate::x509::oid;
use alloc::vec;
use straumr_crypto::der::encode_oid;

#[test]
fn cidr_mask_accepts_canonical_and_rejects_non_contiguous() {
    // Every valid /n prefix length for IPv4 passes.
    for n in 0..=32u32 {
        let mut mask = [0u8; 4];
        let mut bits = n;
        for byte in &mut mask {
            let take = bits.min(8);
            *byte = if take == 0 { 0 } else { 0xffu8 << (8 - take) };
            bits -= take;
        }
        assert!(
            is_contiguous_cidr_mask(&mask),
            "rejected canonical /{n}: {mask:02x?}"
        );
    }
    // Classic non-CIDR shapes are rejected.
    assert!(!is_contiguous_cidr_mask(&[0xff, 0x00, 0xff, 0x00]));
    assert!(!is_contiguous_cidr_mask(&[0x80, 0x80, 0x00, 0x00]));
    assert!(!is_contiguous_cidr_mask(&[0xfe, 0xff, 0xff, 0xff])); // gap in MSB byte
    // A byte that is itself non-contiguous (0x0f, 0xa5, ...) fails.
    assert!(!is_contiguous_cidr_mask(&[0xff, 0xff, 0x0f, 0x00]));
}

#[test]
fn name_constraints_rejects_non_contiguous_ip_mask() {
    use straumr_crypto::der::encode_sequence;
    // Forge a permittedSubtrees containing a single GeneralSubtree whose
    // base is iPAddress [7] = addr (4) || mask (4), with the mask set to
    // a non-CIDR shape (0xff00ff00). The parser must reject this rather
    // than store it as a usable subtree.
    let bad = [10u8, 0, 0, 0, 0xff, 0x00, 0xff, 0x00];
    // iPAddress [7] IMPLICIT OCTET STRING - primitive context-specific 7.
    let mut ip_tlv = alloc::vec::Vec::new();
    ip_tlv.push(0x87);
    ip_tlv.push(u8::try_from(bad.len()).unwrap());
    ip_tlv.extend_from_slice(&bad);
    let subtree = encode_sequence(&ip_tlv);
    // permittedSubtrees [0] IMPLICIT SEQUENCE OF GeneralSubtree
    let mut perm = alloc::vec::Vec::new();
    perm.push(0xA0); // context 0, constructed
    perm.push(u8::try_from(subtree.len()).unwrap());
    perm.extend_from_slice(&subtree);
    let body = encode_sequence(&perm);
    assert!(parse_name_constraints(&body).is_err());
}

/// Address and mask are of one width. A mask that is one octet longer than an address
/// would be a good one without that rule, so nothing else refuses it.
#[test]
fn an_ip_subtree_has_a_mask_as_wide_as_the_address() {
    let read = |value: &[u8]| {
        let mut out = NameSubtrees::default();
        let body = subtree_of(
            &straumr_crypto::der::encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x87>(), value),
            &[],
        );
        parse_subtrees(ConstraintList::Permitted, &body, &mut out).map(|()| out.ip)
    };
    let v4 = [192, 0, 2, 0, 0xff, 0xff, 0xff, 0];
    let network = IpSubtree::new([192, 0, 2, 0].into(), 24).unwrap();
    assert_eq!(read(&v4), Ok(vec![network]));
    assert_eq!(
        read(&[&v4[..], &[0]].concat()),
        Err(Error::Malformed(Fault::Constraint(
            ConstraintList::Permitted,
            ConstraintRule::AddressLength
        )))
    );
    assert_eq!(
        read(&v4[..7]),
        Err(Error::Malformed(Fault::Constraint(
            ConstraintList::Permitted,
            ConstraintRule::AddressLength
        )))
    );

    let v6 = [[0x20; 16], [0; 16]].concat();
    let network = IpSubtree::new([0x20; 16].into(), 0).unwrap();
    assert_eq!(read(&v6), Ok(vec![network]));
    assert_eq!(
        read(&[&v6[..], &[0]].concat()),
        Err(Error::Malformed(Fault::Constraint(
            ConstraintList::Permitted,
            ConstraintRule::AddressLength
        )))
    );
    assert_eq!(
        read(&v6[..31]),
        Err(Error::Malformed(Fault::Constraint(
            ConstraintList::Permitted,
            ConstraintRule::AddressLength
        )))
    );
}

/// What is wrong with a subtree is told of the list that it is in.
#[test]
fn a_broken_subtree_says_in_which_list_it_is() {
    use straumr_crypto::der::encode_tlv;
    let good = subtree_of(
        &encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x82>(), b"a.example"),
        &[],
    );
    let mapped = core::net::Ipv4Addr::new(10, 0, 0, 0)
        .to_ipv6_mapped()
        .octets();
    let host = [&mapped[..], &[0xff; 16]].concat();
    let network = [&mapped[..], &[0xff; 13], &[0; 3]].concat();
    for (number, list, field) in [
        (0, ConstraintList::Permitted, NameField::PermittedSubtree),
        (1, ConstraintList::Excluded, NameField::ExcludedSubtree),
    ] {
        let read = |subtrees: &[u8]| {
            let value = encode_sequence(&straumr_crypto::der::encode_tlv(
                straumr_crypto::der::tag::Tag::new(
                    straumr_crypto::der::tag::ShortTag::new(number)
                        .unwrap()
                        .constructed(),
                )
                .unwrap(),
                subtrees,
            ));
            parse_name_constraints(&value).err()
        };
        assert_eq!(read(&good), None);
        assert_eq!(read(&[]), Some(list.breaks(ConstraintRule::Empty)));
        let text = ConstraintRule::Text;
        for (base, trailing, rule) in [
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x82>(), b"a\0"),
                &[][..],
                text(TextName::Dns),
            ),
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x81>(), b"a\n"),
                &[],
                text(TextName::Email),
            ),
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x86>(), b"\xc3\xa9"),
                &[],
                text(TextName::Uri),
            ),
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x89>(), b"x"),
                &[],
                ConstraintRule::Form,
            ),
            (
                encode_tlv(
                    straumr_crypto::der::tag::Tag::fixed::<0x87>(),
                    &[10, 0, 0, 0],
                ),
                &[],
                ConstraintRule::AddressLength,
            ),
            (
                encode_tlv(
                    straumr_crypto::der::tag::Tag::fixed::<0x87>(),
                    &[10, 0, 0, 0, 0xff, 0, 0xff, 0],
                ),
                &[],
                ConstraintRule::Mask,
            ),
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x87>(), &host),
                &[],
                ConstraintRule::MappedAddress,
            ),
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x87>(), &network),
                &[],
                ConstraintRule::MappedAddress,
            ),
            // A minimum, spelled out, and a maximum.
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x82>(), b"a"),
                &[0x80, 1, 0],
                ConstraintRule::Trailing,
            ),
            (
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x82>(), b"a"),
                &[0x81, 1, 5],
                ConstraintRule::Trailing,
            ),
        ] {
            let bad = subtree_of(&base, trailing);
            for subtrees in [bad.clone(), [good.clone(), bad].concat()] {
                assert_eq!(read(&subtrees), Some(list.breaks(rule)), "{subtrees:02x?}");
            }
        }
        let name = org_name(tag::UTF8_STRING, "Co\u{0}rp");
        assert_eq!(
            read(&subtree_of(
                &encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xa4>(), &name),
                &[]
            )),
            Some(field.breaks(NameRule::Control))
        );
    }
    assert_eq!(
        IpSubtree::new([10, 0, 0, 0].into(), 33),
        Err(Error::Malformed(Fault::SubtreePrefix))
    );
}

#[test]
fn name_constraints_rejects_empty_sequence() {
    use straumr_crypto::der::encode_sequence;
    // RFC 5280 §4.2.1.10: at least one of permittedSubtrees /
    // excludedSubtrees MUST be present. An empty NameConstraints SEQUENCE
    // constrains nothing and must be rejected, not parsed as a vacuous
    // (no-op) constraint.
    let body = encode_sequence(&[]);
    assert_eq!(
        parse_name_constraints(&body),
        Err(Error::Malformed(Fault::EmptyNameConstraints))
    );
    // A NameConstraints with one real subtree still parses.
    let dns = b"example.com";
    let mut dns_tlv = alloc::vec::Vec::new();
    dns_tlv.push(0x82); // dNSName [2] IMPLICIT IA5String
    dns_tlv.push(u8::try_from(dns.len()).unwrap());
    dns_tlv.extend_from_slice(dns);
    let subtree = encode_sequence(&dns_tlv);
    let mut perm = alloc::vec::Vec::new();
    perm.push(0xA0);
    perm.push(u8::try_from(subtree.len()).unwrap());
    perm.extend_from_slice(&subtree);
    let body = encode_sequence(&perm);
    let nc = parse_name_constraints(&body).unwrap();
    assert_eq!(
        nc.permitted.dns,
        alloc::vec![DnsSubtree::Domain("example.com".into())]
    );
}

/// Wraps a dNSName byte string into a single `GeneralSubtree` SEQUENCE
/// (`base` = dNSName `[2]`, tag 0x82), the unit `parse_subtrees` consumes.
fn dns_subtree(name: &[u8]) -> alloc::vec::Vec<u8> {
    let mut base = alloc::vec![0x82u8, u8::try_from(name.len()).unwrap()];
    base.extend_from_slice(name);
    let mut seq = alloc::vec![0x30u8, u8::try_from(base.len()).unwrap()];
    seq.extend_from_slice(&base);
    seq
}

#[test]
fn name_constraint_dns_subtree_rejects_control_chars() {
    // A nameConstraints dNSName subtree carrying an embedded NUL (or other
    // control char) must be rejected, mirroring the SAN dNSName parser.
    for bad in [b"evil\x00.example".as_slice(), b"evil\n.example".as_slice()] {
        let body = dns_subtree(bad);
        let mut out = NameSubtrees::default();
        assert!(
            parse_subtrees(ConstraintList::Permitted, &body, &mut out).is_err(),
            "should reject {bad:?}"
        );
    }
    // ...but an EMPTY dNSName is legal (RFC 5280 §4.2.1.10: it is a
    // left-extension of every name, so it matches all DNS names - the
    // CA/Browser Forum technically-constrained sub-CA form). It must parse
    // and be carried through to the matcher, not rejected as Malformed.
    let body = dns_subtree(b"");
    let mut out = NameSubtrees::default();
    parse_subtrees(ConstraintList::Permitted, &body, &mut out).unwrap();
    assert_eq!(out.dns, alloc::vec![DnsSubtree::Any]);
    assert_eq!(out.unsupported_forms, GeneralNameForms::default());
}

#[test]
fn name_constraint_dns_subtree_accepts_normal_name() {
    let body = dns_subtree(b".example.com");
    let mut out = NameSubtrees::default();
    parse_subtrees(ConstraintList::Permitted, &body, &mut out).unwrap();
    assert_eq!(
        out.dns,
        alloc::vec![DnsSubtree::Subdomains(".example.com".into())]
    );
}

/// Wraps one raw `GeneralName` TLV into a `GeneralSubtree` SEQUENCE,
/// optionally followed by raw trailing bytes (`minimum` / `maximum`).
fn subtree_of(base: &[u8], trailing: &[u8]) -> alloc::vec::Vec<u8> {
    use straumr_crypto::der::encode_sequence;
    encode_sequence(&[base, trailing].concat())
}

/// A raw DER `Name` with a single `O=` attribute of the given string tag.
fn org_name(tag_byte: u8, value: &str) -> alloc::vec::Vec<u8> {
    use straumr_crypto::der::{encode_sequence, encode_string, encode_tlv, tag};
    let atv = encode_sequence(
        &[
            encode_oid(oid::ORGANIZATION),
            encode_string(
                straumr_crypto::der::tag::TextTag::new(tag_byte).unwrap(),
                value,
            ),
        ]
        .concat(),
    );
    encode_sequence(&encode_tlv(tag::Tag::SET, &atv))
}

/// Every evaluable form lands in its own list, verbatim; the forms the
/// crate cannot evaluate are recorded as a bitmask over the CHOICE index.
#[test]
fn name_constraint_subtrees_split_by_form() {
    use straumr_crypto::der::{encode_context, encode_sequence, encode_tlv, tag};
    let name = org_name(tag::UTF8_STRING, "Corp");
    let other_name = encode_context::<0>(
        &[
            encode_oid(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 311, 20, 2, 3)),
            encode_context::<0>(&encode_tlv(tag::Tag::UTF8_STRING, b"u@corp")),
        ]
        .concat(),
    );
    let body = [
        subtree_of(
            &encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0x81>(),
                b".Example.COM",
            ),
            &[],
        ),
        subtree_of(
            &encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0x82>(),
                b"example.com",
            ),
            &[],
        ),
        subtree_of(
            &encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xA4>(), &name),
            &[],
        ),
        subtree_of(
            &encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0x86>(),
                b"host.example",
            ),
            &[],
        ),
        subtree_of(
            &encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0x87>(),
                &[10, 0, 0, 0, 255, 0, 0, 0],
            ),
            &[],
        ),
        subtree_of(&other_name, &[]),
        subtree_of(
            &encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0x88>(),
                &[0x2b, 0x06, 0x01],
            ),
            &[],
        ),
        subtree_of(&encode_context::<3>(&encode_sequence(&[])), &[]),
        subtree_of(&encode_context::<5>(&encode_sequence(&[])), &[]),
    ]
    .concat();
    let mut out = NameSubtrees::default();
    parse_subtrees(ConstraintList::Permitted, &body, &mut out).unwrap();
    assert_eq!(
        out.email,
        alloc::vec![EmailSubtree::Host(HostSubtree::Subdomains(
            ".Example.COM".into()
        ))]
    );
    assert_eq!(
        out.dns,
        alloc::vec![DnsSubtree::Domain("example.com".into())]
    );
    assert_eq!(out.directory, [Name::from_der(&name).unwrap()]);
    assert_eq!(
        out.uri,
        alloc::vec![HostSubtree::Exact("host.example".into())]
    );
    assert_eq!(
        out.ip,
        alloc::vec![IpSubtree::new([10, 0, 0, 0].into(), 8).unwrap()]
    );
    assert_eq!(
        out.unsupported_forms,
        [Form::Other, Form::X400, Form::EdiParty, Form::RegisteredId]
            .into_iter()
            .collect()
    );
    // Through the extension body, into the two lists.
    let nc_body = encode_sequence(
        &[
            encode_context::<0>(&subtree_of(
                &encode_tlv(
                    straumr_crypto::der::tag::Tag::fixed::<0x81>(),
                    b"corp.example",
                ),
                &[],
            )),
            encode_context::<1>(&subtree_of(&other_name, &[])),
        ]
        .concat(),
    );
    let nc = parse_name_constraints(&nc_body).unwrap();
    assert_eq!(
        nc.permitted.email,
        alloc::vec![EmailSubtree::Host(HostSubtree::Exact(
            "corp.example".into()
        ))]
    );
    assert_eq!(nc.permitted.unsupported_forms, GeneralNameForms::default());
    assert_eq!(
        nc.excluded.unsupported_forms,
        [Form::Other].into_iter().collect()
    );
    assert_eq!(nc.unsupported_forms(), [Form::Other].into_iter().collect());
    // An empty directoryName (a prefix of every name) is legal.
    let mut out = NameSubtrees::default();
    parse_subtrees(
        ConstraintList::Permitted,
        &subtree_of(
            &encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0xA4>(),
                &encode_sequence(&[]),
            ),
            &[],
        ),
        &mut out,
    )
    .unwrap();
    assert!(matches!(&out.directory[..], [name] if name.is_empty()));
}

/// RFC 5280 §4.2.1.10: `minimum` MUST be 0 and `maximum` MUST be absent.
#[test]
fn name_constraint_subtree_rejects_minimum_and_maximum() {
    use straumr_crypto::der::encode_tlv;
    let base = encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<0x82>(),
        b"example.com",
    );
    // minimum [0] = 1
    assert!(
        parse_subtrees(
            ConstraintList::Permitted,
            &subtree_of(&base, &[0x80, 0x01, 0x01]),
            &mut NameSubtrees::default()
        )
        .is_err()
    );
    // minimum [0] = 0, explicitly encoded (non-DER for a DEFAULT value)
    assert!(
        parse_subtrees(
            ConstraintList::Permitted,
            &subtree_of(&base, &[0x80, 0x01, 0x00]),
            &mut NameSubtrees::default()
        )
        .is_err()
    );
    // maximum [1] = 5
    assert!(
        parse_subtrees(
            ConstraintList::Permitted,
            &subtree_of(&base, &[0x81, 0x01, 0x05]),
            &mut NameSubtrees::default()
        )
        .is_err()
    );
    // Sanity: without either the same subtree parses.
    parse_subtrees(
        ConstraintList::Permitted,
        &subtree_of(&base, &[]),
        &mut NameSubtrees::default(),
    )
    .unwrap();
}

/// A directoryName subtree must wrap exactly one well-formed `Name`.
#[test]
fn name_constraint_subtree_rejects_malformed_directory_name() {
    use straumr_crypto::der::{encode_sequence, encode_tlv, tag};
    let bad = [
        // Not a SEQUENCE at all.
        encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x04>(), b"x"),
        // Two Names.
        [
            org_name(tag::UTF8_STRING, "a"),
            org_name(tag::UTF8_STRING, "b"),
        ]
        .concat(),
        // An RDN that is not a SET.
        encode_sequence(&encode_sequence(&[])),
        // An empty SET (SIZE (1..MAX)).
        encode_sequence(&encode_tlv(tag::Tag::SET, &[])),
        // A value with an unsupported string tag (BOOLEAN).
        encode_sequence(&encode_tlv(
            tag::Tag::SET,
            &encode_sequence(
                &[
                    encode_oid(oid::ORGANIZATION),
                    encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x01>(), &[0xff]),
                ]
                .concat(),
            ),
        )),
        // A control character in the value.
        org_name(tag::UTF8_STRING, "Co\u{0}rp"),
        // Truncated.
        org_name(tag::UTF8_STRING, "Corp")[..5].to_vec(),
        // Nothing inside the [4].
        alloc::vec![],
    ];
    for name in bad {
        let body = subtree_of(
            &encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0xA4>(), &name),
            &[],
        );
        assert!(
            parse_subtrees(
                ConstraintList::Permitted,
                &body,
                &mut NameSubtrees::default()
            )
            .is_err(),
            "should reject {name:02x?}"
        );
    }
    // A primitive [4] is not how an EXPLICIT Name is encoded.
    let body = subtree_of(
        &encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x84>(),
            &org_name(tag::UTF8_STRING, "Corp"),
        ),
        &[],
    );
    assert!(
        parse_subtrees(
            ConstraintList::Permitted,
            &body,
            &mut NameSubtrees::default()
        )
        .is_err()
    );
}

/// rfc822Name / URI subtrees follow the dNSName byte rules; a tag that
/// is not a GeneralName alternative is malformed rather than "unsupported".
#[test]
fn name_constraint_subtree_rejects_bad_ia5_and_unknown_tags() {
    use straumr_crypto::der::encode_tlv;
    for t in [0x81u8, 0x86] {
        for bad in [
            b"a\x00@x".as_slice(),
            b"a\n".as_slice(),
            b"\xc3\xa9".as_slice(),
        ] {
            let body = subtree_of(
                &encode_tlv(straumr_crypto::der::tag::Tag::new(t).unwrap(), bad),
                &[],
            );
            assert!(
                parse_subtrees(
                    ConstraintList::Permitted,
                    &body,
                    &mut NameSubtrees::default()
                )
                .is_err(),
                "tag {t:02x} should reject {bad:?}"
            );
        }
    }
    for t in [0x89u8, 0x80, 0xA1, 0xA2, 0xA6, 0xA7, 0xA8] {
        let body = subtree_of(
            &encode_tlv(straumr_crypto::der::tag::Tag::new(t).unwrap(), b"x"),
            &[],
        );
        assert!(
            parse_subtrees(
                ConstraintList::Permitted,
                &body,
                &mut NameSubtrees::default()
            )
            .is_err(),
            "tag {t:02x} should be malformed"
        );
    }
}

#[test]
fn an_empty_list_of_subtrees_is_refused() {
    // permittedSubtrees [0] present but empty.
    let body = encode_sequence(&[0xA0, 0x00]);
    assert!(parse_name_constraints(&body).is_err());
    // excludedSubtrees [1] present but empty, alongside a real permitted
    // entry - the empty list still poisons the whole extension.
    let mut perm = alloc::vec![0xA0u8];
    let subtree = encode_sequence(&[0x82, 0x01, b'a']);
    perm.push(u8::try_from(subtree.len()).unwrap());
    perm.extend_from_slice(&subtree);
    perm.extend_from_slice(&[0xA1, 0x00]);
    assert!(parse_name_constraints(&encode_sequence(&perm)).is_err());
}

#[test]
fn debug_omits_payloads() {
    let mail = EmailSubtree::from("secret@private.example");
    let dns = DnsSubtree::from("private.example");
    let ip = IpSubtree::new("192.0.2.34".parse().unwrap(), 32).unwrap();
    let tree = NameSubtrees {
        email: alloc::vec![mail.clone();1000],
        ..Default::default()
    };
    let text = alloc::format!("{mail:?} {dns:#?} {ip:?} {tree:#?}");
    assert!(
        text.len() < 512
            && !text.contains("secret")
            && !text.contains("private.example")
            && !text.contains("192.0.2.34")
    );
}
