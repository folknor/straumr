use super::*;
use crate::x509::fault::{ConstraintList, ConstraintRule, TextName};
use crate::x509::{GeneralName, oid};
use alloc::string::String;
use alloc::vec;
use constraints::parse_name_constraints;
use core::net::IpAddr;
use policies::{parse_certificate_policies, parse_policy_constraints, parse_policy_mappings};

#[test]
fn extension_debug_omits_identifier_and_contents() {
    let first = subject_alt_name(&[GeneralName::Dns("one.example".into())]).unwrap();
    let mut other = subject_alt_name(&[GeneralName::Dns("two.example".into())]).unwrap();
    assert_ne!(first.value, other.value);
    assert_eq!(alloc::format!("{first:?}"), alloc::format!("{other:?}"));

    other.oid = OidBuf::from_static(straumr_crypto::oid!(1, 2, 3));
    assert_eq!(alloc::format!("{first:#?}"), alloc::format!("{other:#?}"));
}

#[test]
fn certificate_counts_saturate_only_after_der_validation() {
    assert_eq!(
        CertificateCount::read(&[1, 0, 0, 0, 0]),
        Ok(CertificateCount(u32::MAX))
    );
    assert!(CertificateCount::read(&[0, 1, 0, 0, 0, 0]).is_err());
    assert!(CertificateCount::read(&[0xff, 0, 0, 0, 0]).is_err());
}

#[test]
fn absent_empty_and_asserted_key_usage() {
    let empty = KeyUsage::Present(KeyUsageBits::empty());
    let asserted = KeyUsage::Present(KeyUsageBits::DECIPHER_ONLY);
    assert!(KeyUsage::Absent.permits(KeyUsageBit::DecipherOnly));
    assert!(!KeyUsage::Absent.is_set(KeyUsageBit::DecipherOnly));
    assert!(!empty.permits(KeyUsageBit::DecipherOnly));
    assert!(asserted.permits(KeyUsageBit::DecipherOnly));
    assert!(!asserted.permits(KeyUsageBit::DigitalSignature));
}

#[test]
fn builders_refuse_missing_or_conflicting_fields() {
    let policy = PolicyOid::from_static(straumr_crypto::oid!(1, 2, 3));
    let any = &PolicyOid::ANY;
    for (result, fault) in [
        (
            basic::declared_role(false, Some(CertificateCount(0)))
                .map(|_| basic_constraints(crate::x509::DeclaredRole::EndEntity)),
            Fault::PathLengthWithoutCa,
        ),
        (key_usage(KeyUsageBits::empty()), Fault::KeyUsageEmpty),
        (extended_key_usage(&[]), Fault::EmptyExtendedKeyUsage),
        (subject_alt_name(&[]), Fault::EmptyAltNames),
        (
            name_constraints(crate::x509::ConstraintSet {
                permitted: &[],
                excluded: &[],
            }),
            Fault::EmptyNameConstraints,
        ),
        (certificate_policies(&[]), Fault::EmptyPolicies),
        (
            certificate_policies(&[&policy, &policy]),
            Fault::DuplicatePolicy,
        ),
        (policy_mappings(&[]), Fault::EmptyPolicyMappings),
        (
            policy_mappings(&[crate::x509::extension::Mapping {
                issuer: &policy,
                subject: any,
            }]),
            Fault::MappedToAnyPolicy,
        ),
        (
            policy_mappings(&[crate::x509::extension::Mapping {
                issuer: any,
                subject: &policy,
            }]),
            Fault::MappedFromAnyPolicy,
        ),
        (
            policy_mappings(&[crate::x509::extension::Mapping {
                issuer: any,
                subject: any,
            }]),
            Fault::MappedFromAnyPolicy,
        ),
        (
            policy_constraints(crate::x509::extension::PolicyCounters {
                require_explicit: None,
                inhibit_mapping: None,
            }),
            Fault::EmptyPolicyConstraints,
        ),
        (crl_distribution_points(&[]), Fault::EmptyDistributionPoints),
        (
            crl_distribution_points(&[""]),
            Fault::DistributionPointBlank,
        ),
        (
            crl_distribution_points(&[" "]),
            Fault::DistributionPointBlank,
        ),
    ] {
        assert_eq!(result, Err(Error::Malformed(fault)));
    }
}

/// No certificate can have such an address, so a constraint on it would leave the IPv4
/// host free that it looks like.
#[test]
fn a_mapped_address_is_no_constraint() {
    let v4 = core::net::Ipv4Addr::new(192, 0, 2, 1);
    let mapped = [GeneralName::Ip(v4.to_ipv6_mapped().into())];
    assert_eq!(
        name_constraints(crate::x509::ConstraintSet {
            permitted: &crate::x509::Subtree::fixture_bases(&mapped),
            excluded: &[]
        }),
        Err(Error::Malformed(Fault::Constraint(
            ConstraintList::Permitted,
            ConstraintRule::MappedAddress
        )))
    );
    assert_eq!(
        name_constraints(crate::x509::ConstraintSet {
            permitted: &[],
            excluded: &crate::x509::Subtree::fixture_bases(&mapped)
        }),
        Err(Error::Malformed(Fault::Constraint(
            ConstraintList::Excluded,
            ConstraintRule::MappedAddress
        )))
    );
    let plain = [
        GeneralName::Ip(v4.into()),
        GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
    ];
    assert!(
        name_constraints(crate::x509::ConstraintSet {
            permitted: &crate::x509::Subtree::fixture_bases(&plain),
            excluded: &crate::x509::Subtree::fixture_bases(&plain)
        })
        .is_ok()
    );
}

#[test]
fn ia5_fields_require_printable_ascii() {
    for bad in ["é", "a\0b", "a\nb", "\x7f"] {
        for (name, form) in [
            (
                (|s: String| GeneralName::Dns(s.into())) as fn(String) -> GeneralName,
                TextName::Dns,
            ),
            (|s| GeneralName::Email(s.into()), TextName::Email),
            (|s| GeneralName::Uri(s.into()), TextName::Uri),
        ] {
            assert_eq!(
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &crate::x509::Subtree::fixture_bases(&[name(bad.into())]),
                    excluded: &[]
                }),
                Err(Error::Malformed(Fault::Constraint(
                    ConstraintList::Permitted,
                    ConstraintRule::Text(form)
                )))
            );
            assert_eq!(
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &[],
                    excluded: &crate::x509::Subtree::fixture_bases(&[name(bad.into())])
                }),
                Err(Error::Malformed(Fault::Constraint(
                    ConstraintList::Excluded,
                    ConstraintRule::Text(form)
                )))
            );
            assert_eq!(
                subject_alt_name(&[name(bad.into())]),
                Err(Error::Malformed(Fault::AltNameText(form)))
            );
        }
        assert_eq!(
            crl_distribution_points(&["http://a.test", bad]),
            Err(Error::Malformed(Fault::DistributionPointText))
        );
    }
}

#[test]
fn basic_constraints_ca_false() {
    let ext = basic_constraints(crate::x509::DeclaredRole::EndEntity);
    assert!(ext.critical);
    assert_eq!(ext.oid, oid::BASIC_CONSTRAINTS);
    // The value is just an empty SEQUENCE.
    assert_eq!(ext.value, &[0x30, 0x00]);
}

#[test]
fn basic_constraints_ca_with_path_len() {
    let ext = basic_constraints(crate::x509::DeclaredRole::Ca {
        path_len: Some(crate::x509::CertificateCount(2)),
    });
    assert!(ext.critical);
    // Parse: SEQUENCE { BOOLEAN TRUE, INTEGER 2 }
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    let b = seq.read_boolean().unwrap();
    assert!(b);
    let i = seq.read_integer_body().unwrap();
    assert_eq!(i, &[2]);
}

#[test]
fn basic_constraints_ca_path_len_high_bit() {
    // 0xff requires the encode_integer leading-zero padding.
    let ext = basic_constraints(crate::x509::DeclaredRole::Ca {
        path_len: Some(crate::x509::CertificateCount(0xff)),
    });
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    let _ = seq.read_boolean().unwrap();
    let i = seq.read_unsigned_integer().unwrap().body();
    // Strict-DER unsigned-integer body keeps the leading 0x00 when the
    // top bit is set, so the canonical encoding of 255 is `00 FF`.
    assert_eq!(i, &[0x00, 0xff]);
}

#[test]
fn key_usage_digital_signature_plus_key_encipherment() {
    let bits = KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT;
    let ext = key_usage(bits).unwrap();
    assert!(ext.critical);
    // Wire: 03 02 05 A0  - one content byte 0xA0 (= 0x80|0x20), 5 unused bits.
    assert_eq!(ext.value, &[0x03, 0x02, 0x05, 0xA0]);
}

#[test]
fn key_usage_key_cert_sign_plus_crl_sign() {
    let bits = KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN;
    let ext = key_usage(bits).unwrap();
    // 0x04 | 0x02 = 0x06; trailing-zero count = 1 → unused = 1.
    assert_eq!(ext.value, &[0x03, 0x02, 0x01, 0x06]);
}

#[test]
fn key_usage_decipher_only_uses_second_byte() {
    let bits = KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::DECIPHER_ONLY;
    let ext = key_usage(bits).unwrap();
    // Two-byte BIT STRING; second byte 0x80, unused = 7.
    assert_eq!(ext.value, &[0x03, 0x03, 0x07, 0x80, 0x80]);
}

#[test]
fn extended_key_usage_server_and_client() {
    let ext = extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH]).unwrap();
    assert!(!ext.critical);
    // Parse two OIDs from inside the SEQUENCE.
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    let a = seq.read_oid().unwrap();
    let b = seq.read_oid().unwrap();
    assert_eq!(a, oid::ID_KP_SERVER_AUTH);
    assert_eq!(b, oid::ID_KP_CLIENT_AUTH);
}

#[test]
fn subject_alt_name_round_trip() {
    let names = [
        GeneralName::Dns("example.com".into()),
        GeneralName::Ip([10, 0, 0, 1].into()),
        GeneralName::Email("admin@example.com".into()),
        GeneralName::Uri("https://example.com/x".into()),
    ];
    let ext = subject_alt_name(&names).unwrap();
    assert!(!ext.critical);

    // Re-parse and confirm each entry.
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    let (t1, v1) = seq.read_element().unwrap().parts();
    assert_eq!(t1, 0x82);
    assert_eq!(v1, b"example.com");
    let (t2, v2) = seq.read_element().unwrap().parts();
    assert_eq!(t2, 0x87);
    assert_eq!(v2, &[10, 0, 0, 1]);
    let (t3, v3) = seq.read_element().unwrap().parts();
    assert_eq!(t3, 0x81);
    assert_eq!(v3, b"admin@example.com");
    let (t4, v4) = seq.read_element().unwrap().parts();
    assert_eq!(t4, 0x86);
    assert_eq!(v4, b"https://example.com/x");
}

#[test]
fn ski_matches_rfc5280_method1() {
    // Method 1: SHA-1 over the BIT STRING contents (the SPKI key bits).
    // Sanity: known-answer for the empty input.
    let ext = subject_key_identifier(&KeyIdentifier::from_bits(b""));
    // Value is an OCTET STRING wrapping the 20-byte SHA-1 digest.
    assert_eq!(ext.value[0], 0x04);
    assert_eq!(ext.value[1], 20);
    assert_eq!(
        &ext.value[2..],
        // SHA-1("") = da39a3ee5e6b4b0d3255bfef95601890afd80709
        &[
            0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
            0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
        ]
    );
}

#[test]
fn aki_round_trip() {
    let ski = [0xAAu8; 20];
    let ext = authority_key_identifier(&KeyIdentifier::from_bytes(&ski).unwrap());
    assert!(!ext.critical);
    // SEQUENCE { [0] IMPLICIT OCTET STRING 20 bytes }
    // 30 16 80 14 AA*20
    assert_eq!(ext.value[0], 0x30);
    assert_eq!(ext.value[1], 0x16);
    assert_eq!(ext.value[2], 0x80);
    assert_eq!(ext.value[3], 0x14);
    assert_eq!(&ext.value[4..], &ski);
}

#[test]
fn general_name_directory_name_is_explicit_context_4() {
    let dn = crate::x509::DistinguishedName::common_name("x")
        .with_organization("Corp")
        .to_name()
        .unwrap();
    let der = GeneralName::DirectoryName(dn.clone()).to_der();
    assert_eq!(der[0], 0xA4);
    assert_eq!(&der[2..], dn.to_der());
    // In a SAN it sits alongside the other forms unchanged.
    let ext = subject_alt_name(&[
        GeneralName::Dns("h.example".into()),
        GeneralName::DirectoryName(dn),
    ])
    .unwrap();
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    assert_eq!(seq.read_element().unwrap().parts().0, 0x82);
    assert_eq!(seq.read_element().unwrap().parts().0, 0xA4);
    assert!(seq.is_empty());
}

#[test]
fn name_constraints_permitted_only() {
    let permitted = [GeneralName::Dns(".internal".into())];
    let ext = name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&permitted),
        excluded: &[],
    })
    .unwrap();
    assert!(ext.critical);
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    let (t, _) = seq.read_element().unwrap().parts();
    assert_eq!(t, tag::context::<0>()); // permittedSubtrees [0]
}

#[test]
fn name_constraints_excluded_only() {
    let excluded = [GeneralName::Dns(".bad".into())];
    let ext = name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&excluded),
    })
    .unwrap();
    let mut r = Reader::new(&ext.value);
    let mut seq = r.read_sequence().unwrap();
    let (t, _) = seq.read_element().unwrap().parts();
    assert_eq!(t, tag::context::<1>()); // excludedSubtrees [1]
}

#[test]
fn certificate_policies_emits_one_per_oid() {
    let p = certificate_policies(&[
        &PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 1)),
        &PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 2)),
    ])
    .unwrap();
    assert!(!p.critical);
    let mut r = Reader::new(&p.value);
    let mut seq = r.read_sequence().unwrap();
    let mut p1 = seq.read_sequence().unwrap();
    assert_eq!(
        p1.read_oid().unwrap(),
        straumr_crypto::oid!(2, 23, 140, 1, 2, 1)
    );
    let mut p2 = seq.read_sequence().unwrap();
    assert_eq!(
        p2.read_oid().unwrap(),
        straumr_crypto::oid!(2, 23, 140, 1, 2, 2)
    );
    assert!(seq.is_empty());
}

#[test]
fn crldp_single_url() {
    let ext = crl_distribution_points(&["http://crl.example/r.crl"]).unwrap();
    assert!(!ext.critical);
    // Wrapping layers: SEQUENCE { SEQUENCE { [0] EXPLICIT { [0] IMPLICIT SEQUENCE { [6] URI } } } }
    let mut r = Reader::new(&ext.value);
    let mut outer = r.read_sequence().unwrap();
    let mut dp = outer.read_sequence().unwrap();
    let dpn_explicit = dp.read_tlv(tag::context::<0>()).unwrap();
    let mut dpn = Reader::new(dpn_explicit);
    let names = dpn.read_tlv(tag::context::<0>()).unwrap();
    let mut gns = Reader::new(names);
    let (t, v) = gns.read_element().unwrap().parts();
    assert_eq!(t, 0x86);
    assert_eq!(v, b"http://crl.example/r.crl");
    gns.finish().unwrap();
    dpn.finish().unwrap();
    dp.finish().unwrap();
    outer.finish().unwrap();
    r.finish().unwrap();
}

#[test]
fn encode_extensions_field_wraps_explicit() {
    let exts = vec![basic_constraints(crate::x509::DeclaredRole::EndEntity)];
    let der = encode_extensions_field(&exts);
    // [3] EXPLICIT SEQUENCE { Extension }
    assert_eq!(der[0], tag::context::<3>());
}

#[test]
fn key_usage_named_positions() {
    for index in 0..16 {
        let bits = KeyUsageBits(0x80 >> (index % 8) << (8 * (index / 8)));
        let expected = if index < 9 {
            Ok(KeyUsage::Present(bits))
        } else {
            Err(Error::Malformed(Fault::KeyUsageUndefined))
        };
        assert_eq!(parse_key_usage(&bits.to_der()), expected);
    }
}

#[test]
fn subtrees_issue_network_prefixes_and_only_uri_hosts() {
    for ip in [IpAddr::from([192, 0, 2, 9]), IpAddr::from([1; 16])] {
        for prefix in 0..=if ip.is_ipv4() { 32 } else { 128 } {
            let network = IpSubtree::new(ip, prefix).unwrap();
            let ext = name_constraints(ConstraintSet {
                permitted: &[Subtree::Ip(network)],
                excluded: &[Subtree::Dns(String::new().into())],
            })
            .unwrap();
            let read = parse_name_constraints(&ext.value).unwrap();
            assert_eq!(read.permitted.ip, [network]);
            assert_eq!(read.excluded.dns, [crate::x509::DnsSubtree::Any]);
        }
    }
    assert!(
        name_constraints(ConstraintSet {
            permitted: &[Subtree::UriHost("https://example.org".into())],
            excluded: &[]
        })
        .is_err()
    );
}

#[test]
fn uri_names_constrain_only_their_exact_dns_host() {
    let constraint = |uri: &str| {
        name_constraints(ConstraintSet {
            permitted: &[],
            excluded: &Subtree::fixture_bases(&[GeneralName::Uri(uri.into())]),
        })
    };
    for uri in [
        "https://example.org",
        "ldap://user:password@example.org.:389/path?query#fragment",
        "https://example.org?next=other.org",
    ] {
        let ext = constraint(uri).unwrap();
        let read = parse_name_constraints(&ext.value).unwrap();
        assert_eq!(
            read.excluded.uri,
            [HostSubtree::Exact("example.org".into())]
        );
    }
    for uri in [
        "mailto:user@example.org",
        "https:///path",
        "https://192.0.2.1/",
        "https://[::1]/",
        "https://.example.org/",
        "https://example.org:bad/",
        "https://a%2eb.example/",
        r"https://other.org\@example.org/",
        r"https://example.org\path",
        "https://other.org@user@example.org/",
    ] {
        assert_eq!(
            constraint(uri),
            Err(ConstraintList::Excluded.breaks(ConstraintRule::InvalidBase)),
            "{uri}"
        );
    }
    assert_eq!(
        constraint("https://example.org/\n"),
        Err(ConstraintList::Excluded.breaks(ConstraintRule::Text(TextName::Uri)))
    );
}

#[test]
fn a_single_dot_is_an_invalid_dns_base() {
    assert_eq!(
        name_constraints(ConstraintSet {
            permitted: &[Subtree::Dns(".".into())],
            excluded: &[],
        }),
        Err(ConstraintList::Permitted.breaks(ConstraintRule::InvalidBase))
    );
}

#[test]
fn policy_and_name_builders_round_trip() {
    use crate::x509::extension::{
        certificate_policies, name_constraints, policy_constraints, policy_mappings,
    };
    let a = PolicyOid::from_static(straumr_crypto::oid!(1, 2, 3));
    let b = PolicyOid::from_static(straumr_crypto::oid!(1, 2, 4));
    let policies = certificate_policies(&[&a, &b]).unwrap();
    assert_eq!(
        parse_certificate_policies(&policies.value).unwrap(),
        (vec![a.clone(), b.clone()], Processing::Understood)
    );
    let mappings = policy_mappings(&[crate::x509::extension::Mapping {
        issuer: &a,
        subject: &b,
    }])
    .unwrap();
    let decoded = parse_policy_mappings(&mappings.value).unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!((decoded[0].issuer(), decoded[0].subject()), (&a, &b));
    for fields in [
        (Some(0), None),
        (None, Some(128)),
        (Some(u32::MAX), Some(1)),
    ] {
        let limits = policy_constraints(crate::x509::extension::PolicyCounters {
            require_explicit: fields.0.map(CertificateCount),
            inhibit_mapping: fields.1.map(CertificateCount),
        })
        .unwrap();
        let read = parse_policy_constraints(&limits.value).unwrap().counters();
        assert_eq!(
            (
                read.require_explicit.map(|n| n.0),
                read.inhibit_mapping.map(|n| n.0)
            ),
            fields
        );
    }

    let names = name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[
            GeneralName::Ip([1, 2, 3, 4].into()),
            GeneralName::Dns(String::new().into()),
        ]),
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Ip([1; 16].into())]),
    })
    .unwrap();
    let read = parse_name_constraints(&names.value).unwrap();
    assert_eq!(read.permitted.dns, [DnsSubtree::Any]);
    assert_eq!(
        read.permitted.ip,
        [IpSubtree::new([1, 2, 3, 4].into(), 32).unwrap()]
    );
    assert_eq!(
        read.excluded.ip,
        [IpSubtree::new([1; 16].into(), 128).unwrap()]
    );
}

/// The readers know the rules of the builders, which write none of these.
#[test]
fn a_broken_policy_extension_says_what_is_wrong_with_it() {
    let one = encode_oid(straumr_crypto::oid!(1, 2, 3));
    let any = encode_oid(oid::ANY_POLICY);
    let list = |entries: &[Vec<u8>]| encode_sequence(&entries.concat());
    let nothing = encode_sequence(&[]);
    // A qualifier that nobody here knows, whose value has a tag number of 31.
    let qualified = |value: &[u8]| {
        let qualifier = encode_sequence(&[&one[..], value].concat());
        list(&[one.clone(), encode_sequence(&qualifier)])
    };
    let foreign = qualified(&[0x9f, 0x1f, 1, 0]);
    let twice = Error::Malformed(Fault::DuplicatePolicy);
    for (value, error) in [
        (nothing.clone(), Error::Malformed(Fault::EmptyPolicies)),
        (
            list(&[encode_sequence(&one), encode_sequence(&one)]),
            twice.clone(),
        ),
        (
            list(&[list(&[one.clone(), nothing.clone()])]),
            Error::Malformed(Fault::EmptyQualifiers),
        ),
        // The unknown qualifier hides nothing, in it or behind it.
        (
            list(&[qualified(&[])]),
            Error::Der(straumr_crypto::der::Error::Truncated),
        ),
        (
            list(&[qualified(&[5, 0, 5, 0])]),
            Error::Der(straumr_crypto::der::Error::TrailingData),
        ),
        (list(&[foreign.clone(), encode_sequence(&one)]), twice),
    ] {
        let read = parse_certificate_policies(&value);
        assert_eq!(read.err(), Some(error), "{value:02x?}");
    }
    for (entries, noted) in [
        (
            vec![foreign.clone(), encode_sequence(&any)],
            Processing::Unsupported,
        ),
        (
            vec![encode_sequence(&any), foreign],
            Processing::Unsupported,
        ),
        (
            vec![encode_sequence(&any), encode_sequence(&one)],
            Processing::Understood,
        ),
    ] {
        let (oids, processing) = parse_certificate_policies(&list(&entries)).unwrap();
        assert_eq!((oids.len(), processing), (2, noted));
    }
    let mapped = |from: &Vec<u8>, to: &Vec<u8>| list(&[list(&[from.clone(), to.clone()])]);
    for (value, fault) in [
        (nothing.clone(), Fault::EmptyPolicyMappings),
        (mapped(&any, &one), Fault::MappedFromAnyPolicy),
        (mapped(&one, &any), Fault::MappedToAnyPolicy),
        (mapped(&any, &any), Fault::MappedFromAnyPolicy),
    ] {
        let read = parse_policy_mappings(&value);
        assert_eq!(read.err(), Some(Error::Malformed(fault)), "{value:02x?}");
    }
    assert_eq!(
        parse_policy_constraints(&nothing).err(),
        Some(Error::Malformed(Fault::EmptyPolicyConstraints))
    );
}
