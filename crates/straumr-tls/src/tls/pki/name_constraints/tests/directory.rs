use super::*;

/// The bits of a unique identifier are equal or not. Nothing about them is in
/// doubt, and they are not the text of the same bytes.
#[test]
fn unique_identifiers_are_compared_by_their_bits() {
    use straumr_crypto::der::{encode_oid, encode_sequence, encode_tlv, tag};
    let name = |tag_byte, value: &[u8]| {
        let atv = [
            encode_oid(oid::X500_UNIQUE_IDENTIFIER),
            encode_tlv(tag_byte, value),
        ];
        encode_sequence(&encode_tlv(tag::SET, &encode_sequence(&atv.concat())))
    };
    let names = [
        name(tag::BIT_STRING, &[0, 0x80]),
        name(tag::BIT_STRING, &[7, 0x80]),
        name(tag::BIT_STRING, b"\0AB"),
        name(tag::UTF8_STRING, b"AB"),
    ];
    for (i, a) in names.iter().enumerate() {
        for (j, b) in names.iter().enumerate() {
            for fail_closed in [true, false] {
                assert_eq!(dn_in_subtree(a, b, fail_closed), i == j, "{i} {j}");
            }
            assert_eq!(name_key(a) == name_key(b), i == j, "{i} {j}");
        }
    }
    // Text that cannot be compared could be meant for anything, bits too.
    let lost = name(tag::UTF8_STRING, "\u{e000}".as_bytes());
    assert!(dn_in_subtree(&lost, &names[0], true));
    assert!(!dn_in_subtree(&lost, &names[0], false));
    // As text the case does not count.
    let lower = name(tag::PRINTABLE_STRING, b"ab");
    assert!(dn_in_subtree(&lower, &names[3], false));
    assert_eq!(name_key(&lower), name_key(&names[3]));
}

// ---- directoryName ----------------------------------------------------

#[test]
fn nc_directory_name_permitted_prefix_match() {
    use crate::x509::GeneralName::Dns;
    let nc = || nc_ext(&[corp_base()], &[], true);
    let san = [Dns("host.example".into())];
    // Longer subject with the constraint as RDN prefix: inside.
    let mut deep = corp_dn("host.example");
    deep.organizational_unit = Some("Eng".into());
    leaf_under(nc(), &deep, &san).unwrap();
    leaf_under(nc(), &corp_dn("host.example"), &san).unwrap();
    // The bare prefix itself is inside too.
    leaf_under(
        nc(),
        &DistinguishedName::new()
            .with_country("US")
            .with_organization("Corp"),
        &san,
    )
    .unwrap();
    // A differing RDN: outside.
    assert_eq!(
        why(leaf_under(
            nc(),
            &DistinguishedName::common_name("host.example")
                .with_country("US")
                .with_organization("Other"),
            &san
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
    // A subject shorter than the constraint cannot have it as prefix.
    assert_eq!(
        why(leaf_under(
            nc(),
            &DistinguishedName::new().with_country("US"),
            &san
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
    // A subject with only a CN - the shape every other test uses -
    // is outside as well.
    assert_eq!(
        why(leaf_under(
            nc(),
            &DistinguishedName::common_name("host.example"),
            &san
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
}

/// The RDN sequence is ordered: `O=Corp, C=US` is not a prefix of
/// `C=US, O=Corp, CN=...`.
#[test]
fn nc_directory_name_rdn_order_matters() {
    use crate::x509::GeneralName::Dns;
    use straumr_crypto::der::{encode_tlv, tag};
    let swapped = raw_name(&[
        (oid::ORGANIZATION, tag::UTF8_STRING, "Corp"),
        (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
    ]);
    let nc = nc_ext_raw(&[encode_tlv(0xA4, &swapped)], &[], true);
    assert_eq!(
        why(leaf_under(
            nc,
            &corp_dn("host.example"),
            &[Dns("host.example".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
    // Sanity: the same RDNs in the subject's order do match.
    let ordered = raw_name(&[
        (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
        (oid::ORGANIZATION, tag::UTF8_STRING, "Corp"),
    ]);
    let nc = nc_ext_raw(&[encode_tlv(0xA4, &ordered)], &[], true);
    leaf_under(nc, &corp_dn("host.example"), &[Dns("host.example".into())]).unwrap();
}

/// RDN values are compared per RFC 5280 §7.1 / RFC 4518: the string
/// type, case and whitespace runs do not matter. A PrintableString
/// `O=Corp` constraint therefore admits the UTF8String `O=Corp` the
/// crate's builder emits, and an `excluded` subtree cannot be dodged by
/// re-encoding or re-casing the leaf's attribute.
#[test]
fn nc_directory_name_rdn_comparison_is_normalized() {
    use crate::x509::GeneralName::Dns;
    use straumr_crypto::der::{encode_tlv, tag};
    let san = [Dns("host.example".into())];
    let printable = raw_name(&[
        (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
        (oid::ORGANIZATION, tag::PRINTABLE_STRING, "Corp"),
    ]);
    let nc = nc_ext_raw(&[encode_tlv(0xA4, &printable)], &[], true);
    leaf_under(nc, &corp_dn("host.example"), &san).unwrap();
    // Permitted O=Corp still refuses O=Other.
    let nc = nc_ext_raw(&[encode_tlv(0xA4, &printable)], &[], true);
    assert_eq!(
        why(leaf_under(
            nc,
            &DistinguishedName::common_name("host.example")
                .with_country("US")
                .with_organization("Other"),
            &san
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );

    // Excluded C=US, O=Victim in every encoding / case the leaf's
    // UTF8String `O=Victim` used to slip past.
    let victim = DistinguishedName::common_name("host.example")
        .with_country("US")
        .with_organization("Victim");
    for (t, org) in [
        (tag::UTF8_STRING, "Victim"),
        (tag::PRINTABLE_STRING, "Victim"),
        (tag::UTF8_STRING, "VICTIM"),
        (tag::PRINTABLE_STRING, "  victim "),
        (tag::IA5_STRING, "vIcTiM"),
    ] {
        let excluded = raw_name(&[
            (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
            (oid::ORGANIZATION, t, org),
        ]);
        let nc = nc_ext_raw(&[], &[encode_tlv(0xA4, &excluded)], true);
        assert_eq!(
            why(leaf_under(nc, &victim, &san)),
            Fault::at(
                Reason::NameConstraint(NameForm::Directory),
                crate::tls::ChainIndex(0)
            ),
            "excluded O={org:?} (tag {t:#x}) must catch the leaf"
        );
    }
    // An unrelated organization is still outside the excluded subtree.
    let excluded = raw_name(&[
        (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
        (oid::ORGANIZATION, tag::PRINTABLE_STRING, "Victims"),
    ]);
    let nc = nc_ext_raw(&[], &[encode_tlv(0xA4, &excluded)], true);
    leaf_under(nc, &victim, &san).unwrap();
}

#[test]
fn nc_directory_name_unicode_preparation() {
    use crate::x509::GeneralName::Dns;
    use straumr_crypto::der::{encode_tlv, tag};
    let san = [Dns("host.example".into())];
    let org = raw_name(&[(oid::ORGANIZATION, tag::UTF8_STRING, "Café Straße")]);
    let subtree = [encode_tlv(0xa4, &org)];
    for spelling in [
        "Cafe\u{301} Straße",
        "Ca\u{ad}fé Stra\u{200d}ße",
        "ＣＡＦÉ\u{a0} STRASSE",
    ] {
        let dn = DistinguishedName::common_name("host.example").with_organization(spelling);
        leaf_under(nc_ext_raw(&subtree, &[], true), &dn, &san).unwrap();
        assert_eq!(
            why(leaf_under(nc_ext_raw(&[], &subtree, true), &dn, &san)),
            Fault::at(
                Reason::NameConstraint(NameForm::Directory),
                crate::tls::ChainIndex(0)
            ),
        );
    }
    let other = DistinguishedName::common_name("host.example").with_organization("Cafe Straße");
    leaf_under(nc_ext_raw(&[], &subtree, true), &other, &san).unwrap();
}

#[test]
fn nc_directory_name_preparation_failure_is_indeterminate() {
    use straumr_crypto::der::tag;
    let org = |s| raw_name(&[(oid::ORGANIZATION, tag::UTF8_STRING, s)]);
    // Private, lost, never to be assigned, not assigned so far, and a
    // letter that nobody sees.
    for invalid in [
        "\u{e000}",
        "\u{fffd}",
        "\u{fdd0}",
        "\u{378}",
        "Corp\u{3164}",
    ] {
        for base in [invalid, "Corp"] {
            assert!(!dn_in_subtree(&org(invalid), &org(base), false));
            assert!(!dn_in_subtree(&org(base), &org(invalid), false));
            assert!(dn_in_subtree(&org(invalid), &org(base), true));
            assert!(dn_in_subtree(&org(base), &org(invalid), true));
        }
    }
    // SPACE followed by a combining mark belongs to the value.
    assert!(!dn_in_subtree(&org("a  \u{301}"), &org("a \u{301}"), true));
}

#[test]
fn spellings_of_a_directory_value() {
    let same = |a: &str, b: &str| {
        let (a, b) = (normalize_dir_string(a), normalize_dir_string(b));
        a.is_some() && a == b
    };
    for (a, b) in [
        ("Straße", "STRASSE"),
        ("STRAẞE", "strasse"),
        ("ΟΔΟΣ", "οδος"),
        ("ΟΔΟΣ", "οδοσ"),
        // A dot of its own, and the letter that has one.
        ("İzmir", "i\u{307}zmir"),
        // Letters with capitals only once they are normalized.
        ("ﬁrma ℡", "FIRMA TEL"),
        ("\u{1d400}cme", "acme"),
        ("Å", "å"),
        // Separators of any kind, and what nobody sees.
        ("A\tB\u{2028}C\u{3000}D\u{85}E", " a b  c d e "),
        (
            "A\u{200b}\u{fe0f}\u{feff}\u{1806}\u{fffc}\u{e0020}B\u{7}",
            "ab",
        ),
        // Assigned after 2002: a letter with a capital, a currency, a pair
        // of cases in a script of its own.
        ("ȡ", "ȡ"),
        ("₿ank", "₿ANK"),
        ("\u{1e900}\u{1e901}", "\u{1e922}\u{1e923}"),
        ("株式会社\u{1f600}", "株式会社\u{1f600}"),
    ] {
        assert!(same(a, b), "{a:?} and {b:?}");
    }
    for (a, b) in [
        ("Dil", "Dıl"),
        ("DİL", "dil"),
        ("Corp", "Соrр"),
        ("Corp", "C orp"),
        ("a", "á"),
        ("₿ank", "Bank"),
    ] {
        assert!(!same(a, b), "{a:?} and {b:?}");
    }
}

/// Two names have one key if they are one name, however they are written, and
/// a value that nobody can compare is only ever itself.
#[test]
fn one_name_has_one_key() {
    use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
    let name = |country: &str, t: u8, org: &str| {
        raw_name(&[
            (oid::COUNTRY, tag::PRINTABLE_STRING, country),
            (oid::ORGANIZATION, t, org),
        ])
    };
    let corp = name("US", tag::UTF8_STRING, "Corp CA");
    for same in [
        name("US", tag::PRINTABLE_STRING, "Corp CA"),
        name("us", tag::UTF8_STRING, "CORP CA"),
        name("US", tag::IA5_STRING, " corp   ca "),
    ] {
        assert_ne!(same, corp);
        assert_eq!(name_key(&same), name_key(&corp));
    }
    for other in [
        name("US", tag::UTF8_STRING, "Corp CB"),
        name("US", tag::UTF8_STRING, "CorpCA"),
        name("SE", tag::UTF8_STRING, "Corp CA"),
        raw_name(&[(oid::ORGANIZATION, tag::UTF8_STRING, "Corp CA")]),
        // The order of the RDNs is part of a name.
        raw_name(&[
            (oid::ORGANIZATION, tag::UTF8_STRING, "Corp CA"),
            (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
        ]),
        raw_name(&[]),
    ] {
        assert_ne!(name_key(&other), name_key(&corp));
    }

    // The order within an RDN is not, and follows the encoding.
    let pair = |values: [(Oid<'_>, &str); 2]| {
        let set = values.map(|(o, v)| {
            encode_sequence(&[encode_oid(o), encode_string(tag::UTF8_STRING, v)].concat())
        });
        encode_sequence(&encode_tlv(tag::SET, &set.concat()))
    };
    let (cn, org) = ((oid::COMMON_NAME, "Corp"), (oid::ORGANIZATION, "CA"));
    assert_eq!(name_key(&pair([cn, org])), name_key(&pair([org, cn])));
    let swapped = [(oid::COMMON_NAME, "CA"), (oid::ORGANIZATION, "Corp")];
    assert_ne!(name_key(&pair([cn, org])), name_key(&pair(swapped)));

    // A type that nobody knows, whatever the size of its arcs.
    let ids = oid::of_any_size();
    for id in &ids {
        let key = |text, t| name_key(&raw_name(&[(id.as_oid(), t, text)]));
        assert_eq!(
            key("Corp CA", tag::UTF8_STRING),
            key(" corp   ca ", tag::PRINTABLE_STRING)
        );
        let keys = ids
            .each_ref()
            .map(|other| name_key(&raw_name(&[(other.as_oid(), tag::UTF8_STRING, "Corp CA")])));
        let mine = key("Corp CA", tag::UTF8_STRING);
        assert_eq!(keys.iter().filter(|key| **key == mine).count(), 1);
    }

    // A value whose tag number is 31 or more is one of these, and its neighbours are read.
    let beside = |high: [u8; 4], cn| {
        let private = encode_oid(straumr_crypto::oid!(1, 2, 3, 4));
        let odd = encode_sequence(&[&private[..], &high].concat());
        let common = [
            encode_oid(oid::COMMON_NAME),
            encode_string(tag::UTF8_STRING, cn),
        ];
        let common = encode_sequence(&common.concat());
        encode_sequence(&[odd, common].map(|atv| encode_tlv(tag::SET, &atv)).concat())
    };
    let (one, two) = ([0x9f, 0x1f, 1, 1], [0x9f, 0x1f, 1, 2]);
    assert_eq!(
        name_key(&beside(one, "Corp")),
        name_key(&beside(one, "CORP"))
    );
    assert_ne!(
        name_key(&beside(one, "Corp")),
        name_key(&beside(two, "Corp"))
    );

    let lost = |s| name("US", tag::UTF8_STRING, s);
    assert_eq!(name_key(&lost("\u{e000}")), name_key(&lost("\u{e000}")));
    assert_ne!(name_key(&lost("\u{e000}")), name_key(&lost("\u{e001}")));
    assert_ne!(name_key(&lost("\u{e000}")), name_key(&lost("")));
    assert_eq!(name_key(&[1, 2, 3]), [1, 2, 3]);
}

/// One attribute that cannot be compared stands for one other, and not for
/// two. What a CA can put into an RDN costs no search through all orders.
#[test]
fn attributes_of_an_rdn_are_paired_off() {
    let rdn = |values: &[&'static str]| -> Vec<Attribute<'static>> {
        let attribute = |v: &&'static str| {
            let (oid, value) = v.split_at(1);
            Attribute {
                oid: Oid::from_body(oid.as_bytes()).unwrap(),
                der: &[],
                value: (value != "?").then(|| NameValue::Text(value.into())),
            }
        };
        values.iter().map(attribute).collect()
    };
    for (name, base, permitted, excluded) in [
        (&["1a", "1b"][..], &["1b", "1a"][..], true, true),
        (&["1a", "2b"], &["1b", "2a"], false, false),
        (&["1a", "1a"], &["1a", "1b"], false, false),
        (&["1?", "1a"], &["1a", "1b"], false, true),
        (&["1?", "1a"], &["1a", "1?"], false, true),
        (&["1?", "1a"], &["1?", "1b"], false, true),
        (&["1?", "1a"], &["1b", "1c"], false, false),
        (&["1?", "2a"], &["1b", "2b"], false, false),
        (&["1?", "2a"], &["1b", "2a"], false, true),
        (&["1?", "2a"], &["2?", "2a"], false, false),
        (&["1a"], &["1a", "1?"], false, false),
    ] {
        let (name, base) = (rdn(name), rdn(base));
        for (a, b) in [(&name, &base), (&base, &name)] {
            assert_eq!(rdn_matches(a, b, false), permitted);
            assert_eq!(rdn_matches(a, b, true), excluded);
        }
    }
    let name = rdn(&["1a", "1a", "1a", "1a", "1a", "1a", "1a", "1b"]);
    let base = rdn(&["1a", "1a", "1a", "1a", "1a", "1a", "1a", "1c"]);
    for _ in 0..100_000 {
        assert!(!rdn_matches(&name, &base, true));
    }
}

#[test]
fn nc_directory_name_excluded_subtree() {
    use crate::x509::GeneralName::{DirectoryName, Dns};
    let blocked = DirectoryName(
        DistinguishedName::new()
            .with_country("US")
            .with_organization("Corp")
            .with_organizational_unit("Blocked")
            .to_name()
            .unwrap(),
    );
    let nc = || nc_ext(&[], core::slice::from_ref(&blocked), true);
    let san = [Dns("host.example".into())];
    let mut in_blocked = corp_dn("host.example");
    in_blocked.organizational_unit = Some("Blocked".into());
    assert_eq!(
        why(leaf_under(nc(), &in_blocked, &san)),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
    let mut in_eng = corp_dn("host.example");
    in_eng.organizational_unit = Some("Eng".into());
    leaf_under(nc(), &in_eng, &san).unwrap();
    leaf_under(nc(), &corp_dn("host.example"), &san).unwrap();
    // Excluded wins over permitted.
    let both = nc_ext(&[corp_base()], core::slice::from_ref(&blocked), true);
    assert_eq!(
        why(leaf_under(both, &in_blocked, &san)),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
}

/// directoryName SAN entries are names of the directoryName form too.
#[test]
fn nc_directory_name_applies_to_san_directory_names() {
    use crate::x509::GeneralName::{DirectoryName, Dns};
    let nc = || nc_ext(&[corp_base()], &[], true);
    let other = DirectoryName(
        DistinguishedName::common_name("alias")
            .with_country("US")
            .with_organization("Other")
            .to_name()
            .unwrap(),
    );
    let alias = DirectoryName(corp_dn("alias").to_name().unwrap());
    leaf_under(
        nc(),
        &corp_dn("host.example"),
        &[Dns("host.example".into()), alias],
    )
    .unwrap();
    assert_eq!(
        why(leaf_under(
            nc(),
            &corp_dn("host.example"),
            &[Dns("host.example".into()), other.clone()]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
    let ex = nc_ext(&[], &[corp_base()], true);
    assert_eq!(
        why(leaf_under(
            ex,
            &DistinguishedName::common_name("host.example"),
            &[
                Dns("host.example".into()),
                DirectoryName(corp_dn("alias").to_name().unwrap())
            ]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
}

/// An empty `Name` is an RDN-prefix of every name: permitted ⇒ every
/// DN is inside, excluded ⇒ every non-empty subject is refused. An
/// empty subject presents no directoryName-form name.
#[test]
fn nc_directory_name_empty_subtree_and_empty_subject() {
    use crate::x509::GeneralName::{DirectoryName, Dns};
    let san = [Dns("host.example".into())];
    let empty = || DirectoryName(DistinguishedName::new().to_name().unwrap());
    leaf_under(
        nc_ext(&[empty()], &[], true),
        &corp_dn("host.example"),
        &san,
    )
    .unwrap();
    assert_eq!(
        why(leaf_under(
            nc_ext(&[], &[empty()], true),
            &corp_dn("host.example"),
            &san
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::tls::ChainIndex(0)
        )
    );
    // Empty subject under a permitted directoryName subtree: nothing to
    // constrain (the leaf still carries a dNSName, so the nameless-leaf
    // rule is not what decides here).
    leaf_under(
        nc_ext(&[corp_base()], &[], true),
        &DistinguishedName::new(),
        &san,
    )
    .unwrap();
    leaf_under(
        nc_ext(&[], &[empty()], true),
        &DistinguishedName::new(),
        &san,
    )
    .unwrap();
}

#[test]
fn dn_in_subtree_semantics() {
    use straumr_crypto::der::tag;
    let c = (oid::COUNTRY, tag::PRINTABLE_STRING, "US");
    let o = (oid::ORGANIZATION, tag::UTF8_STRING, "Corp");
    let cn = (oid::COMMON_NAME, tag::UTF8_STRING, "x");
    let full = raw_name(&[c, o, cn]);
    for fc in [false, true] {
        assert!(super::dn_in_subtree(&full, &raw_name(&[c, o]), fc));
        assert!(super::dn_in_subtree(&full, &raw_name(&[c]), fc));
        assert!(super::dn_in_subtree(&full, &raw_name(&[c, o, cn]), fc));
        assert!(super::dn_in_subtree(&full, &raw_name(&[]), fc));
        assert!(!super::dn_in_subtree(&full, &raw_name(&[o, c]), fc));
        assert!(!super::dn_in_subtree(&full, &raw_name(&[o]), fc));
        assert!(!super::dn_in_subtree(
            &raw_name(&[c]),
            &raw_name(&[c, o]),
            fc
        ));
        assert!(!super::dn_in_subtree(&raw_name(&[]), &raw_name(&[c]), fc));
        // Normalized value comparison: string type, case, whitespace.
        let o2 = (oid::ORGANIZATION, tag::PRINTABLE_STRING, " CORP ");
        assert!(super::dn_in_subtree(&full, &raw_name(&[c, o2]), fc));
        let o3 = (oid::ORGANIZATION, tag::UTF8_STRING, "Co rp");
        assert!(!super::dn_in_subtree(&full, &raw_name(&[c, o3]), fc));
        // Same value under a different attribute type: no match.
        let ou = (oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "Corp");
        assert!(!super::dn_in_subtree(&full, &raw_name(&[c, ou]), fc));
    }
    // Not a Name on either side: no match for permitted, match for
    // excluded (fail closed both ways).
    assert!(!super::dn_in_subtree(&[0x30, 0x01], &raw_name(&[c]), false));
    assert!(!super::dn_in_subtree(&full, &[0x04, 0x00], false));
    assert!(super::dn_in_subtree(&[0x30, 0x01], &raw_name(&[c]), true));
    assert!(super::dn_in_subtree(&full, &[0x04, 0x00], true));
    // A value that does not decode as a directory string (invalid
    // UTF-8 here) under the constrained attribute type.
    let bad = {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_tlv};
        let c_rdn = encode_tlv(
            tag::SET,
            &encode_sequence(
                &[
                    encode_oid(oid::COUNTRY),
                    encode_tlv(tag::PRINTABLE_STRING, b"US"),
                ]
                .concat(),
            ),
        );
        let o_rdn = encode_tlv(
            tag::SET,
            &encode_sequence(
                &[
                    encode_oid(oid::ORGANIZATION),
                    encode_tlv(tag::UTF8_STRING, &[0xff, 0xfe]),
                ]
                .concat(),
            ),
        );
        straumr_crypto::der::encode_sequence(&[c_rdn, o_rdn].concat())
    };
    assert!(!super::dn_in_subtree(&bad, &raw_name(&[c, o]), false));
    assert!(super::dn_in_subtree(&bad, &raw_name(&[c, o]), true));
    // ...but only under the same attribute type.
    let ou = (oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "Corp");
    assert!(!super::dn_in_subtree(&bad, &raw_name(&[c, ou]), true));
}

#[test]
fn malformed_attribute_framing_fails_in_both_readers() {
    use straumr_crypto::der::{encode_sequence, encode_tlv, tag};
    for set in [vec![], encode_sequence(&[]), vec![tag::SEQUENCE, 2, 6]] {
        let name = encode_sequence(&encode_tlv(tag::SET, &set));
        assert!(crate::x509::Name::from_der(&name).is_err());
        assert!(dn_rdns(&name).is_none());
    }
}
