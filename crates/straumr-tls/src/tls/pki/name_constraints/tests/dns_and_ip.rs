use super::*;

#[test]
fn blank_cn_is_not_a_dns_name() {
    assert!(!cn_is_plausible_dns_name(" "));
    assert!(cn_is_plausible_dns_name("example.org"));
}

/// An excluded dNSName subtree must not be escapable with a
/// wildcard SAN. The classic delegation shape - `permitted = example.com`,
/// `excluded = secure.example.com` - was defeated by a leaf carrying
/// `SAN = *.example.com`: literal subtree comparison treats `*` as an
/// ordinary label, so the exclusion never matched, yet `dns_name_matches`
/// then happily authenticated `secure.example.com`.
#[test]
fn name_constraints_excluded_not_bypassed_by_wildcard_san() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns("example.com".into())]),
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            "secure.example.com".into(),
        )]),
    })
    .unwrap();
    let leaf_sans = [GeneralName::Dns("*.example.com".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    // The wildcard really does cover the excluded host - that is the point.
    assert!(dns_name_matches("*.example.com", "secure.example.com"));

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

/// The wildcard normalisation above must not over-reject: a wildcard SAN
/// whose span does not reach the excluded subtree still verifies.
#[test]
fn name_constraints_wildcard_san_outside_excluded_subtree_accepted() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns("example.com".into())]),
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            "secure.example.com".into(),
        )]),
    })
    .unwrap();
    // "*.eu.example.com" spans only hosts under ".eu.example.com", which
    // does not contain "secure.example.com".
    let leaf_sans = [GeneralName::Dns("*.eu.example.com".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();
}

/// The name-constraint side of the SAN-presence rule must track
/// `verify_hostname`: an IP-only-SAN leaf has no dNSName for a dNSName
/// constraint to govern, and its CN is inert (never consulted for
/// hostname verification), so an excluded-only dNSName constraint cannot
/// be violated by it.
#[test]
fn name_constraints_cn_ignored_when_ip_only_san_present() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(".bad.example".into())]),
    })
    .unwrap();
    let leaf_sans = [GeneralName::Ip([10, 0, 0, 1].into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "host.bad.example", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();
    // ...and the CN it carries authenticates nothing.
    assert!(
        crate::tls::pki::identity::verify_hostname(
            &leaf.sans(),
            &crate::tls::ReferenceName::parse("host.bad.example").unwrap()
        )
        .is_err()
    );
}

// ----------------------------------------------------------------------
// Name-constraints unit tests (RFC 5280 §4.2.1.10 / §6.1.4).
// ----------------------------------------------------------------------

#[test]
fn dns_in_subtree_label_alignment() {
    // base "example.com" matches exactly + any label-aligned subdomain.
    assert!(super::dns_in_subtree("example.com", &"example.com".into()));
    assert!(super::dns_in_subtree(
        "foo.example.com",
        &"example.com".into()
    ));
    assert!(super::dns_in_subtree(
        "a.b.example.com",
        &"example.com".into()
    ));
    // ...but NOT a name with the same suffix at a different label boundary.
    assert!(!super::dns_in_subtree(
        "notexample.com",
        &"example.com".into()
    ));
    // base ".example.com" matches strict subdomains only.
    assert!(super::dns_in_subtree(
        "foo.example.com",
        &".example.com".into()
    ));
    assert!(!super::dns_in_subtree(
        "example.com",
        &".example.com".into()
    ));
    // Case-insensitive.
    assert!(super::dns_in_subtree(
        "FOO.Example.Com",
        &"example.com".into()
    ));
    // A single trailing dot (the explicit-FQDN form) is normalized away on
    // both sides: it must not let a name escape a subtree.
    assert!(super::dns_in_subtree("example.com.", &"example.com".into()));
    assert!(super::dns_in_subtree(
        "foo.example.com.",
        &"example.com".into()
    ));
    assert!(super::dns_in_subtree("example.com", &"example.com.".into()));
    assert!(super::dns_in_subtree(
        "foo.example.com.",
        &".example.com".into()
    ));
    assert!(!super::dns_in_subtree(
        "notexample.com.",
        &"example.com".into()
    ));
    // RFC 5280 §4.2.1.10: an empty base is a left-extension of every DNS
    // name, so it matches everything (the CA/B "no DNS names" form).
    assert!(super::dns_in_subtree("anything.example", &"".into()));
    assert!(super::dns_in_subtree("example.com", &"".into()));
}

/// Regression: a SAN dNSName with a trailing dot used to slip past an
/// `excluded` dNSName subtree while still authenticating the same host.
#[test]
fn trailing_dot_san_cannot_escape_excluded_subtree() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            "secure.example.com".into(),
        )]),
    })
    .unwrap();
    let leaf_sans = [GeneralName::Dns("secure.example.com.".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    // The trailing-dot SAN still names the excluded host...
    assert_eq!(
        crate::tls::pki::identity::verify_hostname(
            &leaf.sans(),
            &crate::tls::ReferenceName::parse("secure.example.com.").unwrap()
        ),
        Ok(()),
        "trailing-dot reference identifier matches the trailing-dot SAN"
    );
    assert_eq!(
        crate::tls::pki::identity::verify_hostname(
            &leaf.sans(),
            &crate::tls::ReferenceName::parse("secure.example.com").unwrap()
        ),
        Ok(()),
        "and the same host without the dot"
    );
    // ...so the chain must be rejected by the excluded subtree.
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .map(|_| ())),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

/// An empty `excluded` dNSName constraint (CA/Browser Forum
/// technically-constrained sub-CA, "this CA may not issue for any DNS
/// name") parses and forbids every DNS name; an empty `permitted` one
/// allows every DNS name.
#[test]
fn empty_dns_name_constraint_matches_all_names() {
    use crate::x509::GeneralName;
    let store_and_chain = |nc: crate::x509::Extension, sans: &[GeneralName]| {
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", sans);
        let mut store = RootCertStore::new();
        store.add_der(root.to_der()).unwrap();
        let now = Time::fixture();
        Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .map(|_| ())
    };
    // Excluded "" → no DNS name may be issued.
    let excluded_all = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            alloc::string::String::new().into(),
        )]),
    })
    .unwrap();
    assert_eq!(
        why(store_and_chain(
            excluded_all,
            &[GeneralName::Dns("host.example".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
    // Permitted "" → every DNS name is inside the subtree.
    let permitted_all = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            alloc::string::String::new().into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    assert_eq!(
        store_and_chain(permitted_all, &[GeneralName::Dns("host.example".into())]),
        Ok(())
    );
}

#[test]
fn ip_in_subtree_cidr() {
    // 10.0.0.0/8 matches 10.x.y.z, not 11.x.y.z.
    use crate::x509::IpSubtree;
    let network = IpSubtree::new([10, 0, 0, 9].into(), 8).unwrap();
    assert!(network.contains([10, 1, 2, 3].into()));
    assert!(network.contains([10, 0, 0, 0].into()));
    assert!(!network.contains([11, 0, 0, 1].into()));
    let all_v6 = IpSubtree::new([0; 16].into(), 0).unwrap();
    assert!(!all_v6.contains([10, 0, 0, 1].into()));
    assert!(all_v6.contains([255; 16].into()));
    let exact = IpSubtree::new([1; 16].into(), 128).unwrap();
    assert!(exact.contains([1; 16].into()));
    assert!(!exact.contains([0; 16].into()));
    assert!(IpSubtree::new([0; 4].into(), 33).is_err());
    assert!(IpSubtree::new([1; 16].into(), 129).is_err());

    // What is behind the prefix is kept, and is no matter. This one ends inside an octet.
    let base = core::net::IpAddr::from([192, 0, 2, 0b1010_0101]);
    let network = IpSubtree::new(base, 27).unwrap();
    assert_eq!((network.address(), network.prefix_len()), (base, 27));
    for (last, within) in [
        (0b1010_0000, true),
        (0b1011_0101, true),
        (0b1011_1111, true),
        (0b1000_0101, false),
        (0b1100_0000, false),
    ] {
        assert_eq!(network.contains([192, 0, 2, last].into()), within);
    }

    let v4 = core::net::Ipv4Addr::new(10, 0, 0, 1);
    let mapped = core::net::IpAddr::from(v4.to_ipv6_mapped());
    let network = IpSubtree::new(mapped, 128).unwrap();
    assert_eq!(network.address(), mapped);
    assert!(network.contains(mapped));
    assert!(!network.contains(v4.into()));
    assert!(!IpSubtree::new(v4.into(), 0).unwrap().contains(mapped));
}

/// Builds a 2-CA chain (root → intermediate → leaf) with the intermediate
/// carrying the supplied `nameConstraints` extension. The leaf is a
/// server cert with `Certificate::issue_with_extensions` so SANs are
/// caller-controlled; `leaf_cn` is the leaf's subject commonName (the
/// CN-fallback tests put constraint-relevant names there).
fn build_chain_with_nc(
    nc_ext: crate::x509::Extension,
    leaf_cn: &str,
    leaf_sans: &[crate::x509::GeneralName],
) -> (Certificate, Certificate, Certificate) {
    use crate::x509::{
        CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let _ = GeneralName::Dns; // silence unused-import warning if no DNS SAN
    let mut rng = crate::test_util::drbg(b"nc-chain", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);

    let root_name = DistinguishedName::common_name("nc-root");
    let int_name = DistinguishedName::common_name("nc-intermediate");
    let leaf_name = DistinguishedName::common_name(leaf_cn);

    let root_exts = [
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
    ];
    let root =
        Certificate::fixture_self(&root_signer, &root_name, &validity(), 1, &root_exts).unwrap();

    let int_exts: alloc::vec::Vec<Extension> = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: Some(0) }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        nc_ext,
    ];
    let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &int_name,
            &int_pub,
            &validity(),
            2,
            &int_exts,
        )),
    )
    .unwrap();

    // An EMPTY `leaf_sans` means "no subjectAltName extension at all", not
    // "a SAN extension holding nothing": the CN fallback (here and in
    // `verify_hostname`) keys off extension PRESENCE, so emitting an empty
    // SAN would silently turn the CN-fallback tests into no-name tests.
    let mut leaf_exts = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::EndEntity),
        key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
    ];
    if !leaf_sans.is_empty() {
        let mut san = subject_alt_name(leaf_sans).unwrap();
        san.critical = leaf_name == DistinguishedName::new();
        leaf_exts.push(san);
    }
    let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &leaf_name,
            &leaf_pub,
            &validity(),
            3,
            &leaf_exts,
        )),
    )
    .unwrap();
    (root, int, leaf)
}

#[test]
fn name_constraints_permitted_dns_accepts_matching() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let leaf_sans = [GeneralName::Dns("host.good.example".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();
}

#[test]
fn name_constraints_permitted_dns_rejects_outside_subtree() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    // Leaf claims a host outside the permitted subtree.
    let leaf_sans = [GeneralName::Dns("attacker.example".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn name_constraints_excluded_dns_rejects_matching() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(".bad.example".into())]),
    })
    .unwrap();
    let leaf_sans = [GeneralName::Dns("host.bad.example".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn name_constraints_chain_rejects_san_less_leaf() {
    // CN-fallback under a permitted constraint: a leaf without SAN is
    // evaluated through its commonName ("nc-leaf"), which falls outside
    // the permitted subtree - the chain must be refused. (Before the CN
    // fallback existed, the same chain was refused by the blanket
    // SAN-less-under-permitted rule; either way it must not verify.)
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    // No SAN on the leaf - only a CN.
    let leaf_sans: [GeneralName; 0] = [];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn name_constraints_excluded_cn_fallback_rejected() {
    // The CN-fallback bypass this closes: a CA constrained by ONLY
    // excluded subtrees issues a SAN-less leaf whose CN sits inside the
    // excluded subtree. With no dNSName SAN to iterate, the old code
    // accepted the chain, and `verify_hostname` would then match the
    // host against that very CN. The CN must be evaluated against the
    // excluded dNSName subtrees as if it were a dNSName.
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(".bad.example".into())]),
    })
    .unwrap();
    let leaf_sans: [GeneralName; 0] = [];
    let (root, int, leaf) = build_chain_with_nc(nc, "host.bad.example", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn permitted_cn_does_not_authenticate_a_host() {
    // Passing path constraints does not authenticate a DNS name.
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let leaf_sans: [GeneralName; 0] = [];
    let (root, int, leaf) = build_chain_with_nc(nc, "host.good.example", &leaf_sans);
    assert!(
        crate::tls::pki::identity::verify_hostname(
            &leaf.sans(),
            &crate::tls::ReferenceName::parse("host.good.example").unwrap()
        )
        .is_err()
    );

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();
}

#[test]
fn name_constraints_cn_ignored_when_dns_san_present() {
    // Certs WITH dNSName SANs keep the current behavior: the CN is not
    // consulted (mirroring `verify_hostname`, which never falls back to
    // CN when a dNSName SAN exists). An excluded-subtree CN next to an
    // unconstrained SAN must not fail the chain.
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(".bad.example".into())]),
    })
    .unwrap();
    let leaf_sans = [GeneralName::Dns("host.good.example".into())];
    let (root, int, leaf) = build_chain_with_nc(nc, "host.bad.example", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();
}

#[test]
fn name_constraints_ip_shaped_cn_not_dns_evaluated() {
    // An IP-shaped CN is kept out of the dNSName evaluation (and is
    // inert for hostname verification: `verify_hostname` never consults
    // the CN for IP-literal hosts and `dns_name_matches` refuses
    // IP-shaped patterns). Under an excluded-only dNSName constraint the
    // SAN-less leaf therefore presents no evaluable name, which cannot
    // violate an exclusion - the chain verifies.
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(".bad.example".into())]),
    })
    .unwrap();
    let leaf_sans: [GeneralName; 0] = [];
    let (root, int, leaf) = build_chain_with_nc(nc, "10.0.0.1", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();
}

#[test]
fn name_constraints_critical_rfc822_subtree_is_evaluated() {
    // A critical nameConstraints carrying an rfc822Name subtree is
    // evaluated like any other form: a leaf with only a dNSName SAN
    // presents no rfc822Name-form name, so it is unrestricted and the
    // chain validates (it used to be refused as an unevaluable critical
    // extension); a leaf with an out-of-range rfc822Name is refused.
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Email(
            "admin@example.com".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let leaf_sans = [GeneralName::Dns("leaf.example".into())];
    let (root, int, leaf) = build_chain_with_nc(nc.clone(), "nc-leaf", &leaf_sans);

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
    .unwrap();

    let leaf_sans = [
        GeneralName::Dns("leaf.example".into()),
        GeneralName::Email("other@example.com".into()),
    ];
    let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
}
