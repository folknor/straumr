use super::*;

// ---- rfc822Name ------------------------------------------------------

#[test]
fn nc_rfc822_host_form_matches_exact_host_only() {
    use crate::x509::GeneralName::{Dns, Email};
    let nc = || nc_ext(&[Email("example.com".into())], &[], true);
    let cn = DistinguishedName::common_name("mail");
    leaf_under(nc(), &cn, &[Email("alice@example.com".into())]).unwrap();
    // Domain part is case-insensitive.
    leaf_under(nc(), &cn, &[Email("alice@EXAMPLE.COM".into())]).unwrap();
    // A host-form constraint names one host: no subdomains.
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Email("alice@sub.example.com".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Email("alice@example.org".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // One mailbox out of range poisons the certificate.
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[
                Email("alice@example.com".into()),
                Email("alice@example.org".into())
            ]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // A name without a domain part matches no subtree.
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Email("alice".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // Other name forms in the same SAN are unaffected by an rfc822Name
    // permitted subtree.
    leaf_under(
        nc(),
        &cn,
        &[
            Email("alice@example.com".into()),
            Dns("anything.example.org".into()),
        ],
    )
    .unwrap();
}

#[test]
fn nc_rfc822_leading_dot_form_matches_subdomains_not_apex() {
    use crate::x509::GeneralName::Email;
    let nc = || nc_ext(&[Email(".example.com".into())], &[], true);
    let cn = DistinguishedName::common_name("mail");
    leaf_under(nc(), &cn, &[Email("alice@sub.example.com".into())]).unwrap();
    leaf_under(nc(), &cn, &[Email("alice@a.b.example.com".into())]).unwrap();
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Email("alice@example.com".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // Label boundary: "notexample.com" is not in ".example.com".
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Email("alice@notexample.com".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn nc_rfc822_mailbox_form_is_exact() {
    use crate::x509::GeneralName::Email;
    let nc = || nc_ext(&[Email("alice@example.com".into())], &[], true);
    let cn = DistinguishedName::common_name("mail");
    leaf_under(nc(), &cn, &[Email("alice@example.com".into())]).unwrap();
    leaf_under(nc(), &cn, &[Email("alice@Example.COM".into())]).unwrap();
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Email("bob@example.com".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // The local part is compared verbatim (RFC 5321 §2.4).
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Email("Alice@example.com".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn nc_rfc822_excluded_subtree() {
    use crate::x509::GeneralName::Email;
    let nc = || nc_ext(&[], &[Email(".blocked.example".into())], true);
    let cn = DistinguishedName::common_name("mail");
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Email("x@mail.blocked.example".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // The apex is outside a leading-dot exclusion...
    leaf_under(nc(), &cn, &[Email("x@blocked.example".into())]).unwrap();
    // ...and so is any other domain.
    leaf_under(nc(), &cn, &[Email("x@ok.example".into())]).unwrap();
    // Excluded wins over permitted.
    let both = nc_ext(
        &[Email(".example".into())],
        &[Email(".blocked.example".into())],
        true,
    );
    assert_eq!(
        why(leaf_under(
            both,
            &cn,
            &[Email("x@mail.blocked.example".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
}

/// RFC 5280 §4.2.1.10: with no rfc822Name SAN, the constraint applies to
/// the subject's `emailAddress` attribute(s); with one, the subject
/// attribute is not consulted.
#[test]
fn nc_rfc822_falls_back_to_subject_email_address() {
    use crate::x509::GeneralName::{Dns, Email};
    let nc = || nc_ext(&[Email("example.com".into())], &[], true);
    let mut inside = DistinguishedName::common_name("host.example.org");
    inside.email_address = Some("alice@example.com".into());
    let mut outside = DistinguishedName::common_name("host.example.org");
    outside.email_address = Some("alice@example.org".into());
    let dns_only = [Dns("host.example.org".into())];
    leaf_under(nc(), &inside, &dns_only).unwrap();
    assert_eq!(
        why(leaf_under(nc(), &outside, &dns_only)),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // An rfc822Name SAN takes over: the out-of-range subject attribute
    // is then ignored...
    leaf_under(nc(), &outside, &[Email("bob@example.com".into())]).unwrap();
    // ...and an in-range subject attribute does not rescue an
    // out-of-range SAN.
    assert_eq!(
        why(leaf_under(
            nc(),
            &inside,
            &[Email("bob@example.org".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    // A subject without emailAddress presents no rfc822Name-form name:
    // unconstrained.
    leaf_under(
        nc(),
        &DistinguishedName::common_name("host.example.org"),
        &dns_only,
    )
    .unwrap();
    // Excluded direction, via the subject attribute.
    let ex = nc_ext(&[], &[Email("example.org".into())], true);
    assert_eq!(
        why(leaf_under(ex, &outside, &dns_only)),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
}

// ---- uniformResourceIdentifier ----------------------------------------

#[test]
fn nc_uri_host_form_matches_host_component() {
    use crate::x509::GeneralName::Uri;
    let nc = || nc_ext(&[Uri("example.com".into())], &[], true);
    let cn = DistinguishedName::common_name("svc");
    leaf_under(nc(), &cn, &[Uri("https://example.com/path?q=1#f".into())]).unwrap();
    leaf_under(
        nc(),
        &cn,
        &[Uri("https://user:pw@example.com:8443/x".into())],
    )
    .unwrap();
    leaf_under(nc(), &cn, &[Uri("HTTPS://EXAMPLE.COM".into())]).unwrap();
    leaf_under(nc(), &cn, &[Uri("ldap://example.com".into())]).unwrap();
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Uri("https://sub.example.com/".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Uri("https://example.org/".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
    // Userinfo cannot smuggle the host: the host here is example.org.
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Uri("https://example.com@example.org/".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn nc_uri_leading_dot_form_matches_subdomains_not_apex() {
    use crate::x509::GeneralName::Uri;
    let nc = || nc_ext(&[Uri(".example.com".into())], &[], true);
    let cn = DistinguishedName::common_name("svc");
    leaf_under(nc(), &cn, &[Uri("https://a.example.com/".into())]).unwrap();
    leaf_under(nc(), &cn, &[Uri("https://a.b.example.com/".into())]).unwrap();
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Uri("https://example.com/".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Uri("https://notexample.com/".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
}

/// RFC 5280 §4.2.1.10: under a URI constraint, permitted or excluded, a URI
/// whose host is an IP address, or which has no host at all, MUST be
/// refused. So is one whose host is spelled in a way that the comparison
/// cannot see through. Without a URI constraint nothing is asked of it.
#[test]
fn nc_uri_without_host_name_is_refused_under_any_uri_constraint() {
    use crate::x509::GeneralName::{Dns, Uri};
    let cn = DistinguishedName::common_name("svc");
    for uri in [
        "https://10.0.0.1/",
        "https://[2001:db8::1]:443/",
        "mailto:alice@example.com",
        "urn:example:foo",
        "https:///nohost",
        "//example.com/no-scheme",
        "https:example.com/",
        "https:/example.com/",
        "https:\\\\example.com/",
        "https://example%2ecom/",
        "https://example.com../",
        "https://other.example\\x/",
    ] {
        let pm = nc_ext(&[Uri("example.com".into())], &[], true);
        assert_eq!(
            why(leaf_under(pm, &cn, &[Uri(uri.into())])),
            Fault::at(
                Reason::NameConstraint(NameForm::Uri),
                crate::tls::ChainIndex(0)
            ),
            "permitted: {uri}"
        );
        let ex = nc_ext(&[], &[Uri("example.com".into())], true);
        assert_eq!(
            why(leaf_under(ex, &cn, &[Uri(uri.into())])),
            Fault::at(
                Reason::NameConstraint(NameForm::Uri),
                crate::tls::ChainIndex(0)
            ),
            "excluded: {uri}"
        );
        let other = nc_ext(&[], &[Dns("example.com".into())], true);
        leaf_under(other, &cn, &[Uri(uri.into())])
            .unwrap_or_else(|e| panic!("unconstrained: {uri}: {e:?}"));
    }
    // A single label, and one that no host on the Internet has.
    for uri in ["spiffe://prod/ns/a", "spiffe://trust_domain.example/a"] {
        let ex = nc_ext(&[], &[Uri("example.com".into())], true);
        leaf_under(ex, &cn, &[Uri(uri.into())]).unwrap();
    }
}

/// Regression: the host of an `emailAddress` in the subject was checked in
/// its ASCII form and compared as it was, so other characters for the same
/// host escaped an excluded subtree.
#[test]
fn nc_non_ascii_mail_host_cannot_escape_excluded_subtree() {
    use crate::x509::GeneralName::{Dns, Email};
    use crate::x509::{CertSigner, cert::build_tbs_raw};
    use straumr_crypto::der::{encode_bit_string, encode_sequence, tag::UTF8_STRING};
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    // The key of the intermediate, the second that `build_nc_chain` draws.
    let mut rng = crate::test_util::drbg(b"nc-forms", b"n");
    let mut draw = || EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let (_, int_key) = (draw(), draw());
    let signer = CertSigner::Ecdsa(&int_key);
    let int_name = DistinguishedName::common_name("nc-forms-int");
    // The attribute is an IA5String, and in one of those such a host is
    // malformed. In a string that has the characters it can be read.
    let under = |nc, email: &str| {
        let (root, int, leaf) = build_nc_chain(
            None,
            Some(nc),
            &int_name,
            &[],
            &DistinguishedName::common_name("leaf"),
            &[Dns("host.example".into())],
            &[],
        );
        let subject = raw_name(&[
            (oid::COMMON_NAME, UTF8_STRING, "leaf"),
            (oid::EMAIL_ADDRESS, UTF8_STRING, email),
        ]);
        let algorithm = signer.algorithm_identifier();
        let tbs = build_tbs_raw(
            3,
            &int_name.to_der(),
            &subject,
            &validity(),
            leaf.spki_der().unwrap().as_bytes(),
            &algorithm,
            &leaf.extensions().unwrap(),
        )
        .unwrap();
        let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
        let leaf = encode_sequence(&[tbs, algorithm, signature].concat());
        verify_nc_chain(&root, &int, &Certificate::from_der(leaf).unwrap())
    };
    let nc = |excluded: &str| nc_ext(&[], &[Email(excluded.into())], true);
    under(nc("victim.example"), "a@other.example").unwrap();
    for (excluded, host) in [
        ("victim.example", "\u{ff56}ictim.example"),
        ("xn--bcher-kva.example", "b\u{fc}cher.example"),
        ("a_b.example", "a\u{ff3f}b.example"),
    ] {
        assert_eq!(
            crate::ident::ReferenceName::parse(host),
            crate::ident::ReferenceName::parse(excluded),
            "{host}"
        );
        assert_eq!(
            why(under(nc(excluded), &alloc::format!("a@{host}"))),
            Fault::at(
                Reason::NameConstraint(NameForm::Email),
                crate::tls::ChainIndex(0)
            ),
            "{host}"
        );
    }
}

#[test]
fn nc_uri_excluded_subtree() {
    use crate::x509::GeneralName::Uri;
    let nc = || nc_ext(&[], &[Uri(".blocked.example".into())], true);
    let cn = DistinguishedName::common_name("svc");
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Uri("https://x.blocked.example/".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
    leaf_under(nc(), &cn, &[Uri("https://blocked.example/".into())]).unwrap();
    leaf_under(nc(), &cn, &[Uri("https://ok.example/".into())]).unwrap();
}

// ---- matcher unit tests ---------------------------------------------------------

#[test]
fn host_in_subtree_semantics() {
    assert!(super::host_in_subtree("example.com", &"example.com".into()));
    assert!(super::host_in_subtree("EXAMPLE.com", &"example.COM".into()));
    assert!(!super::host_in_subtree(
        "a.example.com",
        &"example.com".into()
    ));
    assert!(!super::host_in_subtree(
        "example.com",
        &".example.com".into()
    ));
    assert!(super::host_in_subtree(
        "a.example.com",
        &".example.com".into()
    ));
    assert!(super::host_in_subtree(
        "a.b.example.com",
        &".example.com".into()
    ));
    assert!(!super::host_in_subtree(
        "notexample.com",
        &".example.com".into()
    ));
    assert!(!super::host_in_subtree("", &".example.com".into()));
    assert!(!super::host_in_subtree("example.com", &"".into()));
    // A single trailing dot on either side is the same host.
    assert!(super::host_in_subtree(
        "example.com.",
        &"example.com".into()
    ));
    assert!(super::host_in_subtree(
        "example.com",
        &"example.com.".into()
    ));
    assert!(super::host_in_subtree(
        "a.example.com.",
        &".example.com".into()
    ));
    assert!(!super::host_in_subtree(
        "example.com.",
        &".example.com".into()
    ));
}

#[test]
fn email_in_subtree_semantics() {
    let matches_mail = |s: &str, base: &crate::x509::EmailSubtree| {
        s.rsplit_once('@')
            .is_some_and(|parts| super::email_in_subtree(parts, base))
    };
    assert!(matches_mail("a@example.com", &"example.com".into()));
    assert!(matches_mail("a@x.example.com", &".example.com".into()));
    assert!(matches_mail("a@example.com", &"a@EXAMPLE.com".into()));
    assert!(!matches_mail("A@example.com", &"a@example.com".into()));
    assert!(!matches_mail("b@example.com", &"a@example.com".into()));
    assert!(!matches_mail("a", &"example.com".into()));
    assert!(!matches_mail("a", &"a@example.com".into()));
    // The domain part is what follows the LAST '@'.
    assert!(matches_mail("\"a@b\"@example.com", &"example.com".into()));
    assert!(!matches_mail("a@b@evil.example", &"b".into()));
    // A trailing dot on the domain part does not escape a subtree; the
    // local part stays case-sensitive.
    assert!(matches_mail("a@victim.example.", &"victim.example".into()));
    assert!(matches_mail(
        "a@x.victim.example.",
        &".victim.example".into()
    ));
    assert!(matches_mail(
        "a@Victim.Example.",
        &"a@victim.example".into()
    ));
    assert!(matches_mail(
        "a@victim.example",
        &"a@victim.example.".into()
    ));
    assert!(!matches_mail(
        "A@victim.example.",
        &"a@victim.example".into()
    ));
    assert!(super::uri_in_subtree(
        &super::uri_names_host("https://victim.example./x").unwrap(),
        &"victim.example".into()
    ));
    assert!(super::uri_in_subtree(
        &super::uri_names_host("https://a.victim.example.:443/").unwrap(),
        &".victim.example".into()
    ));
}

/// Regression: an rfc822Name / URI whose host carries a trailing dot
/// used to slip past an excluded host subtree.
#[test]
fn nc_trailing_dot_email_and_uri_cannot_escape_excluded_subtree() {
    use crate::x509::GeneralName::{Email, Uri};
    let cn = DistinguishedName::common_name("mail");
    let nc = || nc_ext(&[], &[Email("victim.example".into())], true);
    assert_eq!(
        why(leaf_under(nc(), &cn, &[Email("a@victim.example.".into())])),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::tls::ChainIndex(0)
        )
    );
    leaf_under(nc(), &cn, &[Email("a@other.example.".into())]).unwrap();
    let nc = || nc_ext(&[], &[Uri("victim.example".into())], true);
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[Uri("https://victim.example./".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Uri),
            crate::tls::ChainIndex(0)
        )
    );
    leaf_under(nc(), &cn, &[Uri("https://other.example./".into())]).unwrap();
}

#[test]
fn uri_host_extraction() {
    assert_eq!(
        super::uri_host("https://example.com/p", true),
        Some("example.com")
    );
    assert_eq!(
        super::uri_host("https://example.com", true),
        Some("example.com")
    );
    assert_eq!(
        super::uri_host("https://example.com?x", true),
        Some("example.com")
    );
    assert_eq!(
        super::uri_host("https://example.com#x", true),
        Some("example.com")
    );
    assert_eq!(
        super::uri_host("https://u:p@example.com:8443/", true),
        Some("example.com")
    );
    assert_eq!(
        super::uri_host("ldap://Example.COM:389/dc=x", true),
        Some("Example.COM")
    );
    assert_eq!(super::uri_host("https://10.0.0.1/", true), None);
    assert_eq!(super::uri_host("https://[::1]/", true), None);
    assert_eq!(super::uri_host("https://[::1]:8443/", true), None);
    assert_eq!(super::uri_host("mailto:a@example.com", true), None);
    assert_eq!(super::uri_host("urn:isbn:123", true), None);
    assert_eq!(super::uri_host("https:///path", true), None);
    assert_eq!(super::uri_host("//example.com/", true), None);
    assert_eq!(super::uri_host("example.com", true), None);
    assert_eq!(super::uri_host("1http://example.com/", true), None);
    assert_eq!(
        super::uri_host("https://example.com@evil.example/", true),
        Some("evil.example")
    );
    // A backslash ends the authority under WHATWG, not under RFC 3986.
    let ambiguous = "https://evil.example\\@victim.example/";
    assert_eq!(super::uri_host(ambiguous, true), Some("evil.example"));
    assert_eq!(super::uri_host(ambiguous, false), Some("victim.example"));
}

/// Regression: `https://evil.example\@victim.example/` was read with
/// host `victim.example` only, while WHATWG clients connect to
/// `evil.example`. Both readings are now evaluated, failing closed: an
/// excluded subtree for either host is hit, and a permitted subtree must
/// cover both.
#[test]
fn nc_uri_backslash_authority_fails_closed() {
    use crate::x509::GeneralName::Uri;
    let cn = DistinguishedName::common_name("uri");
    let ambiguous = || [Uri("https://evil.example\\@victim.example/".into())];
    for excluded in ["evil.example", "victim.example"] {
        let nc = nc_ext(&[], &[Uri(excluded.into())], true);
        assert_eq!(
            why(leaf_under(nc, &cn, &ambiguous())),
            Fault::at(
                Reason::NameConstraint(NameForm::Uri),
                crate::tls::ChainIndex(0)
            ),
            "excluded {excluded}"
        );
    }
    for permitted in ["evil.example", "victim.example"] {
        let nc = nc_ext(&[Uri(permitted.into())], &[], true);
        assert_eq!(
            why(leaf_under(nc, &cn, &ambiguous())),
            Fault::at(
                Reason::NameConstraint(NameForm::Uri),
                crate::tls::ChainIndex(0)
            ),
            "permitted {permitted}"
        );
    }
    let nc = nc_ext(&[Uri(".example".into())], &[], true);
    leaf_under(nc, &cn, &ambiguous()).unwrap();
}
