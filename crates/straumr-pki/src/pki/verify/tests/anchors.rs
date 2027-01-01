use super::*;

/// A trust anchor reached BELOW the top of the presented chain must
/// terminate verification; certificates the peer supplied above it are
/// discarded. This is the real-world `example.com` shape: the chain ends
/// with a cross-signed root whose own issuer is some CA we don't carry,
/// while an earlier "transit"/intermediate cert is issued by a root we DO
/// trust. Regression for only ever anchoring `certs.last()`.
#[test]
fn anchors_at_first_trusted_ca_ignoring_cross_signed_tail() {
    let root_key = rsa_test_key_a(); // the root we trust
    let other_key = rsa_test_key_b(); // an unrelated CA we do NOT trust
    let root_name = DistinguishedName::common_name("SSL.com TLS ECC Root CA 2022");
    let transit_name = DistinguishedName::common_name("SSL.com TLS Transit ECC CA R2");
    let leaf_name = DistinguishedName::common_name("example.com");
    let other_ca_name = DistinguishedName::common_name("AAA Certificate Services");

    // The transit CA is issued by the trusted root.
    let transit = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&root_key),
        &root_name,
        crate::issue::Profile::new(
            &transit_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((other_key.public_key()).clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();
    // The leaf is issued by the transit CA (signed with other_key, whose
    // public half is the transit CA's subject key).
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&other_key),
        &transit_name,
        crate::issue::Profile::new(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((other_key.public_key()).clone()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    // A cross-signed copy of the root: subject = root_name, but ISSUED BY a
    // different CA ("AAA Certificate Services") that is not in our store.
    // Its own signature therefore cannot anchor.
    let cross_root = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&other_key),
        &other_ca_name,
        crate::issue::Profile::new(
            &root_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((root_key.public_key()).clone()),
            &validity(),
            4,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();

    // Trust only the SSL.com root.
    let real_root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&root_key),
        &root_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let mut store = RootCertStore::new();
    store.add_der(real_root.to_der()).unwrap();

    let now = Time::fixture();
    // Full presented chain, ending in the un-anchorable cross-signed root.
    let chain = alloc::vec![
        leaf.to_der().to_vec(),
        transit.to_der().to_vec(),
        cross_root.to_der().to_vec(),
    ];
    // Anchors at `transit` (issued by the trusted root); cross_root is
    // discarded. Before the fix this was refused because only
    // cross_root's issuer ("AAA Certificate Services") was tried.
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
}

/// A peer that appends an EXPIRED copy of the root above the trust anchor
/// (cf. the 2021 "DST Root CA X3" cross-sign of ISRG Root X1) must still
/// validate: certificates above the anchor are not part of the path and are
/// never validity-checked. Regression for validity being enforced over the
/// whole supplied chain instead of the validated path.
#[test]
fn ignores_expired_root_supplied_above_anchor() {
    let root_key = rsa_test_key_a();
    let int_key = rsa_test_key_b();
    let root_name = DistinguishedName::common_name("Root");
    let int_name = DistinguishedName::common_name("Intermediate");
    let leaf_name = DistinguishedName::common_name("leaf.example");

    let intermediate = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&root_key),
        &root_name,
        crate::issue::Profile::new(
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((int_key.public_key()).clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&int_key),
        &int_name,
        crate::issue::Profile::new(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((int_key.public_key()).clone()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    // An expired self-signed root with the same name + key as the anchor.
    let expired_root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&root_key),
        &root_name,
        &Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        )
        .unwrap(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();

    // Trust the (valid) root; the chain carries the expired copy above the
    // anchor link.
    let valid_root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&root_key),
        &root_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let mut store = RootCertStore::new();
    store.add_der(valid_root.to_der()).unwrap();

    let now = Time::fixture();
    let chain = alloc::vec![
        leaf.to_der().to_vec(),
        intermediate.to_der().to_vec(),
        expired_root.to_der().to_vec(),
    ];
    // Without the anchor the unusable copy is what there is to report.
    for (store, expected) in [
        (store, Ok(())),
        (
            RootCertStore::new(),
            Err(Fault::at(
                Reason::RejectedIssuerCandidate(Reason::Expired.into()),
                crate::ChainIndex(2),
            )),
        ),
    ] {
        let verdict = Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .map(|_| ());
        assert_eq!(verdict, expected);
    }
}

/// A trust anchor that appears only as an *intermediate* in the store (we
/// trust the intermediate directly, not the root) terminates the path at
/// that intermediate.
#[test]
fn anchors_at_trusted_intermediate() {
    let root_key = rsa_test_key_a();
    let int_key = rsa_test_key_b();
    let root_name = DistinguishedName::common_name("Root");
    let int_name = DistinguishedName::common_name("Intermediate");
    let leaf_name = DistinguishedName::common_name("leaf.example");

    let intermediate = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&root_key),
        &root_name,
        crate::issue::Profile::new(
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((int_key.public_key()).clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&int_key),
        &int_name,
        crate::issue::Profile::new(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((int_key.public_key()).clone()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    // Trust ONLY the intermediate.
    let mut store = RootCertStore::new();
    store.add_der(intermediate.to_der()).unwrap();

    let now = Time::fixture();
    // chain = [leaf, intermediate]: anchors at the intermediate.
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), intermediate.to_der().to_vec()])
    .unwrap();
    // chain = [leaf] alone: leaf's issuer (the trusted intermediate) anchors.
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec()])
    .unwrap();
}

/// RFC 5937 trust-anchor constraints: a root that declares
/// `pathLenConstraint` / `extKeyUsage` on itself has them honoured, while
/// a root declaring neither is unconstrained exactly as before.
#[test]
fn anchor_self_constraints_are_honoured() {
    use crate::x509::{
        CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    // `root_exts` varies per case; everything below the root is fixed:
    // root -> intermediate -> leaf, plus a leaf issued directly by the root.
    let build = |root_exts: &[Extension]| {
        let mut rng = straumr_test_crypto::drbg(b"anchor-constraints", b"n");
        let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);
        let root_name = DistinguishedName::common_name("anchor-root");
        let int_name = DistinguishedName::common_name("anchor-intermediate");
        let root =
            Certificate::fixture_self(&root_signer, &root_name, &validity(), 1, root_exts).unwrap();
        let int = Certificate::fixture(
            &root_signer,
            &root_name,
            Ok(crate::issue::Profile::from_extensions(
                &int_name,
                &straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key()),
                &validity(),
                2,
                &[
                    basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                    key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                ],
            )),
        )
        .unwrap();
        let leaf_exts = [
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            subject_alt_name(&[GeneralName::Dns("leaf.example".into())]).unwrap(),
        ];
        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let deep = Certificate::fixture(
            &int_signer,
            &int_name,
            Ok(crate::issue::Profile::from_extensions(
                &DistinguishedName::common_name("leaf.example"),
                &leaf_pub,
                &validity(),
                3,
                &leaf_exts,
            )),
        )
        .unwrap();
        let direct = Certificate::fixture(
            &root_signer,
            &root_name,
            Ok(crate::issue::Profile::from_extensions(
                &DistinguishedName::common_name("leaf.example"),
                &leaf_pub,
                &validity(),
                4,
                &leaf_exts,
            )),
        )
        .unwrap();
        (root, int, deep, direct)
    };
    let check = |root: &Certificate, chain: alloc::vec::Vec<alloc::vec::Vec<u8>>| {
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
        .verify(&chain)
        .map(|_| ())
    };

    let ku = key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap();
    // Baseline: no pathLen, no EKU on the root → both chains validate.
    let (root, int, deep, direct) = build(&[
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        ku.clone(),
    ]);
    assert_eq!(
        check(
            &root,
            alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
        ),
        Ok(())
    );
    assert_eq!(check(&root, alloc::vec![direct.to_der().to_vec()]), Ok(()));

    // pathlen:0 on the root → no intermediate may sit below it.
    let (root, int, deep, direct) = build(&[
        basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: Some(crate::x509::CertificateCount(0)),
        }),
        ku.clone(),
    ]);
    assert_eq!(
        why(check(
            &root,
            alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
        )),
        Fault::at(Reason::PathLen, crate::ChainIndex(1))
    );
    assert_eq!(check(&root, alloc::vec![direct.to_der().to_vec()]), Ok(()));

    // pathlen:1 leaves room for exactly that one intermediate.
    let (root, int, deep, _direct) = build(&[
        basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: Some(crate::x509::CertificateCount(1)),
        }),
        ku.clone(),
    ]);
    assert_eq!(
        check(
            &root,
            alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
        ),
        Ok(())
    );

    // An EKU-scoped root must permit the purpose being validated for.
    let (root, int, deep, _direct) = build(&[
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        ku.clone(),
        extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap(),
    ]);
    assert_eq!(
        why(check(
            &root,
            alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
        )),
        Fault::from(Reason::Purpose),
        "clientAuth-only root must not anchor a serverAuth chain"
    );
    let (root, int, deep, _direct) = build(&[
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        ku,
        extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
    ]);
    assert_eq!(
        check(
            &root,
            alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
        ),
        Ok(())
    );
}

/// Regression: a `CA:FALSE` (or `keyUsage`-without-`keyCertSign`)
/// certificate added to the store as a trust anchor - the pinning
/// pattern - must anchor *itself* and nothing else. Before the store
/// retained the anchor's `basicConstraints.cA` / `keyUsage`, the pinned
/// key could sign a certificate for any other name and it validated.
#[test]
fn non_ca_anchor_cannot_issue_other_certificates() {
    use crate::x509::{
        CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = straumr_test_crypto::drbg(b"non-ca-anchor", b"n");
    let pinned_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let other_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let pinned_signer = CertSigner::Ecdsa(&pinned_key);
    let pinned_name = DistinguishedName::common_name("pinned.example");
    let pinned_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(pinned_key.public_key());
    let other_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(other_key.public_key());
    let leaf_exts = |host: &str| {
        [
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            subject_alt_name(&[GeneralName::Dns(host.into())]).unwrap(),
        ]
    };
    let now = Time::fixture();
    let check = |anchor: &Certificate, chain: alloc::vec::Vec<alloc::vec::Vec<u8>>| {
        let mut store = RootCertStore::new();
        store.add_der(anchor.to_der()).unwrap();
        Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .map(|_| ())
    };
    // Certificates the pinned key signs for someone else: a different
    // name with a different key (the attack), the pinned name re-keyed,
    // and a CA:TRUE "intermediate" that then issues a leaf.
    let issue = |subject: &str, key: &straumr_crypto::keys::AnyPublicKey, exts: &[Extension]| {
        Certificate::fixture(
            &pinned_signer,
            &pinned_name,
            Ok(crate::issue::Profile::from_extensions(
                &DistinguishedName::common_name(subject),
                key,
                &validity(),
                7,
                exts,
            )),
        )
        .unwrap()
    };
    let victim = issue("victim.example", &other_pub, &leaf_exts("victim.example"));
    let rekeyed = issue("pinned.example", &other_pub, &leaf_exts("pinned.example"));
    let sub_ca = issue(
        "sub-ca",
        &other_pub,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    );
    let deep = Certificate::fixture(
        &CertSigner::Ecdsa(&other_key),
        &DistinguishedName::common_name("sub-ca"),
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("deep.example"),
            &pinned_pub,
            &validity(),
            8,
            &leaf_exts("deep.example"),
        )),
    )
    .unwrap();
    // A new serial changes the certificate and invalidates the pin.
    let renewed = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        9,
        &leaf_exts("pinned.example"),
    )
    .unwrap();

    // Case 1: CA:FALSE + digitalSignature - the pinned end-entity cert.
    let pinned = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        1,
        &leaf_exts("pinned.example"),
    )
    .unwrap();
    assert_eq!(
        check(&pinned, alloc::vec![pinned.to_der().to_vec()]),
        Ok(())
    );
    assert_eq!(
        why(check(&pinned, alloc::vec![renewed.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired)
    );
    assert_eq!(
        why(check(&pinned, alloc::vec![victim.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired),
        "a CA:FALSE anchor must not vouch for another name"
    );
    // Supplying the anchor's own certificate below the leaf changes
    // nothing: the path closes at the leaf.
    assert_eq!(
        why(check(
            &pinned,
            alloc::vec![victim.to_der().to_vec(), pinned.to_der().to_vec()]
        )),
        Fault::at(
            Reason::RejectedIssuerCandidate(Reason::NotCa.into()),
            crate::ChainIndex(1)
        )
    );
    assert_eq!(
        why(check(&pinned, alloc::vec![rekeyed.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired),
        "a CA:FALSE anchor must not vouch for another key under its own name"
    );
    assert_eq!(
        why(check(
            &pinned,
            alloc::vec![deep.to_der().to_vec(), sub_ca.to_der().to_vec()]
        )),
        Fault::from(Reason::ExactAnchorRequired),
        "a CA:FALSE anchor must not issue an intermediate"
    );
    // The pinned key re-minting itself (same subject, same key) with a
    // different SAN - e.g. another pinned service's host name - is not
    // the pin.
    let san_swap = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        10,
        &leaf_exts("other-pinned.example"),
    )
    .unwrap();
    assert_eq!(
        why(check(&pinned, alloc::vec![san_swap.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired),
        "a re-minted pin must not carry a SAN the anchor lacks"
    );
    // Adding a SAN on top of the pinned one is equally refused.
    let san_extra = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        11,
        &[
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            subject_alt_name(&[
                GeneralName::Dns("pinned.example".into()),
                GeneralName::Dns("victim.example".into()),
            ])
            .unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        why(check(&pinned, alloc::vec![san_extra.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired)
    );
    // Widening the EKU beyond the anchor's is refused.
    let eku_wide = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        12,
        &[
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH]).unwrap(),
            subject_alt_name(&[GeneralName::Dns("pinned.example".into())]).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        why(check(&pinned, alloc::vec![eku_wide.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired),
        "a re-minted pin must not widen the anchor's EKU"
    );
    // Renewing the same identity still requires installing the new pin.
    let renewed_later = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &Validity::new(
            Time::utc(2025, 6, 1, 0, 0, 0),
            Time::utc(2060, 1, 1, 0, 0, 0),
        )
        .unwrap(),
        15,
        &leaf_exts("pinned.example"),
    )
    .unwrap();
    assert_eq!(
        why(check(&pinned, alloc::vec![renewed_later.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired)
    );
    // A SAN-less anchor also rejects re-issues.
    let pinned_nosan = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        13,
        &[
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        ],
    )
    .unwrap();
    let renewed_nosan = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        14,
        &[
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        why(check(
            &pinned_nosan,
            alloc::vec![renewed_nosan.to_der().to_vec()]
        )),
        Fault::from(Reason::ExactAnchorRequired)
    );
    assert_eq!(
        why(check(&pinned_nosan, alloc::vec![renewed.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired),
        "a SAN-less pin must not be re-minted with a SAN"
    );
    // The reverse: a SAN-bearing pin whose commonName is a *different*
    // host than its SAN. The pin authenticates `pinned.example` only
    // (the CN is ignored when a SAN extension is present). A re-mint by
    // the same key that drops the SAN extension would be matched by its
    // CN and so authenticate `other.example`; it must be refused.
    let cn_other = DistinguishedName::common_name("other.example");
    let pinned_cn_other = Certificate::fixture_self(
        &pinned_signer,
        &cn_other,
        &validity(),
        16,
        &leaf_exts("pinned.example"),
    )
    .unwrap();
    crate::pki::identity::verify_hostname(
        &pinned_cn_other.sans(),
        &crate::ReferenceName::parse("pinned.example").unwrap(),
    )
    .unwrap();
    assert!(
        crate::pki::identity::verify_hostname(
            &pinned_cn_other.sans(),
            &crate::ReferenceName::parse("other.example").unwrap()
        )
        .is_err()
    );
    let san_dropped = Certificate::fixture_self(
        &pinned_signer,
        &cn_other,
        &validity(),
        17,
        &[
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
        ],
    )
    .unwrap();
    // This is what makes the re-mint dangerous if it were accepted.
    assert!(
        crate::pki::identity::verify_hostname(
            &san_dropped.sans(),
            &crate::ReferenceName::parse("other.example").unwrap()
        )
        .is_err()
    );
    assert_eq!(
        why(check(
            &pinned_cn_other,
            alloc::vec![san_dropped.to_der().to_vec()]
        )),
        Fault::from(Reason::ExactAnchorRequired),
        "a SAN-bearing pin must not be re-minted without its SAN"
    );
    // Only the exact pin validates, even for a SAN-preserving renewal.
    assert_eq!(
        check(
            &pinned_cn_other,
            alloc::vec![pinned_cn_other.to_der().to_vec()]
        ),
        Ok(())
    );
    let renewed_cn_other = Certificate::fixture_self(
        &pinned_signer,
        &cn_other,
        &validity(),
        18,
        &leaf_exts("pinned.example"),
    )
    .unwrap();
    assert_eq!(
        why(check(
            &pinned_cn_other,
            alloc::vec![renewed_cn_other.to_der().to_vec()]
        )),
        Fault::from(Reason::ExactAnchorRequired)
    );

    // Case 2: CA:TRUE but keyUsage without keyCertSign - may not issue.
    let ca_no_certsign = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        2,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        check(
            &ca_no_certsign,
            alloc::vec![ca_no_certsign.to_der().to_vec()]
        ),
        Ok(())
    );
    assert_eq!(
        why(check(
            &ca_no_certsign,
            alloc::vec![victim.to_der().to_vec()]
        )),
        Fault::from(Reason::ExactAnchorRequired),
        "keyUsage without keyCertSign must not issue"
    );

    // Case 3: neither extension present. A v3 certificate without
    // `basicConstraints` or a `keyCertSign` keyUsage is a pin (OpenSSL
    // `check_ca`), while a genuine v1 root keeps the legacy CA allowance.
    let bare =
        Certificate::fixture_self(&pinned_signer, &pinned_name, &validity(), 3, &[]).unwrap();
    assert_eq!(check(&bare, alloc::vec![bare.to_der().to_vec()]), Ok(()));
    assert_eq!(
        why(check(&bare, alloc::vec![victim.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired),
        "a bare v3 anchor must not issue"
    );
    // Strip the `[0] version` field (v3) to get the same body as v1.
    let v1 = {
        let tbs = bare.tbs_der();
        let hdr = match tbs[1] {
            l if l < 0x80 => 2,
            0x81 => 3,
            0x82 => 4,
            _ => panic!("unexpected TBS length encoding"),
        };
        let body = &tbs[hdr..];
        assert_eq!(&body[..5], &[0xa0, 0x03, 0x02, 0x01, 0x02]);
        let tbs = straumr_crypto::der::encode_sequence(&body[5..]);
        let sig = pinned_signer.sign(&tbs).unwrap();
        let der = straumr_crypto::der::encode_sequence(
            &[
                tbs,
                pinned_signer.algorithm_identifier(),
                straumr_crypto::der::encode_bit_string(&sig),
            ]
            .concat(),
        );
        Certificate::from_der(der).unwrap()
    };
    assert_eq!(v1.version(), 1);
    assert_eq!(check(&v1, alloc::vec![victim.to_der().to_vec()]), Ok(()));
    assert_eq!(
        check(
            &v1,
            alloc::vec![deep.to_der().to_vec(), sub_ca.to_der().to_vec()]
        ),
        Ok(())
    );

    // Case 4: a proper CA anchor is unaffected.
    let ca = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        4,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(check(&ca, alloc::vec![victim.to_der().to_vec()]), Ok(()));
}

/// Regression: a self-signed v3 certificate with no `basicConstraints`
/// (just a SAN - what many tools mint for a pinned server) used as a
/// trust anchor was given the legacy "no basicConstraints ⇒ maybe CA"
/// allowance and could issue a leaf for any host name. Only v1/v2
/// retain that allowance.
#[test]
fn v3_anchor_without_basic_constraints_is_a_pin() {
    use crate::x509::{
        CertSigner, DistinguishedName, GeneralName, KeyUsageBits,
        extension::{key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = straumr_test_crypto::drbg(b"v3-no-bc-anchor", b"n");
    let pinned_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let other_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let pinned_signer = CertSigner::Ecdsa(&pinned_key);
    let pinned_name = DistinguishedName::common_name("pinned.example");
    let other_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(other_key.public_key());
    let now = Time::fixture();
    let check = |anchor: &Certificate, leaf: &Certificate| {
        let mut store = RootCertStore::new();
        store.add_der(anchor.to_der()).unwrap();
        Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec()])
        .map(|_| ())
    };
    let victim = Certificate::fixture(
        &pinned_signer,
        &pinned_name,
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("victim.example"),
            &other_pub,
            &validity(),
            7,
            &[subject_alt_name(&[GeneralName::Dns("victim.example".into())]).unwrap()],
        )),
    )
    .unwrap();

    // SAN-only v3 anchor: anchors itself, issues nothing.
    let san_only = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        1,
        &[subject_alt_name(&[GeneralName::Dns("pinned.example".into())]).unwrap()],
    )
    .unwrap();
    assert_eq!(check(&san_only, &san_only), Ok(()));
    assert_eq!(
        why(check(&san_only, &victim)),
        Fault::from(Reason::ExactAnchorRequired),
        "a v3 anchor without basicConstraints or keyCertSign must not issue"
    );

    // A v3 CA must assert basicConstraints even with keyCertSign.
    let ku_ca = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        2,
        &[key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap()],
    )
    .unwrap();
    assert_eq!(
        why(check(&ku_ca, &victim)),
        Fault::from(Reason::ExactAnchorRequired)
    );
    let ca = Certificate::fixture_self(
        &pinned_signer,
        &pinned_name,
        &validity(),
        3,
        &[
            crate::x509::extension::basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(check(&ca, &victim), Ok(()));
}
