use super::*;

// ----------------------------------------------------------------------
// RFC 5280 §6.1.4 propagation regression tests: a CA's nameConstraints
// must apply to EVERY subordinate certificate (intermediates + leaf), not
// only the end-entity leaf. The constraint is declared on the topmost
// in-chain intermediate (`sub1`); anchor-resident constraints are covered
// separately by the anchor_name_constraints_* tests below.
// ----------------------------------------------------------------------

/// Builds `root → sub1 → sub2 → leaf`. `sub1` (topmost in-chain
/// intermediate) declares `nameConstraints` permitting only
/// `.example.com`. `sub2_san` is sub-CA-2's dNSName SAN; `leaf_san` is the
/// leaf's. The root is unconstrained. Returns `(root, sub1, sub2, leaf)`.
#[allow(clippy::type_complexity)]
fn build_propagation_chain(
    sub2_san: &str,
    leaf_san: &str,
) -> (Certificate, Certificate, Certificate, Certificate) {
    use crate::x509::{
        CertSigner, GeneralName, KeyUsageBits,
        extension::{
            basic_constraints, extended_key_usage, key_usage, name_constraints, subject_alt_name,
        },
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = crate::test_util::drbg(b"nc-propagate", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let sub1_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let sub2_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let sub1_signer = CertSigner::Ecdsa(&sub1_key);
    let sub2_signer = CertSigner::Ecdsa(&sub2_key);

    let root_name = DistinguishedName::common_name("prop-root");
    let sub1_name = DistinguishedName::common_name("prop-sub1");
    let sub2_name = DistinguishedName::common_name("prop-sub2");
    let leaf_name = DistinguishedName::common_name("prop-leaf");

    // Unconstrained root: these tests exercise in-chain propagation, so
    // the constraint lives on `sub1` rather than on the anchor.
    let root = Certificate::fixture_self(
        &root_signer,
        &root_name,
        &validity(),
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();

    // Topmost in-chain intermediate constrains the subtree below it to
    // `.example.com`. It declares no SAN of its own (the constraint it
    // declares governs its subordinates, not itself).
    let sub1_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(sub1_key.public_key());
    let sub1 = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &sub1_name,
            &sub1_pub,
            &validity(),
            2,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
                        ".example.com".into(),
                    )]),
                    excluded: &[],
                })
                .unwrap(),
            ],
        )),
    )
    .unwrap();

    // Sub-CA-2: a subordinate CA governed by sub1's constraint. Its own
    // SAN is `sub2_san`.
    let sub2_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(sub2_key.public_key());
    let sub2 = Certificate::fixture(
        &sub1_signer,
        &sub1_name,
        Ok(crate::x509::Profile::from_extensions(
            &sub2_name,
            &sub2_pub,
            &validity(),
            3,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                subject_alt_name(&[GeneralName::Dns(sub2_san.into())]).unwrap(),
            ],
        )),
    )
    .unwrap();

    // Leaf signed by sub2, with SAN `leaf_san`.
    let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
    let leaf = Certificate::fixture(
        &sub2_signer,
        &sub2_name,
        Ok(crate::x509::Profile::from_extensions(
            &leaf_name,
            &leaf_pub,
            &validity(),
            4,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns(leaf_san.into())]).unwrap(),
            ],
        )),
    )
    .unwrap();
    (root, sub1, sub2, leaf)
}

/// Case a: a constraint-declaring intermediate (`sub1` permits
/// `.example.com`) plus an out-of-constraint sub-CA (`sub2`'s own SAN is
/// `evil.com`) plus an in-constraint leaf MUST be rejected - the sub-CA
/// violates `sub1`'s constraint even though the leaf is in-scope. The old
/// leaf-only check wrongly accepted this; it never looked at the
/// intermediate's names.
#[test]
fn name_constraints_reject_out_of_scope_intermediate() {
    let (root, sub1, sub2, leaf) = build_propagation_chain("evil.com", "host.example.com");
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    let chain = alloc::vec![
        leaf.to_der().to_vec(),
        sub2.to_der().to_vec(),
        sub1.to_der().to_vec(),
    ];
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(1)
        )
    );
}

/// Case b: a fully in-constraint chain (the sub-CA below the constraint
/// and the leaf both within `.example.com`) still validates.
#[test]
fn name_constraints_accept_fully_in_scope_chain() {
    let (root, sub1, sub2, leaf) = build_propagation_chain("ca2.example.com", "host.example.com");
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    let chain = alloc::vec![
        leaf.to_der().to_vec(),
        sub2.to_der().to_vec(),
        sub1.to_der().to_vec(),
    ];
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

/// Variant of (a): the sub-CA is in-scope but the LEAF is out-of-scope -
/// still rejected (the leaf check was already correct, and propagation
/// must not regress it).
#[test]
fn name_constraints_reject_out_of_scope_leaf_below_in_scope_intermediate() {
    let (root, sub1, sub2, leaf) = build_propagation_chain("ca2.example.com", "host.evil.com");
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    let chain = alloc::vec![
        leaf.to_der().to_vec(),
        sub2.to_der().to_vec(),
        sub1.to_der().to_vec(),
    ];
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

// ----------------------------------------------------------------------
// Anchor-resident nameConstraints: a `nameConstraints` extension on the
// trusted ROOT itself (retained by `RootCertStore::add_der`) must seed
// the RFC 5280 §6.1.4 state and govern the whole validated path -
// intermediates and leaf - exactly as an in-chain CA's constraints
// would. Previously the store kept only the root's name + key and the
// constraint was silently ignored.
// ----------------------------------------------------------------------

/// Builds `root → int → leaf` where the ROOT optionally carries
/// `root_nc` as its `nameConstraints` extension. The intermediate's
/// dNSName SAN is `int_san` and the leaf's is `leaf_san` (the anchor's
/// constraints govern both).
fn build_anchor_nc_chain(
    root_nc: Option<crate::x509::Extension>,
    int_san: &str,
    leaf_san: &str,
) -> (CertificateInspection, Certificate, Certificate) {
    use crate::x509::{
        CertSigner, Extension, GeneralName, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = crate::test_util::drbg(b"anchor-nc", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);

    let root_name = DistinguishedName::common_name("anchor-nc-root");
    let int_name = DistinguishedName::common_name("anchor-nc-int");
    let leaf_name = DistinguishedName::common_name("anchor-nc-leaf");

    let mut root_exts: alloc::vec::Vec<Extension> = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
    ];
    if let Some(nc) = root_nc {
        root_exts.push(nc);
    }
    // Issuance refuses constraints that cannot be read.
    let root = Certificate::fixture_with_extensions(
        &root_signer,
        &root_name,
        &root_name,
        &root_signer.public_key(),
        &validity(),
        1,
        &root_exts,
    );

    let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: Some(0) }),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                subject_alt_name(&[GeneralName::Dns(int_san.into())]).unwrap(),
            ],
        )),
    )
    .unwrap();

    let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &leaf_name,
            &leaf_pub,
            &validity(),
            3,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns(leaf_san.into())]).unwrap(),
            ],
        )),
    )
    .unwrap();
    (root, int, leaf)
}

/// Case a: a leaf inside the anchor's permitted subtree validates.
#[test]
fn anchor_name_constraints_permitted_accepts_in_subtree_leaf() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let (root, int, leaf) =
        build_anchor_nc_chain(Some(nc), "int.good.example", "host.good.example");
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

/// Case b: a leaf outside the anchor's permitted subtree is rejected -
/// this is exactly the chain that wrongly validated when the store
/// dropped the root's constraints.
#[test]
fn anchor_name_constraints_permitted_rejects_outside_leaf() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let (root, int, leaf) =
        build_anchor_nc_chain(Some(nc), "int.good.example", "host.evil.example");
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

/// The anchor's constraints govern the INTERMEDIATE too, not only the
/// leaf: an out-of-subtree intermediate below a constrained anchor is
/// rejected even when the leaf is in-subtree.
#[test]
fn anchor_name_constraints_permitted_rejects_outside_intermediate() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            ".good.example".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let (root, int, leaf) =
        build_anchor_nc_chain(Some(nc), "int.evil.example", "host.good.example");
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
            crate::tls::ChainIndex(1)
        )
    );
}

/// Case c: a leaf inside the anchor's EXCLUDED subtree is rejected.
#[test]
fn anchor_name_constraints_excluded_rejects_matching_leaf() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(".bad.example".into())]),
    })
    .unwrap();
    let (root, int, leaf) = build_anchor_nc_chain(Some(nc), "int.good.example", "host.bad.example");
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

/// Case d: an unconstrained anchor is unaffected - the same chain shape
/// with arbitrary SANs still validates.
#[test]
fn anchor_without_name_constraints_unaffected() {
    let (root, int, leaf) = build_anchor_nc_chain(None, "int.evil.example", "host.evil.example");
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

/// A root whose nameConstraints use a form other than dNSName /
/// iPAddress (here rfc822Name) is installed by `add_der` - every form is
/// evaluated - and the chain below it is unaffected when it presents no
/// name of that form (see `anchor_name_constraints_cover_every_form`
/// for the enforcement itself).
#[test]
fn add_der_accepts_anchor_with_rfc822_constraints() {
    use crate::x509::GeneralName;
    let nc = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Email(
            "admin@example.com".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let (root, int, leaf) =
        build_anchor_nc_chain(Some(nc), "int.good.example", "host.good.example");
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    assert_eq!(store.len(), 1);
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

/// Fail closed at add time: a root carrying a nameConstraints extension
/// that does not parse is refused by `add_der`.
#[test]
fn add_der_rejects_anchor_with_malformed_constraints() {
    let garbage_nc = crate::x509::Extension {
        oid: oid::NAME_CONSTRAINTS.into(),
        critical: true,
        value: alloc::vec![0xff, 0x00],
    };
    let (root, _int, _leaf) =
        build_anchor_nc_chain(Some(garbage_nc), "int.good.example", "host.good.example");
    let mut store = RootCertStore::new();
    assert!(matches!(
        store.add_der(root.to_der()),
        Err(crate::tls::StoreError::Certificate(_))
    ));
    assert!(store.is_empty());

    let unknown = crate::x509::Extension {
        oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
        critical: true,
        value: alloc::vec![5, 0],
    };
    let (root, _, _) =
        build_anchor_nc_chain(Some(unknown), "int.good.example", "host.good.example");
    let err = store.add_der(root.to_der()).unwrap_err();
    assert_eq!(
        alloc::format!("{err:?}"),
        "UnsupportedCritical(UnsupportedExtension)"
    );
    assert!(
        matches!(err, crate::tls::StoreError::UnsupportedCritical(oid) if oid.oid() == straumr_crypto::oid!(1,2,3,4))
    );
    assert!(store.is_empty());
}

// ---- RFC 5280 §6.1.3 per-certificate rules ----------------------------------

/// Only the leaf's commonName is ever used as a hostname, so only the
/// leaf's CN is held to dNSName subtrees: a SAN-less intermediate with
/// a display-name CN under a dNSName-constrained root validates.
#[test]
fn nc_intermediate_cn_is_not_a_dns_name() {
    use crate::x509::GeneralName::Dns;
    let nc = nc_ext(&[Dns(".corp.example".into())], &[], true);
    let (root, int, leaf) = build_nc_chain(
        Some(nc),
        None,
        &corp_dn("Corp Issuing CA 1"),
        &[],
        &corp_dn("host.corp.example"),
        &[Dns("host.corp.example".into())],
        &[],
    );
    verify_nc_chain(&root, &int, &leaf).unwrap();
    // An intermediate's actual dNSName SAN is still held to the subtree.
    let nc = nc_ext(&[Dns(".corp.example".into())], &[], true);
    let (root, int, leaf) = build_nc_chain(
        Some(nc),
        None,
        &corp_dn("Corp Issuing CA 1"),
        &[Dns("ca.other.example".into())],
        &corp_dn("host.corp.example"),
        &[Dns("host.corp.example".into())],
        &[],
    );
    assert_eq!(
        why(verify_nc_chain(&root, &int, &leaf)),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(1)
        )
    );
}

/// RFC 5280 §6.1.3(b): a self-issued certificate that is not the leaf is
/// not checked against the name constraints. `root(NC) → int → int'
/// (subject = issuer = int's name, new key, out-of-range SAN) → leaf`.
#[test]
fn nc_self_issued_intermediate_is_skipped() {
    use crate::x509::GeneralName::Dns;
    use crate::x509::{
        CertSigner, KeyUsageBits,
        extension::{
            basic_constraints, extended_key_usage, key_usage, name_constraints, subject_alt_name,
        },
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let mut rng = crate::test_util::drbg(b"nc-self-issued", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int2_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);
    let int2_signer = CertSigner::Ecdsa(&int2_key);
    let root_name = DistinguishedName::common_name("si-root");
    let int_name = DistinguishedName::common_name("si-int");
    let ca_exts = |extra: &[crate::x509::Extension]| {
        let mut v = alloc::vec![
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        v.extend_from_slice(extra);
        v
    };
    let root = Certificate::fixture_self(
        &root_signer,
        &root_name,
        &validity(),
        1,
        &ca_exts(&[name_constraints(crate::x509::ConstraintSet {
            permitted: &crate::x509::Subtree::fixture_bases(&[Dns(".corp.example".into())]),
            excluded: &[],
        })
        .unwrap()]),
    )
    .unwrap();
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key()),
            &validity(),
            2,
            &ca_exts(&[]),
        )),
    )
    .unwrap();
    // Self-issued re-key of `int`, carrying a dNSName outside the
    // root's subtree.
    let int2 = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(int2_key.public_key()),
            &validity(),
            3,
            &ca_exts(&[subject_alt_name(&[Dns("rekey.other.example".into())]).unwrap()]),
        )),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &int2_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &DistinguishedName::common_name("host.corp.example"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            4,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[Dns("host.corp.example".into())]).unwrap(),
            ],
        )),
    )
    .unwrap();
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    let chain = alloc::vec![
        leaf.to_der().to_vec(),
        int2.to_der().to_vec(),
        int.to_der().to_vec(),
    ];
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
    // The leaf below it is still governed by the root's constraint.
    let bad_leaf = Certificate::fixture(
        &int2_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &DistinguishedName::common_name("host.other.example"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            5,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[Dns("host.other.example".into())]).unwrap(),
            ],
        )),
    )
    .unwrap();
    let chain = alloc::vec![
        bad_leaf.to_der().to_vec(),
        int2.to_der().to_vec(),
        int.to_der().to_vec(),
    ];
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(
            Reason::NameConstraint(NameForm::Dns),
            crate::tls::ChainIndex(0)
        )
    );
}

#[test]
fn rollover_and_alternate_issuers_keep_independent_path_state() {
    use crate::x509::{CertSigner, extension::*};
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let mut rng = crate::test_util::drbg(b"policy-rollover", b"n");
    let mut key = || EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root = key();
    let old = key();
    let new = key();
    let host = key();
    let root = CertSigner::Ecdsa(&root);
    let old = CertSigner::Ecdsa(&old);
    let new = CertSigner::Ecdsa(&new);
    let root_name = DistinguishedName::common_name("Root");
    let ca = DistinguishedName::common_name("Issuing CA");
    let root_cert = Certificate::fixture_self(
        &root,
        &root_name,
        &validity(),
        1,
        &[basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: Some(1),
        })],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root_cert.to_der()).unwrap();
    let upper = Certificate::fixture(
        &root,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &ca,
            &old.public_key(),
            &validity(),
            2,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: Some(0) }),
                policy_constraints(crate::x509::extension::PolicyCounters {
                    require_explicit: Some(2),
                    inhibit_mapping: None,
                })
                .unwrap(),
            ],
        )),
    )
    .unwrap();
    let issue = |serial, subject: &DistinguishedName, extra: &[crate::x509::Extension]| {
        let mut exts = alloc::vec![basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: None
        })];
        exts.extend_from_slice(extra);
        Certificate::fixture(
            &old,
            &ca,
            Ok(crate::x509::Profile::from_extensions(
                subject,
                &new.public_key(),
                &validity(),
                serial,
                &exts,
            )),
        )
        .unwrap()
    };
    let strict = issue(
        3,
        &ca,
        &[policy_constraints(crate::x509::extension::PolicyCounters {
            require_explicit: Some(0),
            inhibit_mapping: None,
        })
        .unwrap()],
    );
    let rollover = issue(4, &ca, &[]);
    assert!(rollover.is_self_issued());
    assert!(!is_self_signed(
        &Certificate::decode_checked(rollover.to_der()).unwrap(),
        &policy()
    ));
    let leaf = |issuer| {
        Certificate::fixture(
            &new,
            issuer,
            Ok(crate::x509::Profile::from_extensions(
                &DistinguishedName::common_name("host.example"),
                &CertSigner::Ecdsa(&host).public_key(),
                &validity(),
                5,
                &[basic_constraints(crate::x509::DeclaredRole::EndEntity)],
            )),
        )
        .unwrap()
        .to_der()
        .to_vec()
    };
    let mut chain = alloc::vec![leaf(&ca), upper.to_der().to_vec(), strict.to_der().to_vec()];
    assert_eq!(
        why(Verifier::new(
            &roots,
            &CrlStore::new(),
            &now(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::from(Reason::Policy)
    );
    // Same subject and key, different policy. Both pathLen constraints
    // are exhausted. Only a self-issued rollover can still succeed.
    chain.push(rollover.to_der().to_vec());
    Verifier::new(
        &roots,
        &CrlStore::new(),
        &now(),
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
    let other = DistinguishedName::common_name("Other CA");
    let ordinary = issue(6, &other, &[]);
    let chain = [
        leaf(&other),
        ordinary.to_der().to_vec(),
        upper.to_der().to_vec(),
    ];
    assert_eq!(
        why(Verifier::new(
            &roots,
            &CrlStore::new(),
            &now(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(Reason::PathLen, crate::tls::ChainIndex(1))
    );
}
