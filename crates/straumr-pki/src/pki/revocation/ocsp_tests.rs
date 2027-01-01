use super::*;
use crate::CertificateError as Error;
use crate::issue::fixtures::ResponseData;
use crate::pki::{
    search::{ChainPurpose, Verifier},
    test_support::validity,
};
use crate::refusal::expect::*;
use crate::x509::{CertSigner, DistinguishedName, extension};
use alloc::{vec, vec::Vec};
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_test_crypto::{rsa_test_key_a, rsa_test_key_b};

/// OCSP fixtures carry their own freshness interval.
fn window() -> (Time, Time) {
    let start = Time::utc(2026, 4, 1, 0, 0, 0);
    let end = Time::utc(2026, 6, 1, 0, 0, 0);
    assert!(start.unix_second() < now().unix_second());
    assert!(now().unix_second() < end.unix_second());
    (start, end)
}

fn now() -> Time {
    Time::utc(2026, 5, 1, 0, 0, 0)
}

/// Verifies a chain with a response stapled on its leaf.
fn check_stapled_ocsp(
    store: &RootCertStore,
    chain: &[Vec<u8>],
    ocsp_der: &[u8],
    policy: &SignaturePolicy,
    now: &Time,
) -> Result<(), Error> {
    check_distrusting(&DistrustList::new(), store, chain, ocsp_der, policy, now)
}

fn check_distrusting(
    list: &DistrustList,
    store: &RootCertStore,
    chain: &[Vec<u8>],
    ocsp_der: &[u8],
    policy: &SignaturePolicy,
    now: &Time,
) -> Result<(), Error> {
    Verifier::new(store, &CrlStore::new(), now, policy, ChainPurpose::Server)
        .distrusting(list)
        .presented(&crate::pki::Presentation::fixture(
            chain,
            &[Some(ocsp_der.to_vec())],
        )?)
        .map(|_| ())
        .map_err(Into::into)
}

fn check_with_crls(
    store: &RootCertStore,
    crls: &CrlStore,
    chain: &[Vec<u8>],
    ocsp_der: &[u8],
    policy: &SignaturePolicy,
    now: &Time,
) -> Result<(), Error> {
    Verifier::new(store, crls, now, policy, ChainPurpose::Server)
        .presented(&crate::pki::Presentation::fixture(
            chain,
            &[Some(ocsp_der.to_vec())],
        )?)
        .map(|_| ())
        .map_err(Into::into)
}

/// A `good` staple for `leaf`, with the `CertID` computed over `issuer`
/// and signed by `signer`.
fn good_staple(leaf: &Certificate, issuer: &Certificate, signer: &CertSigner<'_>) -> Vec<u8> {
    ResponseData::good(leaf, issuer, window().0, Some(window().1))
        .unwrap()
        .sign(signer)
        .unwrap()
        .to_der()
        .to_vec()
}

/// A `revoked` staple for `leaf`, over `issuer`, signed by `signer`.
fn revoked_staple(leaf: &Certificate, issuer: &Certificate, signer: &CertSigner<'_>) -> Vec<u8> {
    ResponseData::revoked(
        leaf,
        issuer,
        window().0,
        Some(window().1),
        Time::utc(2026, 3, 1, 0, 0, 0),
        None,
    )
    .unwrap()
    .sign(signer)
    .unwrap()
    .to_der()
    .to_vec()
}

#[test]
fn mldsa_direct_ocsp_authority_belongs_to_the_certificate() {
    use crate::signature_registry::AlgorithmId;
    use crate::x509::KeyUsageBits as Ku;
    use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
    let key = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[5; 32]);
    let signer = CertSigner::MlDsa(&key);
    let name = DistinguishedName::common_name("authority");
    let authority = |usage| {
        Certificate::fixture_self(
            &signer,
            &name,
            &validity(),
            1,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                extension::key_usage(usage).unwrap(),
            ],
        )
        .unwrap()
    };
    let restricted = authority(Ku::KEY_CERT_SIGN);
    let allowed = authority(Ku::KEY_CERT_SIGN | Ku::DIGITAL_SIGNATURE);
    let leaf = Certificate::fixture(
        &signer,
        &name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("leaf"),
            &signer.public_key(),
            &validity(),
            2,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let chain = [leaf.to_der().to_vec()];
    let response = ResponseData::good(&leaf, &allowed, now(), None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    let policy = SignaturePolicy::empty().permit(AlgorithmId::MlDsa44);
    let time = now();
    let options = OcspCheckOptions::new(&policy, &time);
    assert_eq!(
        response
            .check_for_cert_with_options(&leaf, &restricted, &options)
            .map(crate::VerifiedStaple::into_status),
        Err(OcspCheckError::ResponderKeyUsage)
    );
    let roots = |certs: &[&Certificate]| {
        let mut store = RootCertStore::new();
        for cert in certs {
            store.add_der(cert.to_der()).unwrap();
        }
        store
    };
    let judge = |certs: &[&Certificate]| {
        check_stapled_ocsp(&roots(certs), &chain, response.to_der(), &policy, &time)
    };
    assert!(judge(&[&restricted]).is_err());
    judge(&[&restricted, &allowed]).unwrap();
    judge(&[&allowed, &restricted]).unwrap();

    // A successful path stops the search. Exercise a later restricted
    // issuer explicitly against an already populated signature cache.
    use super::super::{keys::IssuerKey, search::work::SignatureWork};
    let mut work = SignatureWork::new(crate::pki::Judgement::begin());
    let issuer = IssuerKey::new(signer.public_key());
    let leaf = Certificate::decode_fields(leaf.to_der()).unwrap();
    let no_lists = CrlStore::new();
    let rules = Rules {
        roots: &roots(&[&allowed, &restricted]),
        distrust: &DistrustList::new(),
        crls: Lists::of(&no_lists),
        time: &time,
        policy: &policy,
    };
    let staple = Staple {
        first: crate::model::ChainIndex(0),
        entry: crate::model::OcspIndex(0),
        response: Ok(response),
    };
    for cert in [&allowed, &restricted] {
        let view = IssuerView {
            fingerprint: crate::CertSha256::of_der(&[0; 32]),
            name: cert.subject_der(),
            spki: cert.spki_der(),
            key: &issuer,
            usage: cert.key_usage(),
            position: None,
        };
        let verdict = check_staple(&staple, &leaf, &view, &rules, &mut work);
        assert_eq!(verdict.is_ok(), cert.to_der() == allowed.to_der());
        assert_eq!(work.spent(), 1);
    }
}

#[test]
fn mldsa_delegation_checks_both_certificates() {
    use crate::signature_registry::AlgorithmId;
    use crate::x509::{KeyUsageBits as Ku, oid};
    use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
    let ca = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[1; 32]);
    let delegate = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa65, &[2; 32]);
    let signer = CertSigner::MlDsa(&ca);
    let responder = CertSigner::MlDsa(&delegate);
    let name = DistinguishedName::common_name("authority");
    let policy = SignaturePolicy::empty()
        .permit(AlgorithmId::MlDsa44)
        .permit(AlgorithmId::MlDsa65);
    let time = now();
    let options = OcspCheckOptions::new(&policy, &time);
    let failure = Err(OcspCheckError::ResponderKeyUsage);
    for (ca_usage, usage, expected) in [
        (
            Ku::KEY_CERT_SIGN,
            Ku::DIGITAL_SIGNATURE,
            Ok(OcspCertStatus::Good),
        ),
        (
            Ku::DIGITAL_SIGNATURE,
            Ku::DIGITAL_SIGNATURE,
            failure.clone(),
        ),
        (
            Ku::KEY_CERT_SIGN,
            Ku::DIGITAL_SIGNATURE | Ku::KEY_AGREEMENT,
            failure,
        ),
    ] {
        let root = Certificate::fixture_self(
            &signer,
            &name,
            &validity(),
            1,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                extension::key_usage(ca_usage).unwrap(),
            ],
        )
        .unwrap();
        let leaf = Certificate::fixture(
            &signer,
            &name,
            crate::issue::Profile::new(
                &DistinguishedName::common_name("leaf"),
                &signer.public_key(),
                &validity(),
                2,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[]),
        )
        .unwrap();
        // Issuance refuses the forbidden key usage itself.
        let cert = Certificate::fixture_with_extensions(
            &signer,
            &name,
            &DistinguishedName::common_name("delegate"),
            &responder.public_key(),
            &validity(),
            3,
            &[
                extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                extension::key_usage(usage).unwrap(),
            ],
        );
        let response = ResponseData::good(&leaf, &root, now(), None)
            .unwrap()
            .delegated_responder_cert(cert.to_der().to_vec())
            .sign(&responder)
            .unwrap();
        assert_eq!(
            response
                .check_for_cert_with_options(&leaf, &root, &options)
                .map(crate::VerifiedStaple::into_status),
            expected
        );
    }
}

struct Pki {
    store: RootCertStore,
    root: Certificate,
    root_key: RsaPrivateKey,
    /// Leaf issued DIRECTLY by `root`.
    leaf: Certificate,
    /// An unrelated self-signed CA that never signed anything in the
    /// trust path - the "bogus" certificate a malicious peer appends.
    bogus: Certificate,
    bogus_key: RsaPrivateKey,
}

fn pki() -> Pki {
    let root_key = rsa_test_key_a();
    let bogus_key = rsa_test_key_b();
    let root_name = DistinguishedName::common_name("Stapling Root");
    let bogus_name = DistinguishedName::common_name("Bogus CA");
    let leaf_name = DistinguishedName::common_name("leaf.example");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa_test_key_a()),
        &root_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let bogus = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa_test_key_b()),
        &bogus_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    // The leaf reuses key B (only the *issuer* identity matters here).
    let leaf = Certificate::fixture(
        &CertSigner::Rsa(&root_key),
        &root_name,
        Ok(crate::issue::Profile::from_extensions(
            &leaf_name,
            &AnyPublicKey::Rsa(bogus_key.public_key().clone()),
            &validity(),
            7,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::subject_alt_name(&[crate::x509::GeneralName::Dns(
                    "leaf.example".into(),
                )])
                .unwrap(),
            ],
        )),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    Pki {
        store,
        root,
        root_key,
        leaf,
        bogus,
        bogus_key,
    }
}

fn der(c: &Certificate) -> Vec<u8> {
    c.to_der().to_vec()
}

/// A leaf issued by a stored root is sent as `[leaf, bogus]` with
/// a `good` staple signed by `bogus` and a `CertID` over `bogus`. The
/// chain verifies (the leaf anchors directly; `bogus` is discarded), and
/// the staple must be evaluated against the ROOT, which it does not name as
/// its signer, not against `chain[1]`.
#[test]
fn staple_from_unvalidated_chain_1_is_rejected() {
    let p = pki();
    let chain = vec![der(&p.leaf), der(&p.bogus)];
    let policy = SignaturePolicy::modern();
    // The chain itself is fine: the leaf anchors directly.
    Verifier::new(
        &p.store,
        &CrlStore::new(),
        &now(),
        &policy,
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();

    let staple = good_staple(&p.leaf, &p.bogus, &CertSigner::Rsa(&p.bogus_key));
    let r = check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now());
    assert_eq!(
        why(r),
        why_err(stapled(
            Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::ResponderId)),
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );

    // Same forged issuer, but a `revoked` row from the real CA is what
    // the attacker is hiding: the genuine staple is still honoured when
    // presented.
    let staple = revoked_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
    let r = check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now());
    assert_eq!(
        why(r),
        why_err(stapled(
            Reason::Revoked,
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );
}

/// `[leaf, root]` with a root-signed staple → `Good`; and `[leaf]` alone
/// (the root supplied only by the store) is validated the same way -
/// previously the staple was silently skipped whenever the chain had a
/// single certificate.
#[test]
fn staple_against_direct_anchor_is_accepted() {
    let p = pki();
    let policy = SignaturePolicy::modern();
    let staple = good_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
    for chain in [vec![der(&p.leaf), der(&p.root)], vec![der(&p.leaf)]] {
        check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now()).unwrap();
    }
    let chain = [der(&p.leaf), der(&p.leaf)];
    let evidence = [Some(staple.clone()), Some(staple)];
    let sent = crate::pki::Presentation::fixture(&chain, &evidence).unwrap();
    let path = Verifier::new(
        &p.store,
        &CrlStore::new(),
        &now(),
        &policy,
        ChainPurpose::Server,
    )
    .presented(&sent)
    .unwrap()
    .path;
    assert_eq!(path.anchor, p.root.fingerprint());
    assert_eq!(path.ocsp_checked, 2);
    assert_eq!(path.crl_checked, 0);
    // ...and a `revoked` root-signed staple is honoured on the
    // single-cert chain too.
    let staple = revoked_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
    let r = check_stapled_ocsp(&p.store, &[der(&p.leaf)], &staple, &policy, &now());
    assert_eq!(
        why(r),
        why_err(stapled(
            Reason::Revoked,
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );
}

/// A damaged nonce refuses a response that vouches, and a revocation beside one is told as that.
#[test]
fn a_damaged_nonce_hides_no_revocation() {
    let p = pki();
    let root = CertSigner::Rsa(&p.root_key);
    let (from, until) = window();
    let nonce = crate::x509::Extension {
        oid: crate::x509::oid::ID_PKIX_OCSP_NONCE.into(),
        critical: false,
        value: vec![7],
    };
    let policy = SignaturePolicy::modern();
    let ask = |builder: ResponseData| {
        let staple = builder.sign_with_extensions(&root, &[], core::slice::from_ref(&nonce));
        let fault = OcspResponse::from_der(staple.clone())
            .unwrap()
            .check_extensions()
            .unwrap_err();
        let said = check_stapled_ocsp(&p.store, &[der(&p.leaf)], &staple, &policy, &now());
        (said, fault)
    };
    let refused = |reason| Err(stapled(reason, crate::ChainIndex(0), crate::OcspIndex(0)));
    let (said, _) =
        ask(ResponseData::revoked(&p.leaf, &p.root, from, Some(until), from, None).unwrap());
    assert_eq!(said, refused(Reason::Revoked));
    let (said, fault) = ask(ResponseData::good(&p.leaf, &p.root, from, Some(until)).unwrap());
    let unreadable = Reason::OcspResponse(OcspRefusal::Response(fault));
    assert_eq!(said, refused(unreadable));
}

/// `[leaf, intermediate, ...]`: the in-chain intermediate is the issuer
/// (unchanged behaviour). A staple over the root instead of the
/// intermediate does not match the leaf and is rejected.
#[test]
fn staple_against_in_chain_intermediate() {
    let p = pki();
    let policy = SignaturePolicy::modern();
    let int_key = rsa_test_key_b();
    let root_name = DistinguishedName::common_name("Stapling Root");
    let int_name = DistinguishedName::common_name("Stapling Intermediate");
    let intermediate = Certificate::fixture(
        &CertSigner::Rsa(&p.root_key),
        &root_name,
        Ok(crate::issue::Profile::from_extensions(
            &int_name,
            &AnyPublicKey::Rsa(int_key.public_key().clone()),
            &validity(),
            2,
            &[extension::basic_constraints(
                crate::x509::DeclaredRole::Ca { path_len: None },
            )],
        )),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &CertSigner::Rsa(&int_key),
        &int_name,
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("leaf.example"),
            &AnyPublicKey::Rsa(int_key.public_key().clone()),
            &validity(),
            9,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::subject_alt_name(&[crate::x509::GeneralName::Dns(
                    "leaf.example".into(),
                )])
                .unwrap(),
            ],
        )),
    )
    .unwrap();
    let chain = vec![der(&leaf), der(&intermediate), der(&p.root)];
    let staple = good_staple(&leaf, &intermediate, &CertSigner::Rsa(&int_key));
    check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now()).unwrap();

    // The same path and issuer, with the revocation on the intermediate.
    // The certificate position and the entry carrying the response are
    // separate observations when the peer repeats a certificate.
    let revoked = revoked_staple(&intermediate, &p.root, &CertSigner::Rsa(&p.root_key));
    for entry in [1, 2] {
        let mut sent = chain.clone();
        if entry == 2 {
            sent.insert(2, der(&intermediate));
        }
        let mut responses = vec![Some(staple.clone()), None, None];
        responses[entry] = Some(revoked.clone());
        let presentation = crate::pki::Presentation::fixture(&sent, &responses).unwrap();
        let result = Verifier::new(
            &p.store,
            &CrlStore::new(),
            &now(),
            &policy,
            ChainPurpose::Server,
        )
        .presented(&presentation)
        .map(|_| ());
        assert_eq!(
            why(result),
            why_err(stapled(
                Reason::Revoked,
                crate::ChainIndex(1),
                crate::OcspIndex(entry)
            ))
        );
    }

    let staple = good_staple(&leaf, &p.root, &CertSigner::Rsa(&p.root_key));
    let r = check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now());
    assert_eq!(
        why(r),
        why_err(stapled(
            Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::ResponderId)),
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );
}

/// Regression: a delegated OCSP responder certificate never went through
/// the distrust list, so a distrusted responder key could keep
/// vouching for revoked leaves. It is now refused by fingerprint and by
/// public key; a staple the issuer signed itself is unaffected by a
/// distrusted certificate merely embedded in it.
#[test]
fn distrusted_delegated_responder_is_refused() {
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let p = pki();
    let policy = SignaturePolicy::modern();
    let mut rng = straumr_test_crypto::drbg(b"ocsp-responder", b"n");
    let responder_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let responder = Certificate::fixture(
        &CertSigner::Rsa(&p.root_key),
        &DistinguishedName::common_name("Stapling Root"),
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("OCSP Responder"),
            &AnyPublicKey::Ecdsa(responder_key.public_key()),
            &validity(),
            11,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ],
        )),
    )
    .unwrap();
    let staple = |by_responder: bool, signer: &CertSigner<'_>| {
        let builder = ResponseData::good(&p.leaf, &p.root, window().0, Some(window().1)).unwrap();
        if by_responder {
            builder.delegated_responder_cert(der(&responder))
        } else {
            builder.embed(der(&responder))
        }
        .sign(signer)
        .unwrap()
        .to_der()
        .to_vec()
    };
    let delegated = staple(true, &CertSigner::Ecdsa(&responder_key));
    let direct = staple(false, &CertSigner::Rsa(&p.root_key));
    let chain = vec![der(&p.leaf)];
    let run = |list: &DistrustList, ocsp: &[u8]| {
        check_distrusting(list, &p.store, &chain, ocsp, &policy, &now())
    };
    // The leaf and the responder are each read once, and one that is only embedded is not.
    for (ocsp, expected) in [(&delegated, 2), (&direct, 1)] {
        let before = crate::x509::cert::STRICT_READS.get();
        run(&DistrustList::new(), ocsp).unwrap();
        assert_eq!(crate::x509::cert::STRICT_READS.get() - before, expected);
    }

    let mut by_cert = DistrustList::new();
    by_cert.add_cert_sha256(crate::CertSha256::of_der(responder.to_der()));
    assert_eq!(
        why(run(&by_cert, &delegated)),
        why_err(stapled(
            Reason::OcspResponse(OcspRefusal::Responder(Reason::Distrusted.into())),
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );
    run(&by_cert, &direct).unwrap();

    let mut by_key = DistrustList::new();
    by_key.add_key(responder.decoded_key());
    assert!(run(&by_key, &delegated).is_err());
    run(&by_key, &direct).unwrap();
    let mut by_key = DistrustList::new();
    by_key.add_spki_sha256(responder.spki_der().fingerprint());
    assert_eq!(
        why(run(&by_key, &delegated)),
        why_err(stapled(
            Reason::OcspResponse(OcspRefusal::Responder(Reason::Distrusted.into())),
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );
    run(&by_key, &direct).unwrap();

    let mut compressed = DistrustList::new();
    compressed.add_spki_sha256(
        crate::x509::SpkiRef::from_der(&responder_key.public_key().compressed_spki_der())
            .unwrap()
            .fingerprint(),
    );
    assert_eq!(
        why(run(&compressed, &delegated)),
        why(run(&by_key, &delegated))
    );
    run(&compressed, &direct).unwrap();
}

/// The search and the responses it judges share one allowance: a direct
/// response costs one signature and a delegated one two, on top of the
/// leaf's own. The CRLs a responder is checked against are paid for already.
/// Running out says nothing about the response.
#[test]
fn a_staple_spends_the_allowance_of_the_search() {
    use crate::issue::fixtures::CrlFixture;
    let p = pki();
    let policy = SignaturePolicy::modern();
    let root = CertSigner::Rsa(&p.root_key);
    let name = p.root.subject();
    let responder = Certificate::fixture(
        &root,
        &name,
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("OCSP Responder"),
            &AnyPublicKey::Rsa(p.bogus_key.public_key().clone()),
            &validity(),
            21,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ],
        )),
    )
    .unwrap();
    let delegated = ResponseData::good(&p.leaf, &p.root, now(), None)
        .unwrap()
        .delegated_responder_cert(der(&responder))
        .sign(&CertSigner::Rsa(&p.bogus_key))
        .unwrap();
    let direct = ResponseData::good(&p.leaf, &p.root, now(), None)
        .unwrap()
        .sign(&root)
        .unwrap();
    // Identical lists count once, so each needs a number of its own.
    let clean = |number: u64| {
        let list =
            CrlFixture::new(&name, number.into(), now(), Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
        list.sign(&root).unwrap()
    };
    let limit = Err(refused(Reason::Limit(PathLimit::Signatures)));
    for (staple, cost) in [(&direct, 1), (&delegated, 2)] {
        let fits = VERIFY_LIMITS.signatures - 1 - cost;
        for (count, expected) in [
            (fits, Ok(())),
            (fits + 1, limit.clone()),
            // Nothing left for any of it.
            (fits + cost, limit.clone()),
        ] {
            let mut crls = CrlStore::new();
            for number in 0..count {
                crls.add(clean(u64::try_from(number).unwrap())).unwrap();
            }
            let chain = [der(&p.leaf)];
            let verdict =
                check_with_crls(&p.store, &crls, &chain, staple.to_der(), &policy, &now());
            assert_eq!(verdict, expected, "{cost} {count}");
        }
    }
}

/// A response without a status has no signature to check, so it is told as what
/// it is even with nothing left of the allowance.
#[test]
fn a_response_without_a_status_costs_nothing() {
    let p = pki();
    // Identical lists count once, so each needs a number of its own.
    let clean = |number: u64| {
        let list = crate::issue::fixtures::CrlFixture::new(
            &DistinguishedName::common_name("Stapling Root"),
            number.into(),
            now(),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        list.sign(&CertSigner::Rsa(&p.root_key)).unwrap()
    };
    let try_later = [0x30, 3, 0x0a, 1, 3];
    let unsuccessful = OcspError::Unsuccessful(crate::x509::OcspErrorStatus::TryLater);
    let refusal = stapled(
        Reason::OcspResponse(OcspRefusal::Response(unsuccessful)),
        crate::ChainIndex(0),
        crate::OcspIndex(0),
    );
    // One is for the leaf.
    let fits = VERIFY_LIMITS.signatures - 1;
    for (count, expected) in [
        (fits, refusal),
        (fits + 1, refused(Reason::Limit(PathLimit::Signatures))),
    ] {
        let mut crls = CrlStore::new();
        for number in 0..count {
            crls.add(clean(u64::try_from(number).unwrap())).unwrap();
        }
        let policy = SignaturePolicy::modern();
        let chain = [der(&p.leaf)];
        let said = check_with_crls(&p.store, &crls, &chain, &try_later, &policy, &now());
        assert_eq!(said, Err(expected), "{count}");
    }
}

/// RFC 6960 §4.2.2.2.1: a delegated responder without
/// `id-pkix-ocsp-nocheck` is checked against the configured CRLs like
/// the leaf it speaks for. Revoked, its staple is invalid; with no CRL for
/// the issuer, or with the nocheck marker, it stands. A staple the issuer
/// signed itself never consults them. Lists that decide nothing leave the
/// leaf undetermined already, whatever is stapled.
#[test]
fn delegated_responder_revocation_follows_crls_unless_nocheck() {
    use crate::issue::fixtures::CrlFixture;
    use crate::x509::Extension;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let p = pki();
    let policy = SignaturePolicy::modern();
    let mut rng = straumr_test_crypto::drbg(b"ocsp-nocheck", b"n");
    let responder_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_name = DistinguishedName::common_name("Stapling Root");
    let responder_with = |serial: u64, more: &[Extension]| {
        let mut exts = vec![
            extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
            extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
        ];
        exts.extend_from_slice(more);
        Certificate::fixture(
            &CertSigner::Rsa(&p.root_key),
            &root_name,
            Ok(crate::issue::Profile::from_extensions(
                &DistinguishedName::common_name("OCSP Responder"),
                &AnyPublicKey::Ecdsa(responder_key.public_key()),
                &validity(),
                serial,
                &exts,
            )),
        )
        .unwrap()
    };
    let nocheck = Extension {
        oid: crate::x509::oid::ID_PKIX_OCSP_NOCHECK.into(),
        critical: false,
        value: vec![0x05, 0x00],
    };
    let staple = |responder: Option<&Certificate>| {
        let b = ResponseData::good(&p.leaf, &p.root, window().0, Some(window().1)).unwrap();
        match responder {
            Some(r) => b
                .delegated_responder_cert(der(r))
                .sign(&CertSigner::Ecdsa(&responder_key)),
            None => b.sign(&CertSigner::Rsa(&p.root_key)),
        }
        .unwrap()
        .to_der()
        .to_vec()
    };
    let crl = |revoked: &[u8], signer: &CertSigner<'_>, next: Time| {
        let mut b =
            CrlFixture::new(&root_name, 1.into(), Time::utc(2026, 1, 1, 0, 0, 0), next).unwrap();
        if !revoked.is_empty() {
            b.revoke(
                crate::x509::SerialNumber::from_magnitude(revoked),
                Time::utc(2026, 2, 1, 0, 0, 0),
                None,
            );
        }
        let mut store = CrlStore::new();
        store
            .add_der(b.sign(signer).unwrap().to_der().to_vec())
            .unwrap();
        store
    };
    let root = CertSigner::Rsa(&p.root_key);
    let later = Time::utc(2027, 1, 1, 0, 0, 0);
    let revokes_21 = crl(&[21], &root, later);
    let clean = crl(&[], &root, later);
    let stale = crl(&[], &root, Time::utc(2026, 2, 1, 0, 0, 0));
    let forged = crl(&[], &CertSigner::Ecdsa(&responder_key), later);
    let run = |crls: &CrlStore, ocsp: &[u8]| {
        check_with_crls(&p.store, crls, &[der(&p.leaf)], ocsp, &policy, &now())
    };

    let checked = staple(Some(&responder_with(21, &[])));
    let exempt = staple(Some(&responder_with(21, &[nocheck])));
    let direct = staple(None);
    for ocsp in [&checked, &exempt, &direct] {
        run(&CrlStore::new(), ocsp).unwrap();
        run(&clean, ocsp).unwrap();
        use crate::model::{CrlRejection, PkiCrl};
        for (crls, cause) in [
            (&stale, CrlRejection::OutsideValidity),
            (&forged, CrlRejection::InvalidSignature),
        ] {
            assert_eq!(
                why(run(crls, ocsp)),
                Fault::at(Reason::RevocationUndetermined, crate::ChainIndex(0))
                    .with_skips([(PkiCrl::Configured(crate::model::CrlIndex(0)), cause)])
            );
        }
    }
    assert_eq!(
        why(run(&revokes_21, &checked)),
        why_err(stapled(
            Reason::OcspResponse(OcspRefusal::Responder(Reason::Revoked.into())),
            crate::ChainIndex(0),
            crate::OcspIndex(0)
        ))
    );
    run(&revokes_21, &exempt).unwrap();
    run(&revokes_21, &direct).unwrap();

    // A critical extension with something in it that nobody here can process refuses the
    // responder, whatever the CRLs say. One that is not critical is as good as none.
    use crate::x509::oid::{ID_PKIX_OCSP_NOCHECK, SUBJECT_ALT_NAME};
    let registered_id = straumr_crypto::der::encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<0x88>(),
        &[0x2b, 6, 1],
    );
    let registered_id = straumr_crypto::der::encode_sequence(&registered_id);
    for (id, value, understood) in [
        (ID_PKIX_OCSP_NOCHECK, vec![5, 0], true),
        (ID_PKIX_OCSP_NOCHECK, vec![0x30, 0], false),
        (ID_PKIX_OCSP_NOCHECK, vec![], false),
        (SUBJECT_ALT_NAME, registered_id, false),
    ] {
        for critical in [false, true] {
            let odd = Extension {
                oid: id.into(),
                critical,
                value: value.clone(),
            };
            let ocsp = staple(Some(&responder_with(21, &[odd])));
            if critical && !understood {
                let refusal = OcspCheckError::ResponderCriticalExtension(id.into());
                let refusal = Reason::OcspResponse(OcspRefusal::Check(refusal));
                for crls in [&CrlStore::new(), &clean, &revokes_21] {
                    let expected = why_err(stapled(
                        refusal.clone(),
                        crate::ChainIndex(0),
                        crate::OcspIndex(0),
                    ));
                    assert_eq!(why(run(crls, &ocsp)), expected);
                }
            } else {
                run(&clean, &ocsp).unwrap();
                assert_eq!(run(&revokes_21, &ocsp).is_ok(), understood);
            }
        }
    }
}
