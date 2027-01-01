//! Issuer restrictions during search, including ordering and signature budgets.
use crate::{IssuerPolicy, signature_registry::SignaturePolicy};
use crate::{
    issue::fixtures::CrlFixture,
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, Extension, GeneralName as San, Time,
        extension::*,
    },
    {CertificatePolicy, CrlStore, RootCertStore, pki::test_support::validity, refusal::expect::*},
};
use alloc::{format, vec, vec::Vec};
use straumr_crypto::ec::{CurveId::*, EcdsaPrivateKey};
use straumr_crypto::{ec::CurveId, keys::AnyPublicKey};

/// A name with a key. The name gives the key, unless another is asked for.
#[derive(Clone)]
struct Party {
    name: Name,
    key: EcdsaPrivateKey,
}

fn party(name: &str, curve: CurveId) -> Party {
    named(name, name, curve)
}

fn named(name: &str, seed: &str, curve: CurveId) -> Party {
    let mut rng = straumr_test_crypto::drbg(seed.as_bytes(), b"n");
    Party {
        name: Name::common_name(name),
        key: EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap(),
    }
}

impl Party {
    fn issue(&self, subject: &Self, serial: u64, extensions: &[Extension]) -> Vec<u8> {
        Certificate::fixture(
            &CertSigner::Ecdsa(&self.key),
            &self.name,
            Ok(crate::issue::Profile::from_extensions(
                &subject.name,
                &AnyPublicKey::Ecdsa(subject.key.public_key()),
                &validity(),
                serial,
                extensions,
            )),
        )
        .unwrap()
        .to_der()
        .to_vec()
    }
    fn ca(&self, subject: &Self) -> Vec<u8> {
        self.issue(
            subject,
            2,
            &[basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            })],
        )
    }
    fn root(&self) -> Vec<u8> {
        self.ca(self)
    }
    fn leaf(&self, subject: &Self) -> Vec<u8> {
        self.issue(
            subject,
            7,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                subject_alt_name(&[San::Dns("leaf.example".into())]).unwrap(),
            ],
        )
    }
    fn crl(&self, revoked: Option<u8>) -> Vec<u8> {
        let since = Time::utc(2025, 1, 1, 0, 0, 0);
        let mut list =
            CrlFixture::new(&self.name, 1.into(), since, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
        if let Some(serial) = revoked {
            list.revoke(
                crate::x509::SerialNumber::from_magnitude(&[serial]),
                since,
                None,
            );
        }
        let signed = list.sign(&CertSigner::Ecdsa(&self.key)).unwrap();
        signed.to_der().to_vec()
    }
}

fn policy(issuers: IssuerPolicy, roots: &[Vec<u8>]) -> CertificatePolicy {
    let mut store = RootCertStore::new();
    for root in roots {
        store.add_der(root.clone()).unwrap();
    }
    CertificatePolicy::new(store)
        .with_issuer_policy(issuers)
        .unwrap()
}

fn judge(policy: &CertificatePolicy, sent: &[Vec<u8>]) -> Result<(), crate::CertificateError> {
    policy.verify_server_path(sent, &Time::fixture()).map(drop)
}

/// Whether they hold with P-256 issuers, and the verdict without.
#[track_caller]
fn strictly(roots: &[Vec<u8>], sent: &[Vec<u8>]) -> Result<(), crate::CertificateError> {
    assert_eq!(judge(&policy(IssuerPolicy::default(), roots), sent), Ok(()));
    let refused = judge(&policy(IssuerPolicy::refuse_p256(), roots), sent);
    let nobody = IssuerPolicy::only_private_p256([]);
    assert_eq!(judge(&policy(nobody, roots), sent), refused);
    refused
}

fn issuer(position: Option<crate::ChainIndex>) -> Result<(), crate::CertificateError> {
    Err(Fault::at(Reason::P256Issuer, position).into())
}

#[test]
fn every_issuer_is_judged_and_the_leaf_is_not() {
    let (weak, strong) = (party("weak root", P256), party("strong root", P384));
    let (weak_ca, strong_ca) = (party("weak ca", P256), party("strong ca", P384));
    let leaf = party("leaf", P256);

    // Directly below the anchor, which the peer need not send.
    assert_eq!(strictly(&[strong.root()], &[strong.leaf(&leaf)]), Ok(()));
    assert_eq!(strictly(&[weak.root()], &[weak.leaf(&leaf)]), issuer(None));
    let sent = [weak.leaf(&leaf), weak.root()];
    assert_eq!(strictly(&[weak.root()], &sent), issuer(None));

    for (root, ca, expected) in [
        (&strong, &strong_ca, Ok(())),
        (&strong, &weak_ca, issuer(Some(crate::ChainIndex(1)))),
        (&weak, &strong_ca, issuer(None)),
        // The one nearest to the leaf.
        (&weak, &weak_ca, issuer(Some(crate::ChainIndex(1)))),
    ] {
        let sent = [ca.leaf(&leaf), root.ca(ca)];
        assert_eq!(strictly(&[root.root()], &sent), expected);
    }
    // An anchor that is itself below a P-256 root ends the path.
    let sent = [strong_ca.leaf(&leaf), weak.ca(&strong_ca), weak.root()];
    assert_eq!(strictly(&[weak.ca(&strong_ca)], &sent), Ok(()));
    // P-521 is no weaker than it was.
    let large = party("large root", P521);
    assert_eq!(strictly(&[large.root()], &[large.leaf(&leaf)]), Ok(()));
    // Clients are judged by the same rule.
    let clients = policy(IssuerPolicy::refuse_p256(), &[weak.root()]);
    let now = Time::fixture();
    assert_eq!(
        clients
            .verify_client_chain(&[weak.leaf(&leaf)], &now)
            .map(drop),
        issuer(None)
    );
}

/// Naming an anchor is about everything below that one certificate, and
/// nothing else.
#[test]
fn a_private_authority_is_exempt_only_as_the_named_anchor() {
    let leaf = party("leaf", P256);
    let below = |anchor: &[u8], roots: &[Vec<u8>], sent: &[Vec<u8>]| {
        let private = IssuerPolicy::only_private_p256([crate::CertSha256::of_der(anchor)]);
        judge(&policy(private, roots), sent)
    };
    let (weak, strong) = (party("weak root", P256), party("strong root", P384));
    let ca = party("weak ca", P256);
    for root in [&weak, &strong] {
        let sent = [ca.leaf(&leaf), root.ca(&ca)];
        assert_eq!(below(&root.root(), &[root.root()], &sent), Ok(()));
        assert!(strictly(&[root.root()], &sent).is_err());
    }
    // The same key in another certificate.
    let reissued = weak.issue(
        &weak,
        3,
        &[basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: None,
        })],
    );
    let sent = [weak.leaf(&leaf)];
    assert_eq!(below(&reissued, &[weak.root()], &sent), issuer(None));
    assert_eq!(
        below(&reissued, &[weak.root(), reissued.clone()], &sent),
        Ok(())
    );
    // Named, and an intermediate of somebody else here.
    let cross = strong.ca(&weak);
    let sent = [weak.leaf(&leaf), cross.clone()];
    assert_eq!(
        below(&cross, &[strong.root()], &sent),
        issuer(Some(crate::ChainIndex(1)))
    );
    assert_eq!(below(&cross, core::slice::from_ref(&cross), &sent), Ok(()));
    // It grants no trust.
    let unknown = below(&weak.root(), &[strong.root()], &[weak.leaf(&leaf)]);
    assert_eq!(
        why(unknown),
        Fault::at(Reason::UnknownIssuer, crate::ChainIndex(0))
    );
}

/// A certificate trusted as itself has no issuer, whoever signed it.
#[test]
fn a_pin_is_no_issuer() {
    let (weak, leaf) = (party("weak root", P256), party("leaf", P256));
    for pin in [weak.leaf(&leaf), leaf.leaf(&leaf), leaf.root()] {
        for roots in [vec![pin.clone()], vec![weak.root(), pin.clone()]] {
            assert_eq!(strictly(&roots, core::slice::from_ref(&pin)), Ok(()));
        }
    }
}

#[test]
fn a_refused_path_leaves_another() {
    let (weak, strong) = (party("weak root", P256), party("strong root", P384));
    let (ca, leaf) = (party("ca", P384), party("leaf", P256));
    let twin = named("ca", "twin", P256);
    let above = [weak.ca(&ca), strong.ca(&ca), strong.ca(&twin)];
    let roots = [weak.root(), strong.root()];
    for turn in 0..3 {
        let mut sent = vec![ca.leaf(&leaf)];
        sent.extend(above.iter().cycle().skip(turn).take(3).cloned());
        assert_eq!(strictly(&roots, &sent), Ok(()));
    }
}

/// What is spent on paths that cannot be permitted must not be missing for one
/// that is.
#[test]
fn refused_issuers_cost_the_others_nothing() {
    let (ca, leaf) = (party("ca", P384), party("leaf", P256));
    let strict = |roots: &[Vec<u8>]| policy(IssuerPolicy::refuse_p256(), roots);

    // As many CRLs as there may be signatures, for the refused root.
    let (weak, strong) = (party("weak root", P256), party("strong root", P384));
    let mut crls = CrlStore::new();
    for index in 0..crate::pki::limits::VERIFY_LIMITS.signatures {
        let serial = u8::try_from(index + 100).unwrap();
        crls.add_der(weak.crl(Some(serial))).unwrap();
    }
    let sent = [ca.leaf(&leaf), weak.ca(&ca), strong.ca(&ca)];
    // Control: checking this issuer really would exhaust the allowance.
    let allowed = policy(IssuerPolicy::default(), &[weak.root()]).with_crls(crls.clone());
    assert_eq!(
        why(judge(&allowed, &sent[..2])),
        Fault::from(Reason::Limit(PathLimit::Signatures))
    );
    let both = strict(&[weak.root(), strong.root()]).with_crls(crls);
    assert_eq!(judge(&both, &sent), Ok(()));

    // Roots of one name, each with a certificate for the same CA.
    let mut roots: Vec<_> = (0..7)
        .map(|n| named("root", &format!("root {n}"), P256))
        .collect();
    roots.push(named("root", "root 7", P384));
    let mut sent = vec![ca.leaf(&leaf)];
    sent.extend(roots.iter().map(|root| root.ca(&ca)));
    let roots: Vec<_> = roots.iter().map(Party::root).collect();
    assert_eq!(judge(&strict(&roots), &sent), Ok(()));

    // Reissues of one root, the last of them private.
    let again: Vec<_> = (1..=257)
        .map(|serial| {
            weak.issue(
                &weak,
                serial,
                &[basic_constraints(crate::x509::DeclaredRole::Ca {
                    path_len: None,
                })],
            )
        })
        .collect();
    let private =
        IssuerPolicy::only_private_p256([crate::CertSha256::of_der(again.last().unwrap())]);
    assert_eq!(judge(&policy(private, &again), &[weak.leaf(&leaf)]), Ok(()));
}

/// A refused certificate must not decide which anchor comes first. Here it
/// would be one with as many paths to it as may be tried, which all fail.
#[test]
fn refused_issuers_do_not_change_the_order() {
    let (ca, leaf) = (party("ca", P384), party("leaf", P256));
    let (narrow, wide) = (party("narrow", P384), party("wide", P384));
    let elsewhere = [
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        name_constraints(crate::x509::ConstraintSet {
            permitted: &crate::x509::Subtree::fixture_bases(&[San::Dns(
                "elsewhere.example".into(),
            )]),
            excluded: &[],
        })
        .unwrap(),
    ];
    let roots = [narrow.issue(&narrow, 1, &elsewhere), wide.root()];
    let reissue = |serial| {
        narrow.issue(
            &ca,
            serial,
            &[basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            })],
        )
    };
    let mut sent = vec![
        ca.leaf(&leaf),
        narrow.ca(&named("ca", "weak twin", P256)),
        wide.ca(&ca),
    ];
    sent.extend((10..42).map(reissue));
    for issuers in [
        IssuerPolicy::refuse_p256(),
        // Nor if the good one is exempt: the refused certificate leads there
        // only below the other, which is not.
        IssuerPolicy::only_private_p256([crate::CertSha256::of_der(&roots[1])]),
    ] {
        assert_eq!(judge(&policy(issuers, &roots), &sent), Ok(()));
    }
}

/// A revocation that one response has shown stays, although no work is left for
/// the next.
#[test]
fn a_revocation_outlives_the_allowance() {
    use crate::issue::fixtures::ResponseData;
    use crate::pki::search::{ChainPurpose, Verifier};
    let (weak, leaf) = (party("weak root", P256), party("leaf", P256));
    let sent = vec![weak.leaf(&leaf); 2];
    let of = |der: &[u8]| Certificate::from_der(der.to_vec()).unwrap();
    let since = Time::utc(2025, 1, 1, 0, 0, 0);
    let revoked = ResponseData::revoked(
        &of(&sent[0]),
        &of(&weak.root()),
        since,
        Some(Time::utc(2027, 1, 1, 0, 0, 0)),
        since,
        None,
    )
    .unwrap()
    .sign(&CertSigner::Ecdsa(&weak.key))
    .unwrap();
    let staples = vec![Some(revoked.to_der().to_vec()); 2];
    let mut crls = CrlStore::new();
    for serial in 100..162 {
        crls.add_der(weak.crl(Some(serial))).unwrap();
    }
    // One leaf signature and 62 CRLs leave room for just the first
    // response. With a good first response the limit itself must show.
    let now = Time::fixture();
    let judge_staples = |issuers, responses: &[Option<Vec<u8>>]| {
        let rules = policy(issuers, &[weak.root()]).with_crls(crls.clone());
        Verifier::of(
            &rules.borrowed(),
            &now,
            ChainPurpose::Server,
            crate::pki::Judgement::begin(),
        )
        .presented(&crate::pki::Presentation::fixture(&sent, responses).unwrap())
        .map(|_| ())
        .map_err(crate::CertificateError::from)
    };
    for issuers in [IssuerPolicy::accept_p256(), IssuerPolicy::refuse_p256()] {
        assert_eq!(
            judge_staples(issuers, &staples),
            Err(stapled(
                Reason::Revoked,
                crate::ChainIndex(0),
                crate::OcspIndex(0)
            ))
        );
    }
    let good = ResponseData::good(&of(&sent[0]), &of(&weak.root()), now, None)
        .unwrap()
        .sign(&CertSigner::Ecdsa(&weak.key))
        .unwrap();
    let control = [Some(good.to_der().to_vec()), staples[1].clone()];
    assert_eq!(
        judge_staples(IssuerPolicy::accept_p256(), &control),
        Err(refused(Reason::Limit(PathLimit::Signatures)))
    );

    #[cfg(feature = "system-trust")]
    {
        // The platform chose a path to a supplied root. There are no
        // CRLs here, so spend the allowance on separate chain entries.
        use crate::pki::{Judgement, Presentation};
        let path = [sent[0].clone(), weak.root()];
        let rules = policy(IssuerPolicy::accept_p256(), &path[1..]);
        let trust = rules.borrowed();
        let anchor = trust
            .roots
            .anchors_with_subject(crate::x509::NameRef::from_der(&weak.name.to_der()).unwrap())
            .next()
            .unwrap();
        let chain = vec![sent[0].clone(); 64];
        let mut responses = vec![control[0].clone(); 64];
        responses[62] = staples[0].clone();
        let shown = Presentation::fixture(&chain, &responses).unwrap();
        let path = crate::pki::bounded::Chain::check(path.to_vec(), &shown).unwrap();
        let chosen = shown.supplied(&path, anchor).unwrap();
        let verifier = Verifier::of(&trust, &now, ChainPurpose::Server, Judgement::begin());
        assert_eq!(
            verifier.verify_chosen(
                chosen,
                crate::pki::platform_leaf(
                    &chain[0],
                    crate::ExpectedName::Exempt(
                        &crate::ReferenceName::parse("leaf.example").unwrap()
                    ),
                    crate::pki::LeafSource::Peer,
                    &SignaturePolicy::modern()
                )
                .unwrap()
            ),
            Err(Fault::stapled(
                Reason::Revoked,
                crate::ChainIndex(0),
                crate::OcspIndex(62)
            ))
        );
    }
}

/// Naming a private authority must not cost what holds without it.
#[test]
fn an_exemption_does_not_change_the_order() {
    let (ca, leaf) = (party("ca", P384), party("leaf", P384));
    let (narrow, wide) = (party("narrow", P384), party("wide", P384));
    let elsewhere = [
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        name_constraints(crate::x509::ConstraintSet {
            permitted: &crate::x509::Subtree::fixture_bases(&[San::Dns(
                "elsewhere.example".into(),
            )]),
            excluded: &[],
        })
        .unwrap(),
    ];
    let roots = [narrow.issue(&narrow, 1, &elsewhere), wide.root()];
    let mut sent = vec![ca.leaf(&leaf), wide.ca(&ca)];
    sent.extend((10..42).map(|serial| {
        narrow.issue(
            &ca,
            serial,
            &[basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            })],
        )
    }));
    assert_eq!(strictly(&roots, &sent), Ok(()));
    for root in &roots {
        let private = IssuerPolicy::only_private_p256([crate::CertSha256::of_der(root)]);
        assert_eq!(judge(&policy(private, &roots), &sent), Ok(()));
    }
}

/// The search for the reason leaves out what has nothing to do with it.
#[test]
fn unrelated_anchors_do_not_hide_the_reason() {
    let (ca, leaf) = (party("ca", P256), party("leaf", P256));
    let namesake = named("ca", "namesake", P384);
    let strong = party("strong root", P384);
    let mut roots: Vec<_> = (1..=200)
        .map(|serial| {
            namesake.issue(
                &namesake,
                serial,
                &[basic_constraints(crate::x509::DeclaredRole::Ca {
                    path_len: None,
                })],
            )
        })
        .collect();
    roots.push(strong.root());
    let sent = [ca.leaf(&leaf), strong.ca(&ca)];
    assert_eq!(strictly(&roots, &sent), issuer(Some(crate::ChainIndex(1))));
}

/// The refusal over an issuer is for a path that has nothing else wrong with it.
#[test]
fn the_reason_is_the_issuer_only_if_all_else_holds() {
    let (weak, strong) = (party("weak root", P256), party("strong root", P384));
    let (ca, leaf) = (party("ca", P384), party("leaf", P256));
    let strict = |roots: &[Vec<u8>]| policy(IssuerPolicy::refuse_p256(), roots);

    // Bears the name of the issuer and signed nothing.
    let namesake = named("weak root", "somebody", P256);
    assert_eq!(
        why(judge(&strict(&[namesake.root()]), &[weak.leaf(&leaf)])),
        Fault::at(
            Reason::InvalidSignature(Some(crate::x509::Error::Ec(
                straumr_crypto::ec::VerificationFailed
            ))),
            crate::ChainIndex(0)
        )
    );
    // Revoked as well.
    let mut crls = CrlStore::new();
    crls.add_der(weak.crl(Some(7))).unwrap();
    let revoking = strict(&[weak.root()]).with_crls(crls);
    assert_eq!(
        why(judge(&revoking, &[weak.leaf(&leaf)])),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );
    // One of two ways below the same root is revoked, the leaf below any of
    // more than can be tried.
    let again = |serial| {
        weak.issue(
            &ca,
            serial,
            &[basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            })],
        )
    };
    let mut crls = CrlStore::new();
    crls.add_der(weak.crl(Some(10))).unwrap();
    let sent = [ca.leaf(&leaf), again(10), again(11)];
    let revoking = strict(&[weak.root()]).with_crls(crls);
    assert_eq!(
        why(judge(&revoking, &sent)),
        Fault::at(Reason::Revoked, crate::ChainIndex(1))
    );
    let sent = [ca.leaf(&leaf), again(11), again(10)];
    assert_eq!(
        why(judge(&revoking, &sent)),
        Fault::at(Reason::Revoked, crate::ChainIndex(2))
    );
    let mut crls = CrlStore::new();
    crls.add_der(ca.crl(Some(7))).unwrap();
    let mut sent = vec![ca.leaf(&leaf)];
    sent.extend((10..73).map(again));
    let revoking = strict(&[weak.root()]).with_crls(crls);
    assert_eq!(
        why(judge(&revoking, &sent)),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );

    // Revoked on the path that is permitted, and fine on the other.
    let mut crls = CrlStore::new();
    crls.add_der(strong.crl(Some(2))).unwrap();
    let sent = [ca.leaf(&leaf), weak.ca(&ca), strong.ca(&ca)];
    let both = strict(&[weak.root(), strong.root()]).with_crls(crls);
    assert_eq!(
        why(judge(&both, &sent)),
        Fault::at(Reason::Revoked, crate::ChainIndex(2))
    );

    // Paths that were tried are not tried again. The issuer is found if there
    // is work left to look for it, and otherwise what was found stays.
    let elsewhere = [
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        name_constraints(crate::x509::ConstraintSet {
            permitted: &crate::x509::Subtree::fixture_bases(&[San::Dns(
                "elsewhere.example".into(),
            )]),
            excluded: &[],
        })
        .unwrap(),
    ];
    let roots = [strong.issue(&strong, 1, &elsewhere), weak.root()];
    for (tried, expected) in [
        (31, Fault::at(Reason::P256Issuer, None)),
        (
            32,
            Fault::at(
                Reason::NameConstraint(crate::pki::NameForm::Dns),
                crate::ChainIndex(0),
            ),
        ),
    ] {
        let mut sent = vec![ca.leaf(&leaf)];
        sent.extend((10..10 + tried).map(|serial| {
            strong.issue(
                &ca,
                serial,
                &[basic_constraints(crate::x509::DeclaredRole::Ca {
                    path_len: None,
                })],
            )
        }));
        sent.push(weak.ca(&ca));
        assert_eq!(why(judge(&strict(&roots), &sent)), expected, "{tried}");
    }
}

/// Both routes see the very same leaf, issuing CA, trust anchor and evidence.
#[cfg(feature = "system-trust")]
#[test]
fn searched_and_supplied_paths_agree_on_the_verdict_and_its_position() {
    use crate::issue::fixtures::ResponseData;
    use crate::pki::{
        Judgement, Presentation,
        search::{ChainPurpose, Verifier},
    };
    let root = party("issuer", P384);
    let ca = party("authority", P256);
    let chain = [ca.leaf(&party("leaf", P256)), root.ca(&ca)];
    let anchor_der = [root.root()];
    let now = Time::fixture();
    let leaf = Certificate::from_der(chain[0].clone()).unwrap();
    let authority = Certificate::from_der(chain[1].clone()).unwrap();
    let signer = CertSigner::Ecdsa(&ca.key);
    let good = ResponseData::good(&leaf, &authority, now, None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    let revoked = ResponseData::revoked(&leaf, &authority, now, None, now, None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    let outside = name_constraints(crate::x509::ConstraintSet {
        permitted: &[],
        excluded: &crate::x509::Subtree::fixture_bases(&[San::Dns("leaf.example".into())]),
    })
    .unwrap();
    let limited = [root.issue(
        &root,
        2,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            outside,
        ],
    )];
    let allow = IssuerPolicy::accept_p256;
    for (anchors, issuers, list, staple, expected) in [
        (&anchor_der, allow(), None, None, Ok(())),
        (
            &limited,
            allow(),
            None,
            None,
            Err(refused(Reason::NameConstraint(crate::NameForm::Dns))),
        ),
        (
            &anchor_der,
            IssuerPolicy::refuse_p256(),
            None,
            None,
            issuer(Some(crate::ChainIndex(1))),
        ),
        (
            &anchor_der,
            allow(),
            Some(ca.crl(None)),
            Some(good.to_der()),
            Ok(()),
        ),
        (
            &anchor_der,
            allow(),
            Some(ca.crl(Some(7))),
            None,
            Err(refused(Reason::Revoked)),
        ),
        (
            &anchor_der,
            allow(),
            Some(root.crl(Some(2))),
            None,
            Err(Fault::at(Reason::Revoked, crate::ChainIndex(1)).into()),
        ),
        (
            &anchor_der,
            allow(),
            None,
            Some(revoked.to_der()),
            Err(stapled(
                Reason::Revoked,
                crate::ChainIndex(0),
                crate::OcspIndex(0),
            )),
        ),
    ] {
        let mut crls = CrlStore::new();
        if let Some(list) = list {
            crls.add_der(list).unwrap();
        }
        let rules = policy(issuers, anchors).with_crls(crls);
        let trust = rules.borrowed();
        let anchor = trust
            .roots
            .anchors_with_subject(crate::x509::NameRef::from_der(&root.name.to_der()).unwrap())
            .next()
            .unwrap();
        let responses = [staple.map(<[u8]>::to_vec)];
        let shown = Presentation::fixture(&chain, &responses).unwrap();
        let path = crate::pki::bounded::Chain::check([chain.as_slice(), anchors].concat(), &shown)
            .unwrap();
        let verifier = || Verifier::of(&trust, &now, ChainPurpose::Server, Judgement::begin());
        let searched = verifier()
            .presented(&shown)
            .map(|_| ())
            .map_err(crate::CertificateError::from);
        let judged = crate::pki::platform_leaf(
            &chain[0],
            crate::ExpectedName::Exempt(&crate::ReferenceName::parse("leaf.example").unwrap()),
            crate::pki::LeafSource::Peer,
            &SignaturePolicy::modern(),
        )
        .unwrap();
        let supplied = verifier()
            .verify_chosen(shown.supplied(&path, anchor).unwrap(), judged)
            .map_err(crate::CertificateError::from);
        assert_eq!(searched, expected);
        assert_eq!(supplied, expected);
    }
}
