use super::*;
use crate::Classification;
use crate::pki::search::{ChainPurpose, Verifier};
use crate::pki::store::RootCertStore;
use crate::pki::test_support::{now, policy, validity};
use crate::refusal::expect::*;
use crate::x509::extension;
use crate::x509::{CertSigner, Certificate, DistinguishedName, Extension};
use alloc::vec;
use straumr_crypto::der::{Oid, OidBuf};
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_test_crypto::{rsa_test_key_a, rsa_test_key_b};

static ANY: PolicyOid = PolicyOid::ANY;
// Two example policy OIDs and the CA/B-forum DV policy.
static P_A: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 1));
const POLICY_A: &PolicyOid = &P_A; // domain-validated
static P_B: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1));
const POLICY_B: &PolicyOid = &P_B;
static P_C: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 2));
const POLICY_C: &PolicyOid = &P_C;

/// A chain `[leaf, intermediate]` below the anchor of [`roots`], with these extensions on
/// the intermediate and the leaf.
fn build_chain(int_exts: &[Extension], leaf_exts: &[Extension]) -> Vec<Vec<u8>> {
    build_deep_chain(1, int_exts, leaf_exts)
}

/// An anchor with these extensions.
fn roots(extra: &[Extension]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(anchor_with(extra)).unwrap();
    roots
}

fn verify(roots: &RootCertStore, chain: &[Vec<u8>]) -> Result<(), crate::CertificateError> {
    let crls = crate::pki::CrlStore::new();
    Verifier::new(roots, &crls, &now(), &policy(), ChainPurpose::Server)
        .verify(chain)
        .map(|_| ())
        .map_err(Into::into)
}

fn asserts(policies: &[&PolicyOid]) -> Extension {
    extension::certificate_policies(policies).unwrap()
}

fn maps(pairs: &[(&PolicyOid, &PolicyOid)]) -> Extension {
    extension::policy_mappings(
        &pairs
            .iter()
            .map(|&(issuer, subject)| crate::x509::extension::Mapping { issuer, subject })
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

/// `requireExplicitPolicy` and `inhibitPolicyMapping`.
fn limits(explicit: Option<u32>, mapping: Option<u32>) -> Extension {
    extension::policy_constraints(crate::x509::extension::PolicyCounters {
        require_explicit: explicit.map(crate::x509::CertificateCount),
        inhibit_mapping: mapping.map(crate::x509::CertificateCount),
    })
    .unwrap()
}

fn anchor_with(extra: &[Extension]) -> Vec<u8> {
    let mut extensions = vec![extension::basic_constraints(
        crate::x509::DeclaredRole::Ca { path_len: None },
    )];
    extensions.extend_from_slice(extra);
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("Policy Root");
    certify(&key, &name, &name, &key, 1, &extensions)
}

/// Issuance refuses some of the policy extensions that a verifier has to deal with, so these
/// certificates are signed without its checks.
fn certify(
    signer: &RsaPrivateKey,
    issuer: &DistinguishedName,
    subject: &DistinguishedName,
    key: &RsaPrivateKey,
    serial: u64,
    extensions: &[Extension],
) -> Vec<u8> {
    let key = straumr_crypto::keys::AnyPublicKey::Rsa(key.public_key().clone());
    let signer = CertSigner::Rsa(signer);
    Certificate::fixture_with_extensions(
        &signer,
        issuer,
        subject,
        &key,
        &validity(),
        serial,
        extensions,
    )
    .to_der()
    .to_vec()
}

/// Whatever number is in them, and only for the paths of that anchor.
#[test]
fn anchor_policy_fields_are_initial_flags_and_isolated_per_anchor() {
    let missing = build_chain(&[], &[]);
    let concrete = || asserts(&[POLICY_A]);
    let valid = build_chain(&[concrete()], &[concrete()]);
    let wildcard = build_chain(&[concrete()], &[asserts(&[&ANY])]);
    let mapped = build_chain(
        &[concrete(), maps(&[(POLICY_A, POLICY_B)])],
        &[asserts(&[POLICY_B])],
    );
    let explicit = || limits(Some(9), None);
    for (without, with, chain) in [
        (vec![], vec![explicit()], &missing),
        (vec![explicit()], vec![limits(Some(9), Some(9))], &mapped),
        (
            vec![explicit()],
            vec![
                explicit(),
                extension::inhibit_any_policy(crate::x509::CertificateCount(9)),
            ],
            &wildcard,
        ),
    ] {
        verify(&roots(&without), chain).unwrap();
        for critical in [true, false] {
            let mut with = with.clone();
            for field in &mut with {
                field.critical = critical;
            }
            let mut roots = roots(&with);
            assert_eq!(why(verify(&roots, chain)), Fault::from(Reason::Policy));
            verify(&roots, &valid).unwrap();
            // Same subject and key, different local constraints.
            roots.add_der(anchor_with(&without)).unwrap();
            verify(&roots, chain).unwrap();
        }
    }
}

#[test]
fn malformed_anchor_policy_fields_are_refused_at_insertion() {
    use crate::x509::oid;

    for id in [oid::POLICY_CONSTRAINTS, oid::INHIBIT_ANY_POLICY] {
        let field = Extension {
            oid: id.into(),
            critical: false,
            value: vec![0x30, 0],
        };
        let mut roots = RootCertStore::new();
        assert!(roots.add_der(anchor_with(&[field])).is_err());
        assert!(roots.is_empty());
    }
}

#[test]
fn rollover_preserves_counters_and_applies_its_own_limits() {
    let upper = Policies {
        oids: vec![POLICY_A.clone()],
        mappings: vec![],
        limits: PolicyLimits {
            explicit: Some(crate::x509::CertificateCount(2)),
            mapping: Some(crate::x509::CertificateCount(1)),
            any: Some(crate::x509::CertificateCount(1)),
        },
    };
    let mut rekey = Policies {
        oids: vec![PolicyOid::ANY],
        mappings: vec![],
        limits: PolicyLimits::default(),
    };
    let absent = Policies {
        oids: vec![],
        mappings: vec![],
        limits: PolicyLimits::default(),
    };
    let mut prefix = PolicyState::new(PolicyLimits::default().into());
    prefix.intermediate(&upper, false).unwrap();
    let mut rollover = prefix.clone();
    rollover.intermediate(&rekey, true).unwrap();
    assert_eq!(
        (rollover.explicit, rollover.mapping, rollover.any),
        (Counter::Finite(2), Counter::Finite(1), Counter::Finite(1))
    );
    rollover.finish(&absent).unwrap();
    let mut ordinary = prefix.clone();
    ordinary.intermediate(&rekey, false).unwrap();
    assert_eq!(
        (ordinary.explicit, ordinary.mapping, ordinary.any),
        (Counter::Finite(1), Counter::Finite(0), Counter::Finite(0))
    );
    assert_eq!(ordinary.finish(&absent), Err(CertificateReason::Policy));

    rekey.limits = PolicyLimits {
        explicit: Some(crate::x509::CertificateCount(0)),
        mapping: Some(crate::x509::CertificateCount(0)),
        any: Some(crate::x509::CertificateCount(0)),
    };
    prefix.intermediate(&rekey, true).unwrap();
    assert_eq!(
        (prefix.explicit, prefix.mapping, prefix.any),
        (Counter::Finite(0), Counter::Finite(0), Counter::Finite(0))
    );
    // Even inhibited anyPolicy expands on a self-issued CA, never on the target.
    prefix.intermediate(&rekey, true).unwrap();
    assert_eq!(prefix.finish(&rekey), Err(CertificateReason::Policy));
}

/// RFC 5280 §4.2.1.4: a critical extension with a qualifier that cannot be
/// interpreted MUST be rejected, on an issuer as on the leaf.
#[test]
fn an_unknown_qualifier_is_refused_only_in_a_critical_extension() {
    use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, tag};
    let uri = encode_string(tag::TextTag::IA5_STRING, "https://cps.example/");
    // The type of a qualifier that nobody knows can have any tag.
    let high = [0x9f, 0x1f, 1, 0];
    let policies = |qualifier: Oid<'_>, value: &[u8], critical| {
        let qualifier = encode_sequence(&[&encode_oid(qualifier)[..], value].concat());
        let policy = [encode_oid(POLICY_A.oid()), encode_sequence(&qualifier)].concat();
        Extension {
            oid: crate::x509::oid::CERTIFICATE_POLICIES.into(),
            critical,
            value: encode_sequence(&encode_sequence(&policy)),
        }
    };
    let plain = extension::certificate_policies(&[POLICY_A]).unwrap();
    let cps = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 2, 1);
    let unknown = straumr_crypto::oid!(1, 2, 3, 4);
    let id = crate::x509::oid::CERTIFICATE_POLICIES;
    let unsupported = Reason::UnsupportedCritical(id.into());
    let no_tag = crate::x509::Error::Der(straumr_crypto::der::Error::At {
        position: 26,
        expected: None,
        fault: straumr_crypto::der::Fault::HighTag,
    });
    let no_tag = Reason::Malformed(Some(no_tag));
    let [.., long] = crate::x509::oid::of_any_size();
    for (qualifier, value, critical, refused) in [
        (cps, &uri[..], true, None),
        (long.as_oid(), &uri, false, None),
        (long.as_oid(), &uri, true, Some(&unsupported)),
        (unknown, &uri, false, None),
        (unknown, &uri, true, Some(&unsupported)),
        (unknown, &high, false, None),
        (unknown, &high, true, Some(&unsupported)),
        // No type of a known one has such a tag.
        (cps, &high, false, Some(&no_tag)),
        (cps, &high, true, Some(&no_tag)),
    ] {
        let odd = policies(qualifier, value, critical);
        let at_leaf = refused.map(|reason| Fault::at(reason.clone(), crate::ChainIndex(0)));
        let at_issuer = refused.map(|reason| {
            Fault::at(
                Reason::RejectedIssuerCandidate(reason.clone().into()),
                crate::ChainIndex(1),
            )
        });
        for (issuer, leaf, fault) in [(&plain, &odd, at_leaf), (&odd, &plain, at_issuer)] {
            let chain = build_chain(core::slice::from_ref(issuer), core::slice::from_ref(leaf));
            let verdict = verify(&roots(&[limits(Some(0), None)]), &chain);
            let Some(fault) = fault else {
                assert_eq!(verdict, Ok(()));
                continue;
            };
            let error = verdict.unwrap_err();
            assert_eq!(error.classification(), Classification::Invalid);
            assert_eq!(why_err(error), fault);
        }
    }

    // The first that cannot be processed is told, in the order of the certificate, and what
    // is wrong with an extension behind comes before either.
    let odd = policies(unknown, &high, true);
    let private = Extension {
        oid: straumr_crypto::oid!(1, 2, 3, 5).into(),
        critical: true,
        value: vec![5, 0],
    };
    let empty = Extension {
        oid: crate::x509::oid::POLICY_CONSTRAINTS.into(),
        critical: true,
        value: encode_sequence(&[]),
    };
    let fault = crate::x509::Fault::EmptyPolicyConstraints;
    for (extensions, reason) in [
        (
            [private.clone(), odd.clone()],
            Reason::UnsupportedCritical(private.oid.as_oid().into()),
        ),
        ([odd.clone(), private], unsupported.clone()),
        (
            [odd, empty],
            Reason::Malformed(Some(crate::x509::Error::Malformed(fault))),
        ),
    ] {
        let verdict = verify(&roots(&[]), &build_chain(&[], &extensions));
        assert_eq!(why(verdict), Fault::at(reason, crate::ChainIndex(0)));
    }

    // No strict reader calls such a certificate malformed, so each that goes on to trust
    // one has to refuse it by itself.
    use crate::{NameCheck, ReferenceName, StoreError, pki::platform_leaf};
    let name = ReferenceName::parse("leaf.example").unwrap();
    for critical in [false, true] {
        let odd = policies(unknown, &high, critical);
        let chain = build_chain(&[], core::slice::from_ref(&odd));
        let leaf = Certificate::from_der(chain[0].clone()).unwrap();
        assert_eq!(leaf.certificate_policies(), Some(vec![POLICY_A.clone()]));
        for check in [NameCheck::Required, NameCheck::Exempt] {
            let refused = platform_leaf(
                &chain[0],
                check.of(&name),
                crate::pki::LeafSource::Peer,
                &crate::signature_registry::SignaturePolicy::modern(),
            )
            .err();
            assert_eq!(
                refused.map(|e| e.reason().clone()),
                critical.then(|| unsupported.clone())
            );
        }
        // An anchor does not process the policies at all if they are critical.
        for odd in [&odd, &policies(cps, &uri, critical)] {
            let added = RootCertStore::new().add_der(anchor_with(core::slice::from_ref(odd)));
            let refused = critical.then(|| StoreError::UnsupportedCritical(id.into()));
            assert_eq!(added.err(), refused);
        }
    }
}

/// What a demand comes to, by the anchor, an issuer or the leaf itself.
#[test]
fn a_demanded_policy_has_to_hold_along_the_whole_path() {
    let (a, b) = (|| asserts(&[POLICY_A]), || asserts(&[POLICY_B]));
    let wild = || asserts(&[&ANY]);
    let explicit = |n| limits(Some(n), None);
    let anchor = || vec![explicit(0)];
    let fan = || maps(&[(POLICY_A, POLICY_B), (POLICY_A, POLICY_C)]);
    let critical = |mut extension: Extension| {
        extension.critical = true;
        extension
    };
    for (case, (anchor, issuer, leaf, holds)) in [
        // Nobody demands one.
        (vec![], vec![], vec![], true),
        (vec![], vec![a()], vec![b()], true),
        // The anchor does.
        (anchor(), vec![], vec![], false),
        (anchor(), vec![a()], vec![a()], true),
        (anchor(), vec![a()], vec![b()], false),
        (anchor(), vec![a()], vec![], false),
        (anchor(), vec![], vec![a()], false),
        // A policy that comes back below one without any is too late.
        (anchor(), vec![], vec![wild()], false),
        (anchor(), vec![wild()], vec![a()], true),
        (anchor(), vec![wild()], vec![wild()], true),
        (anchor(), vec![a()], vec![wild()], true),
        // An anyPolicy that does not count is no policy.
        (
            vec![
                explicit(0),
                extension::inhibit_any_policy(crate::x509::CertificateCount(0)),
            ],
            vec![wild()],
            vec![a()],
            false,
        ),
        (
            vec![
                explicit(0),
                extension::inhibit_any_policy(crate::x509::CertificateCount(0)),
            ],
            vec![asserts(&[POLICY_A, &ANY])],
            vec![a()],
            true,
        ),
        // One that counted above still takes every concrete policy.
        (
            anchor(),
            vec![
                wild(),
                extension::inhibit_any_policy(crate::x509::CertificateCount(0)),
            ],
            vec![a()],
            true,
        ),
        (
            anchor(),
            vec![
                wild(),
                extension::inhibit_any_policy(crate::x509::CertificateCount(0)),
            ],
            vec![wild()],
            false,
        ),
        // The policy that is mapped does not hold below, and the other does.
        (
            anchor(),
            vec![b(), maps(&[(POLICY_B, POLICY_C)])],
            vec![asserts(&[POLICY_C])],
            true,
        ),
        (
            anchor(),
            vec![b(), maps(&[(POLICY_B, POLICY_C)])],
            vec![b()],
            false,
        ),
        (
            vec![limits(Some(0), Some(0))],
            vec![b(), maps(&[(POLICY_B, POLICY_C)])],
            vec![asserts(&[POLICY_C])],
            false,
        ),
        // What was mapped to is not mapped again by the same certificate.
        (
            anchor(),
            vec![a(), maps(&[(POLICY_A, POLICY_B), (POLICY_B, POLICY_C)])],
            vec![asserts(&[POLICY_C])],
            false,
        ),
        (anchor(), vec![a(), fan()], vec![b()], true),
        (anchor(), vec![wild(), fan()], vec![b()], true),
        (anchor(), vec![wild(), fan()], vec![a()], true),
        // An issuer demands one, from here on or from the leaf on.
        (vec![], vec![explicit(0)], vec![], false),
        (vec![], vec![critical(explicit(0))], vec![], false),
        (vec![], vec![a(), critical(explicit(0))], vec![a()], true),
        (vec![], vec![a(), explicit(0)], vec![b()], false),
        (vec![], vec![a(), explicit(1)], vec![b()], false),
        (vec![], vec![a(), explicit(1)], vec![a()], true),
        (vec![], vec![a(), explicit(2)], vec![b()], true),
        // The leaf does.
        (vec![], vec![a()], vec![b(), explicit(0)], false),
        (vec![], vec![a()], vec![a(), explicit(0)], true),
        (vec![], vec![a()], vec![b(), explicit(1)], true),
    ]
    .into_iter()
    .enumerate()
    {
        let verdict = verify(&roots(&anchor), &build_chain(&issuer, &leaf));
        let expected = (!holds).then(|| Fault::from(Reason::Policy));
        assert_eq!(verdict.err().map(why_err), expected, "case {case}");
    }
}

/// Policies are told apart by all of their identifiers, on the way down as well.
#[test]
fn policies_with_identifiers_of_any_size() {
    let policies = crate::x509::oid::of_any_size().map(PolicyOid::from);
    let roots = roots(&[limits(Some(0), None)]);
    for asserted in &policies {
        for wanted in &policies {
            let leaf = [asserts(&[wanted])];
            let plain = build_chain(&[asserts(&[asserted])], &leaf);
            assert_eq!(verify(&roots, &plain).is_ok(), wanted == asserted);
            // The leaf has what the issuer's own policy is mapped to, or another.
            let mapped = [asserts(&[POLICY_A]), maps(&[(POLICY_A, asserted)])];
            let mapped = build_chain(&mapped, &leaf);
            assert_eq!(verify(&roots, &mapped).is_ok(), wanted == asserted);
        }
    }
}

mod tree;

/// Builds `[leaf, int_k, ..., int_1]` - `intermediates` CA certificates
/// below the anchor of [`roots`], each carrying `int_exts`, and a leaf carrying
/// `leaf_exts`. All CAs reuse key B (names differ per level), so the
/// path is signature-valid; only the policy extensions vary.
fn build_deep_chain(
    intermediates: usize,
    int_exts: &[Extension],
    leaf_exts: &[Extension],
) -> Vec<Vec<u8>> {
    let root_k = rsa_test_key_a();
    let ca_b = rsa_test_key_b();
    let root_name = DistinguishedName::common_name("Policy Root");

    let mut int_all = vec![extension::basic_constraints(
        crate::x509::DeclaredRole::Ca { path_len: None },
    )];
    int_all.extend_from_slice(int_exts);
    let mut top_down: Vec<Vec<u8>> = Vec::new();
    let mut issuer_name = root_name;
    let mut signer: &RsaPrivateKey = &root_k;
    for i in 0..intermediates {
        let name = DistinguishedName::common_name(&alloc::format!("Policy Intermediate {i}"));
        top_down.push(certify(
            signer,
            &issuer_name,
            &name,
            &ca_b,
            2 + i as u64,
            &int_all,
        ));
        issuer_name = name;
        signer = &ca_b;
    }

    let mut leaf_all = vec![
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        extension::subject_alt_name(&[crate::x509::GeneralName::Dns("leaf.example".into())])
            .unwrap(),
    ];
    leaf_all.extend_from_slice(leaf_exts);
    let leaf_name = DistinguishedName::common_name("leaf.example");
    let leaf = certify(signer, &issuer_name, &leaf_name, &ca_b, 100, &leaf_all);

    let mut chain = vec![leaf];
    chain.extend(top_down.into_iter().rev());
    chain
}

mod traversal;

/// `m` distinct test policy OIDs.
fn policy_set(m: u128) -> Vec<PolicyOid> {
    (0..m)
        .map(|i| {
            OidBuf::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 100 + i])
                .unwrap()
                .into()
        })
        .collect()
}

/// CVE-2023-0464: every CA asserts `m` policies and maps each of them to all `m`, so a tree
/// has `m^d` nodes at depth `d`. A row has `m`, and the path is judged like any other.
#[test]
fn policies_that_are_all_mapped_to_each_other_do_not_multiply() {
    let policies = policy_set(16);
    let refs: Vec<&PolicyOid> = policies.iter().collect();
    let pairs: Vec<(&PolicyOid, &PolicyOid)> = refs
        .iter()
        .flat_map(|a| refs.iter().map(move |b| (*a, *b)))
        .collect();
    assert_eq!(pairs.len(), policies.len().pow(2));
    let issuer = [asserts(&refs), maps(&pairs)];
    let roots = roots(&[limits(Some(0), None)]);
    let deepest = crate::pki::limits::VERIFY_LIMITS.depth - 1;
    let chain = build_deep_chain(deepest, &issuer, &[asserts(&refs)]);
    verify(&roots, &chain).unwrap();
    let stranger = build_deep_chain(deepest, &issuer, &[asserts(&[POLICY_A])]);
    assert_eq!(why(verify(&roots, &stranger)), Fault::from(Reason::Policy));

    let issuer = Certificate::decode_checked(&chain[1]).unwrap().fields;
    let mut state = PolicyState::new(PolicyLimits::default().into());
    for _ in 0..deepest {
        state.intermediate(&issuer.policies, false).unwrap();
        assert_eq!(state.row, Row::Concrete(policies.iter().collect()));
    }
}

mod decoding;

#[test]
fn a_saturated_limit_is_still_finite() {
    let mut count = Counter::Unbounded;
    count.advance();
    assert_eq!(count, Counter::Unbounded);
    count.tighten(Some(crate::x509::CertificateCount(u32::MAX)));
    count.advance();
    assert_eq!(count, Counter::Finite(u32::MAX - 1));
}
