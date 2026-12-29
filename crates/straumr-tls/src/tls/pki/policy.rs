//! Whether a path is valid for some certificate policy, where one of its CAs or its
//! anchor demands that (RFC 5280 section 6.1).
//!
//! The RFC grows a tree of policies. Of its inputs, nobody can set the
//! user-initial-policy-set here, so it is always any-policy, and all that is ever asked of
//! the tree is whether it is empty. The nodes of the current depth decide that, and what they
//! expect of the next certificate, whatever is above them. So those are all that is kept, in a
//! [`Row`], which cannot grow beyond what the certificates of the path hold. The tree itself,
//! which the RFC gives as an output, is not made. The tests have it, to compare.
//!
//! With a user-initial-policy-set this would be wrong: two paths with equal rows can come from
//! different policies of the anchor.
//!
//! Qualifiers are not kept. `CaRole::check_critical_extensions` refuses one that RFC 5280 does
//! not define in a critical extension.

use super::error::CertificateReason;
use crate::x509::{
    PolicyOid,
    cert::{Policies, PolicyLimits},
};
use alloc::{collections::BTreeSet, vec::Vec};

/// The nodes of the tree at the depth of the last certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Row<'a> {
    /// There is one for `anyPolicy`. The others beside it make no difference: it takes every
    /// policy that the next certificate asserts, an `anyPolicy` that counts there keeps it, and
    /// no mapping can name it.
    Any,
    /// The policies that the nodes expect next, all together. None is an empty tree, which never
    /// grows again.
    Concrete(BTreeSet<&'a PolicyOid>),
}

impl<'a> Row<'a> {
    fn is_empty(&self) -> bool {
        matches!(self, Self::Concrete(row) if row.is_empty())
    }

    /// The policies of a certificate that find a node to stand below, section 6.1.3 (d)(1).
    fn matched(&self, policies: &'a Policies) -> impl Iterator<Item = &'a PolicyOid> {
        policies.oids.iter().filter(move |&policy| {
            *policy != PolicyOid::ANY
                && match self {
                    Self::Any => true,
                    Self::Concrete(row) => row.contains(policy),
                }
        })
    }

    // None means that every currently expected policy carries forward.
    fn transition(
        &self,
        policies: &'a Policies,
        any_counts: bool,
    ) -> Option<impl Iterator<Item = &'a PolicyOid>> {
        (!(any_counts && has_any(policies))).then(|| self.matched(policies))
    }

    /// Goes on to a certificate with these policies, section 6.1.3 (d) and (e). An `anyPolicy`
    /// among them that `any_counts` stands for everything that was expected, so nothing changes.
    fn advance(&mut self, policies: &'a Policies, any_counts: bool) {
        let next = self
            .transition(policies, any_counts)
            .map(|matches| matches.collect());
        if let Some(row) = next {
            *self = Self::Concrete(row);
        }
    }

    /// Whether anything would be left after [`advance`](Self::advance).
    fn survives(&self, policies: &'a Policies, any_counts: bool) -> bool {
        match self.transition(policies, any_counts) {
            None => !self.is_empty(),
            Some(mut matches) => matches.next().is_some(),
        }
    }

    /// Section 6.1.4 (b), after [`advance`](Self::advance) for the same certificate, so each
    /// policy still stands for itself. The mappings of one certificate hold at the same time:
    /// what one of them leads to is not mapped by another. Neither side can be `anyPolicy`.
    fn map(&mut self, mappings: &'a [(PolicyOid, PolicyOid)], allowed: bool) {
        let Self::Concrete(row) = self else { return };
        let mut subjects = Vec::new();
        if allowed {
            let mapped = mappings.iter().filter(|(issuer, _)| row.contains(issuer));
            subjects.extend(mapped.map(|(_, subject)| subject));
        }
        for (issuer, _) in mappings {
            row.remove(issuer);
        }
        row.extend(subjects);
    }
}

fn has_any(policies: &Policies) -> bool {
    policies.oids.contains(&PolicyOid::ANY)
}

/// What a path has come to with its last certificate.
#[derive(Clone, Debug)]
pub(super) struct PolicyState<'a> {
    row: Row<'a>,
    /// How many more certificates that are not self-issued may come before the path has to be
    /// valid for a policy, before no mapping is allowed, and before `anyPolicy` does not count.
    explicit: u32,
    mapping: u32,
    any: u32,
}

impl<'a> PolicyState<'a> {
    pub fn new(anchor: PolicyLimits) -> Self {
        // RFC 5937 section 2 makes a flag of a field that the anchor has, whatever number is in
        // it. A counter without a limit only has to exceed the length of every path.
        let initial = |limit: Option<u32>| if limit.is_some() { 0 } else { u32::MAX };
        Self {
            row: Row::Any,
            explicit: initial(anchor.explicit),
            mapping: initial(anchor.mapping),
            any: initial(anchor.any),
        }
    }

    pub fn intermediate(
        &mut self,
        policies: &'a Policies,
        self_issued: bool,
    ) -> Result<(), CertificateReason> {
        self.row.advance(policies, self.any > 0 || self_issued);
        self.check_explicit()?;
        self.row.map(&policies.mappings, self.mapping > 0);
        // Section 6.1.4 (h) to (j). Rollover CAs still impose their own limits.
        if !self_issued {
            self.explicit = self.explicit.saturating_sub(1);
            self.mapping = self.mapping.saturating_sub(1);
            self.any = self.any.saturating_sub(1);
        }
        let limits = policies.limits;
        self.explicit = self.explicit.min(limits.explicit.unwrap_or(u32::MAX));
        self.mapping = self.mapping.min(limits.mapping.unwrap_or(u32::MAX));
        self.any = self.any.min(limits.any.unwrap_or(u32::MAX));
        // An empty row stays empty, so no certificate below can put this right.
        self.check_explicit()
    }

    fn check_explicit(&self) -> Result<(), CertificateReason> {
        if self.explicit == 0 && self.row.is_empty() {
            return Err(CertificateReason::Policy);
        }
        Ok(())
    }

    /// The last certificate, sections 6.1.3 (f) and 6.1.5. It is never excepted for being
    /// self-issued, neither from a limit on `anyPolicy` nor from the last step of `explicit`.
    pub fn finish(&self, policies: &'a Policies) -> Result<(), CertificateReason> {
        let demanded = self.explicit <= 1 || policies.limits.explicit == Some(0);
        if demanded && !self.row.survives(policies, self.any > 0) {
            return Err(CertificateReason::Policy);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::AlertDescription;
    use crate::tls::pki::search::{ChainPurpose, Verifier};
    use crate::tls::pki::store::RootCertStore;
    use crate::tls::pki::test_support::{now, policy, validity};
    use crate::tls::refusal::expect::*;
    use crate::x509::extension;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Extension};
    use alloc::vec;
    use straumr_crypto::der::{Oid, OidBuf};
    use straumr_crypto::rsa::RsaPrivateKey;

    static ANY: PolicyOid = PolicyOid::ANY;
    // Two example policy OIDs and the CA/B-forum DV policy.
    static P_A: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 1));
    const POLICY_A: &PolicyOid = &P_A; // domain-validated
    static P_B: PolicyOid =
        PolicyOid::from_static(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1));
    const POLICY_B: &PolicyOid = &P_B;
    static P_C: PolicyOid =
        PolicyOid::from_static(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 2));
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

    fn verify(roots: &RootCertStore, chain: &[Vec<u8>]) -> Result<(), crate::tls::Error> {
        let crls = crate::tls::pki::CrlStore::new();
        Verifier::new(roots, &crls, &now(), &policy(), ChainPurpose::Server)
            .verify(chain)
            .map(|_| ())
    }

    fn asserts(policies: &[&PolicyOid]) -> Extension {
        extension::certificate_policies(policies).unwrap()
    }

    fn maps(pairs: &[(&PolicyOid, &PolicyOid)]) -> Extension {
        extension::policy_mappings(pairs).unwrap()
    }

    /// `requireExplicitPolicy` and `inhibitPolicyMapping`.
    fn limits(explicit: Option<u32>, mapping: Option<u32>) -> Extension {
        extension::policy_constraints(explicit, mapping).unwrap()
    }

    fn anchor_with(extra: &[Extension]) -> Vec<u8> {
        let mut extensions = vec![extension::basic_constraints(
            crate::x509::DeclaredRole::Ca { path_len: None },
        )];
        extensions.extend_from_slice(extra);
        Certificate::self_signed_with_extensions(
            &CertSigner::Rsa(&rsa_test_key_a()),
            &DistinguishedName::common_name("Policy Root"),
            &validity(),
            1,
            &extensions,
        )
        .unwrap()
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
                vec![explicit(), extension::inhibit_any_policy(9)],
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
                explicit: Some(2),
                mapping: Some(1),
                any: Some(1),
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
        let mut prefix = PolicyState::new(PolicyLimits::default());
        prefix.intermediate(&upper, false).unwrap();
        let mut rollover = prefix.clone();
        rollover.intermediate(&rekey, true).unwrap();
        assert_eq!(
            (rollover.explicit, rollover.mapping, rollover.any),
            (2, 1, 1)
        );
        rollover.finish(&absent).unwrap();
        let mut ordinary = prefix.clone();
        ordinary.intermediate(&rekey, false).unwrap();
        assert_eq!(
            (ordinary.explicit, ordinary.mapping, ordinary.any),
            (1, 0, 0)
        );
        assert_eq!(ordinary.finish(&absent), Err(CertificateReason::Policy));

        rekey.limits = PolicyLimits {
            explicit: Some(0),
            mapping: Some(0),
            any: Some(0),
        };
        prefix.intermediate(&rekey, true).unwrap();
        assert_eq!((prefix.explicit, prefix.mapping, prefix.any), (0, 0, 0));
        // Even inhibited anyPolicy expands on a self-issued CA, never on the target.
        prefix.intermediate(&rekey, true).unwrap();
        assert_eq!(prefix.finish(&rekey), Err(CertificateReason::Policy));
    }

    /// RFC 5280 §4.2.1.4: a critical extension with a qualifier that cannot be
    /// interpreted MUST be rejected, on an issuer as on the leaf.
    #[test]
    fn an_unknown_qualifier_is_refused_only_in_a_critical_extension() {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, tag};
        let uri = encode_string(tag::IA5_STRING, "https://cps.example/");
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
        let no_tag = crate::x509::Error::Der(straumr_crypto::der::Error::Malformed);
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
            let at_leaf = refused.map(|reason| Fault::at(reason.clone(), 0));
            let at_issuer = refused
                .map(|reason| Fault::at(Reason::RejectedIssuerCandidate(reason.clone().into()), 1));
            for (issuer, leaf, fault) in [(&plain, &odd, at_leaf), (&odd, &plain, at_issuer)] {
                let chain = build_chain(core::slice::from_ref(issuer), core::slice::from_ref(leaf));
                let verdict = verify(&roots(&[limits(Some(0), None)]), &chain);
                let Some(fault) = fault else {
                    assert_eq!(verdict, Ok(()));
                    continue;
                };
                let error = verdict.unwrap_err();
                assert_eq!(error.alert(), AlertDescription::BadCertificate);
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
            assert_eq!(why(verdict), Fault::at(reason, 0));
        }

        // No strict reader calls such a certificate malformed, so each that goes on to trust
        // one has to refuse it by itself.
        use crate::tls::{ReferenceName, StoreError, config::NameCheck, pki::platform_leaf};
        let name = ReferenceName::parse("leaf.example").unwrap();
        for critical in [false, true] {
            let odd = policies(unknown, &high, critical);
            let chain = build_chain(&[], core::slice::from_ref(&odd));
            let leaf = Certificate::parse_der(&chain[0]).unwrap();
            assert_eq!(
                leaf.certificate_policies(),
                Ok(Some(vec![POLICY_A.clone()]))
            );
            for check in [NameCheck::Required, NameCheck::Exempt] {
                let refused = platform_leaf(&chain[0], &name, check, false).err();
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
                vec![explicit(0), extension::inhibit_any_policy(0)],
                vec![wild()],
                vec![a()],
                false,
            ),
            (
                vec![explicit(0), extension::inhibit_any_policy(0)],
                vec![asserts(&[POLICY_A, &ANY])],
                vec![a()],
                true,
            ),
            // One that counted above still takes every concrete policy.
            (
                anchor(),
                vec![wild(), extension::inhibit_any_policy(0)],
                vec![a()],
                true,
            ),
            (
                anchor(),
                vec![wild(), extension::inhibit_any_policy(0)],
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

    /// The state of RFC 5280 section 6.1.2, with the whole tree and as the text has it: every
    /// node of every depth, and those that were deleted stay in place and are marked.
    #[derive(Clone)]
    struct Tree<'a> {
        nodes: Vec<Node<'a>>,
        depth: usize,
        explicit: u32,
        mapping: u32,
        any: u32,
    }

    #[derive(Clone)]
    struct Node<'a> {
        valid: &'a PolicyOid,
        expected: Vec<&'a PolicyOid>,
        parent: Option<usize>,
        depth: usize,
        deleted: bool,
    }

    impl<'a> Tree<'a> {
        fn new(anchor: PolicyLimits) -> Self {
            let initial = |limit: Option<u32>| limit.map_or(u32::MAX, |_| 0);
            Self {
                nodes: vec![Node {
                    valid: &ANY,
                    expected: vec![&ANY],
                    parent: None,
                    depth: 0,
                    deleted: false,
                }],
                depth: 0,
                explicit: initial(anchor.explicit),
                mapping: initial(anchor.mapping),
                any: initial(anchor.any),
            }
        }

        fn is_null(&self) -> bool {
            self.nodes.iter().all(|node| node.deleted)
        }

        fn at(&self, depth: usize) -> Vec<usize> {
            let there = |&i: &usize| self.nodes[i].depth == depth && !self.nodes[i].deleted;
            (0..self.nodes.len()).filter(there).collect()
        }

        fn child(&mut self, parent: usize, valid: &'a PolicyOid, expected: Vec<&'a PolicyOid>) {
            self.nodes.push(Node {
                valid,
                expected,
                parent: Some(parent),
                depth: self.nodes[parent].depth + 1,
                deleted: false,
            });
        }

        /// 6.1.3 (d)(3): a node above without children goes, until there is none.
        fn prune(&mut self) {
            loop {
                let childless = (0..self.nodes.len()).find(|&i| {
                    let is_child = |n: &Node<'_>| n.parent == Some(i) && !n.deleted;
                    let node = &self.nodes[i];
                    !node.deleted && node.depth < self.depth && !self.nodes.iter().any(is_child)
                });
                match childless {
                    Some(i) => self.nodes[i].deleted = true,
                    None => return,
                }
            }
        }

        /// 6.1.3 (d) to (f).
        fn certificate(&mut self, policies: &'a Policies, any_counts: bool) -> bool {
            let parents = self.at(self.depth);
            self.depth += 1;
            if policies.oids.is_empty() {
                for node in &mut self.nodes {
                    node.deleted = true;
                }
            }
            if !self.is_null() {
                for policy in policies.oids.iter().filter(|p| **p != ANY) {
                    let mut matched = false;
                    for &parent in &parents {
                        if self.nodes[parent].expected.contains(&policy) {
                            matched = true;
                            self.child(parent, policy, vec![policy]);
                        }
                    }
                    for &parent in &parents {
                        if !matched && *self.nodes[parent].valid == ANY {
                            self.child(parent, policy, vec![policy]);
                        }
                    }
                }
                if any_counts && policies.oids.contains(&ANY) {
                    for &parent in &parents {
                        for expected in self.nodes[parent].expected.clone() {
                            let has =
                                |n: &Node<'_>| n.parent == Some(parent) && n.valid == expected;
                            if !self.nodes.iter().any(has) {
                                self.child(parent, expected, vec![expected]);
                            }
                        }
                    }
                }
                self.prune();
            }
            self.explicit > 0 || !self.is_null()
        }

        /// 6.1.4 (b) and (h) to (j).
        fn prepare(&mut self, policies: &'a Policies, self_issued: bool) {
            let row = self.at(self.depth);
            let issuers: BTreeSet<_> = policies.mappings.iter().map(|(issuer, _)| issuer).collect();
            for issuer in issuers {
                let same: Vec<_> = row
                    .iter()
                    .copied()
                    .filter(|&i| self.nodes[i].valid == issuer)
                    .collect();
                if self.mapping == 0 {
                    for i in same {
                        self.nodes[i].deleted = true;
                    }
                    continue;
                }
                let of_issuer = policies.mappings.iter().filter(|(i, _)| i == issuer);
                let subjects: Vec<_> = of_issuer.map(|(_, subject)| subject).collect();
                if same.is_empty() {
                    if let Some(&any) = row.iter().find(|&&i| *self.nodes[i].valid == ANY) {
                        let parent = self.nodes[any].parent.unwrap();
                        self.child(parent, issuer, subjects);
                    }
                } else {
                    for i in same {
                        self.nodes[i].expected = subjects.clone();
                    }
                }
            }
            self.prune();
            if !self_issued {
                for counter in [&mut self.explicit, &mut self.mapping, &mut self.any] {
                    *counter = counter.saturating_sub(1);
                }
            }
            let limits = policies.limits;
            for (counter, limit) in [
                (&mut self.explicit, limits.explicit),
                (&mut self.mapping, limits.mapping),
                (&mut self.any, limits.any),
            ] {
                if let Some(limit) = limit.filter(|limit| *limit < *counter) {
                    *counter = limit;
                }
            }
        }

        /// 6.1.5 (a), (b) and (g), for a user-initial-policy-set of any-policy.
        fn wrap_up(&self, policies: &Policies) -> bool {
            let mut explicit = self.explicit.saturating_sub(1);
            if policies.limits.explicit == Some(0) {
                explicit = 0;
            }
            explicit > 0 || !self.is_null()
        }

        fn row(&self) -> Row<'a> {
            let row = self.at(self.depth);
            if row.iter().any(|&i| *self.nodes[i].valid == ANY) {
                return Row::Any;
            }
            let expected = row.iter().flat_map(|&i| self.nodes[i].expected.iter());
            Row::Concrete(expected.copied().collect())
        }
    }

    /// Both ways to judge the same path.
    #[derive(Clone)]
    struct Both<'a> {
        tree: Tree<'a>,
        state: PolicyState<'a>,
        /// The RFC has refused the path already. The state can only have done so before.
        refused: bool,
    }

    impl<'a> Both<'a> {
        fn new(anchor: PolicyLimits) -> Self {
            let (tree, state) = (Tree::new(anchor), PolicyState::new(anchor));
            assert_eq!(tree.row(), state.row);
            Self {
                tree,
                state,
                refused: false,
            }
        }

        /// `false` if the state refuses the path. The RFC can take until the last certificate
        /// for that, see [`target`](Self::target).
        fn intermediate(&mut self, policies: &'a Policies, self_issued: bool) -> bool {
            let tree = &mut self.tree;
            self.refused |= !tree.certificate(policies, tree.any > 0 || self_issued);
            tree.prepare(policies, self_issued);
            let holds = self.state.intermediate(policies, self_issued).is_ok();
            if holds {
                let state = &self.state;
                assert!(!self.refused, "{policies:?}");
                assert_eq!(tree.row(), state.row, "{policies:?}");
                assert_eq!(
                    (tree.explicit, tree.mapping, tree.any),
                    (state.explicit, state.mapping, state.any)
                );
            }
            holds
        }

        /// The verdict of the RFC on the path that ends with this certificate.
        fn target(&self, policies: &'a Policies) -> bool {
            let mut tree = self.tree.clone();
            let holds = tree.certificate(policies, tree.any > 0) && tree.wrap_up(policies);
            holds && !self.refused
        }

        fn finish(&self, policies: &'a Policies) -> bool {
            let expected = self.target(policies);
            let verdict = self.state.finish(policies);
            assert_eq!(verdict.is_ok(), expected, "{:?} {policies:?}", self.state);
            expected
        }
    }

    const NAMES: [&PolicyOid; 3] = [POLICY_A, POLICY_B, POLICY_C];

    /// The first `count` names and then `anyPolicy` by the bits of `oids`, and the pairs of the
    /// names by those of `mappings`.
    fn policies(count: usize, oids: u64, mappings: u64) -> Policies {
        let has = |bits: u64, bit: usize| bits >> bit & 1 == 1;
        let names = &NAMES[..count];
        let mut chosen = names.to_vec();
        chosen.push(&ANY);
        let pairs = names
            .iter()
            .flat_map(|i| names.iter().map(move |s| (*i, *s)));
        Policies {
            oids: (chosen.into_iter().enumerate())
                .filter(|(bit, _)| has(oids, *bit))
                .map(|(_, policy)| policy.clone())
                .collect(),
            mappings: (pairs.enumerate())
                .filter(|(bit, _)| has(mappings, *bit))
                .map(|(_, (issuer, subject))| (issuer.clone(), subject.clone()))
                .collect(),
            limits: PolicyLimits::default(),
        }
    }

    /// Every set of mappings over three policies, on every row that a certificate can lead to.
    #[test]
    fn a_row_is_mapped_as_the_tree_is() {
        for oids in 0..16 {
            for mappings in 0..512 {
                let certificate = policies(3, oids, mappings);
                for mapping in [None, Some(0)] {
                    let mut both = Both::new(PolicyLimits {
                        mapping,
                        ..PolicyLimits::default()
                    });
                    assert!(both.intermediate(&certificate, false));
                }
            }
        }
    }

    /// Every path of two issuers and a leaf over two policies, with every set of mappings, where
    /// the leaf demands a policy.
    #[test]
    fn a_short_path_is_judged_as_by_the_tree() {
        let issuers: Vec<_> = (0..8)
            .flat_map(|oids| (0..16).map(move |mappings| policies(2, oids, mappings)))
            .collect();
        let leaves: Vec<_> = (0..8)
            .map(|oids| {
                let mut leaf = policies(2, oids, 0);
                leaf.limits.explicit = Some(0);
                leaf
            })
            .collect();
        let mut verdicts = [0; 2];
        for mapping in [None, Some(0)] {
            let start = Both::new(PolicyLimits {
                mapping,
                ..PolicyLimits::default()
            });
            for upper in &issuers {
                let mut above = start.clone();
                assert!(above.intermediate(upper, false));
                for lower in &issuers {
                    let mut both = above.clone();
                    assert!(both.intermediate(lower, false));
                    for leaf in &leaves {
                        verdicts[usize::from(both.finish(leaf))] += 1;
                    }
                }
            }
        }
        assert!(verdicts.iter().all(|&n| n > 10_000), "{verdicts:?}");
    }

    /// Longer paths over three policies with all that enters into them, picked at random.
    #[test]
    fn a_path_with_limits_and_rollovers_is_judged_as_by_the_tree() {
        let mut x = 0x5280_5937_u64;
        let mut below = move |n: u64| straumr_test_support::random::xorshift(&mut x) % n;
        let mut verdicts = [0; 2];
        for _ in 0..40_000 {
            let mut some = || {
                let mut limit = || (below(2) == 0).then(|| u32::try_from(below(4)).unwrap());
                PolicyLimits {
                    explicit: limit(),
                    mapping: limit(),
                    any: limit(),
                }
            };
            let (anchor, limits) = (some(), [some(), some(), some(), some()]);
            // Few policies are mapped, or little would be left of most paths.
            let path = limits.map(|limits| {
                let oids = below(16);
                let mappings = below(512) & below(512) & below(512);
                let certificate = Policies {
                    limits,
                    ..policies(3, oids, mappings)
                };
                (certificate, below(4) == 0)
            });
            let issuers = usize::try_from(below(4)).unwrap();
            let (leaf, _) = &path[3];
            let mut both = Both::new(anchor);
            let mut holds = true;
            for (issuer, self_issued) in &path[..issuers] {
                if holds {
                    holds = both.intermediate(issuer, *self_issued);
                } else {
                    // The tree goes on alone, to be asked at the end.
                    let tree = &mut both.tree;
                    let any_counts = tree.any > 0 || *self_issued;
                    both.refused |= !tree.certificate(issuer, any_counts);
                    tree.prepare(issuer, *self_issued);
                }
            }
            if holds {
                holds = both.finish(leaf);
            } else {
                assert!(!both.target(leaf), "{path:?}");
            }
            verdicts[usize::from(holds)] += 1;
        }
        assert!(verdicts.iter().all(|&n| n > 5_000), "{verdicts:?}");
    }

    /// Only an empty row can fail at the end, and only if the demand is due: by the last step of
    /// the counter, or because the leaf makes it at once.
    #[test]
    fn a_demand_can_become_due_with_the_leaf() {
        for missing in [false, true] {
            for explicit in 0..3 {
                for limit in [None, Some(0), Some(1)] {
                    let mut state = PolicyState::new(PolicyLimits::default());
                    state.explicit = explicit;
                    let mut leaf = policies(1, u64::from(!missing), 0);
                    leaf.limits.explicit = limit;
                    let refused = missing && (explicit < 2 || limit == Some(0));
                    assert_eq!(
                        state.finish(&leaf).is_err(),
                        refused,
                        "{explicit} {limit:?}"
                    );
                }
            }
        }
    }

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
            let cert = Certificate::issue_with_extensions(
                &CertSigner::Rsa(signer),
                &issuer_name,
                &name,
                &straumr_crypto::keys::AnyPublicKey::Rsa(ca_b.public_key().clone()),
                &validity(),
                2 + i as u64,
                &int_all,
            )
            .unwrap();
            top_down.push(cert.to_der().to_vec());
            issuer_name = name;
            signer = &ca_b;
        }

        let mut leaf_all = vec![
            extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
            extension::subject_alt_name(&[crate::x509::GeneralName::Dns("leaf.example".into())])
                .unwrap(),
        ];
        leaf_all.extend_from_slice(leaf_exts);
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Rsa(signer),
            &issuer_name,
            &DistinguishedName::common_name("leaf.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            100,
            &leaf_all,
        )
        .unwrap();

        let mut chain = vec![leaf.to_der().to_vec()];
        chain.extend(top_down.into_iter().rev());
        chain
    }

    #[test]
    fn depth_limit_reserves_space_for_leaf_and_allows_shorter_paths() {
        let depth = crate::x509::limits::VERIFY_LIMITS.depth;
        let chain = build_deep_chain(depth, &[], &[]);
        let mut roots = roots(&[]);
        assert_eq!(why(verify(&roots, &chain)), Fault::from(Reason::PathDepth));
        // Trust the topmost intermediate directly, so the remaining
        // path now has exactly the permitted number of certificates.
        roots.add_der(chain.last().unwrap().clone()).unwrap();
        verify(&roots, &chain).unwrap();
    }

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
        let deepest = crate::x509::limits::VERIFY_LIMITS.depth - 1;
        let chain = build_deep_chain(deepest, &issuer, &[asserts(&refs)]);
        verify(&roots, &chain).unwrap();
        let stranger = build_deep_chain(deepest, &issuer, &[asserts(&[POLICY_A])]);
        assert_eq!(why(verify(&roots, &stranger)), Fault::from(Reason::Policy));

        let issuer = Certificate::decode_checked(&chain[1]).unwrap().fields;
        let mut state = PolicyState::new(PolicyLimits::default());
        for _ in 0..deepest {
            state.intermediate(&issuer.policies, false).unwrap();
            assert_eq!(state.row, Row::Concrete(policies.iter().collect()));
        }
    }

    /// Both builders and readers accept exactly the cap. An intermediate
    /// with one extra mapping fails during parsing, before policy evaluation.
    #[test]
    fn policy_extension_entry_caps() {
        use crate::x509::{Error, ParseLimit};
        use straumr_crypto::der::{Reader, encode_sequence};

        // Exercise the reader independently of the builders' entry caps.
        fn join(mut first: Extension, rest: &Extension) -> Extension {
            assert_eq!(first.oid, rest.oid);
            let a = Reader::only_sequence(&first.value).unwrap();
            let b = Reader::only_sequence(&rest.value).unwrap();
            first.value = encode_sequence(&[a.remaining(), b.remaining()].concat());
            first
        }

        const TOO_MANY_MAPPINGS: Error = Error::LimitExceeded(ParseLimit::PolicyMappings);
        let cap = ParseLimit::PolicyMappings.max();
        assert_eq!(cap, ParseLimit::CertificatePolicies.max());
        // Enough distinct policies to form one more pair than the cap.
        let policies = policy_set((cap.isqrt() + 1) as u128);
        let refs: Vec<&PolicyOid> = policies.iter().collect();
        let pairs: Vec<_> = refs
            .iter()
            .flat_map(|a| refs.iter().map(move |b| (*a, *b)))
            .take(cap + 1)
            .collect();
        assert_eq!(pairs.len(), cap + 1);
        let (allowed, extra) = pairs.split_at(cap);
        let int_exts = [
            extension::certificate_policies(&refs).unwrap(),
            join(
                extension::policy_mappings(allowed).unwrap(),
                &extension::policy_mappings(extra).unwrap(),
            ),
        ];
        let leaf_exts = [extension::certificate_policies(&refs).unwrap()];
        let chain = build_deep_chain(3, &int_exts, &leaf_exts);
        assert_eq!(
            why(verify(&roots(&[]), &chain)),
            Fault::at(
                Reason::RejectedIssuerCandidate(Reason::Malformed(Some(TOO_MANY_MAPPINGS)).into()),
                1
            )
        );

        // Boundary of the parse caps, on a self-signed cert.
        let key = rsa_test_key_a();
        let build = |exts: &[Extension]| {
            Certificate::self_signed_with_extensions(
                &CertSigner::Rsa(&key),
                &DistinguishedName::common_name("Cap Test"),
                &validity(),
                1,
                exts,
            )
            .unwrap()
        };
        let many = policy_set((cap + 1) as u128);
        let many_refs: Vec<&PolicyOid> = many.iter().collect();
        let ok = build(&[extension::certificate_policies(&many_refs[..cap]).unwrap()]);
        assert_eq!(ok.certificate_policies().unwrap().unwrap().len(), cap);
        assert_eq!(
            extension::certificate_policies(&many_refs),
            Err(Error::LimitExceeded(ParseLimit::CertificatePolicies))
        );
        let over = build(&[join(
            extension::certificate_policies(&many_refs[..cap]).unwrap(),
            &extension::certificate_policies(&many_refs[cap..]).unwrap(),
        )]);
        assert_eq!(
            over.certificate_policies().err(),
            Some(Error::LimitExceeded(ParseLimit::CertificatePolicies))
        );

        let map_pairs: Vec<(&PolicyOid, &PolicyOid)> =
            many_refs.iter().map(|p| (*p, many_refs[0])).collect();
        let ok = build(&[extension::policy_mappings(&map_pairs[..cap]).unwrap()]);
        assert_eq!(ok.policy_mappings().unwrap().unwrap().len(), cap);
        assert_eq!(
            extension::policy_mappings(&map_pairs),
            Err(TOO_MANY_MAPPINGS)
        );
        let over = build(&[join(
            extension::policy_mappings(&map_pairs[..cap]).unwrap(),
            &extension::policy_mappings(&map_pairs[cap..]).unwrap(),
        )]);
        assert_eq!(over.policy_mappings().err(), Some(TOO_MANY_MAPPINGS));

        let duplicate = Error::Malformed(crate::x509::Fault::DuplicatePolicy);
        let repeated = vec![many_refs[0]; cap + 1];
        assert_eq!(extension::certificate_policies(&repeated), Err(duplicate));
        let both = build(&[join(
            extension::certificate_policies(&repeated[..1]).unwrap(),
            &extension::certificate_policies(&many_refs[..cap]).unwrap(),
        )]);
        assert_eq!(both.certificate_policies().err(), Some(duplicate));

        let forbidden = Error::Malformed(crate::x509::Fault::MappedFromAnyPolicy);
        let mut invalid = map_pairs.clone();
        invalid[0].0 = &ANY;
        assert_eq!(extension::policy_mappings(&invalid), Err(forbidden));
        let mut first = extension::policy_mappings(&map_pairs[..1]).unwrap();
        first.value = vec![0x30, 12, 0x30, 10, 6, 4, 0x55, 0x1d, 0x20, 0, 6, 2, 42, 3];
        let both = build(&[join(
            first,
            &extension::policy_mappings(&map_pairs[..cap]).unwrap(),
        )]);
        assert_eq!(both.policy_mappings().err(), Some(forbidden));
    }
}
