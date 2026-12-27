//! RFC 5280 §6.1 certificate-policy-tree processing.
//!
//! This implements the `valid_policy_tree` state machine (RFC 5280 §6.1.2 -
//! §6.1.4) used to decide whether a validated certification path satisfies a
//! caller-supplied policy requirement. Even default inputs must process
//! constraints imposed by CAs in the path.
//!
//! The verifier advances one row per edge from anchor to leaf. Nodes borrow
//! OIDs from the decoded candidates, so branches can fork the bounded
//! tree without duplicating certificate or OID contents.
//!
//! Scope / simplifications relative to the full RFC algorithm:
//!   * Policy qualifiers are not surfaced (the parser discards them, and
//!     `CaRole::check_critical_extensions` refuses one that RFC 5280 does not
//!     define in a critical extension); the tree
//!     carries policy OIDs and their expected-policy sets, which is all that
//!     the "is the tree non-empty for the required policies" decision needs.
//!   * `anyPolicy` qualifiers and the special qualifier-propagation rules are
//!     therefore not modeled, but the structural `anyPolicy` handling
//!     (inhibit-any-policy, expansion against the parent's expected set) is.

use super::error::CertificateReason;
use crate::x509::{
    PolicyOid,
    cert::{Policies, PolicyLimits},
};
use alloc::vec::Vec;

static ANY: PolicyOid = PolicyOid::ANY;

/// Test inputs for policy tree processing. Live verification starts
/// unrestricted and enforces every constraint in the path.
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(super) struct PolicyOptions {
    /// The `user-initial-policy-set`. `None` means the special value
    /// `any-policy` (no restriction on acceptable policies). `Some(set)`
    /// restricts the acceptable policies to `set`; an empty `set` means the
    /// caller will accept no policy, which (with explicit policy required)
    /// rejects every chain.
    pub initial_policies: Option<Vec<PolicyOid>>,
    /// `initial-explicit-policy`: when true, the path is required to be valid
    /// for at least one of `initial_policies` - i.e. the policy tree must be
    /// non-empty at the end. This is what makes policy processing
    /// *enforcing*.
    pub require_explicit_policy: bool,
    /// `initial-policy-mapping-inhibit`: when true, policy mapping is
    /// inhibited from the start of the path.
    pub inhibit_policy_mapping: bool,
    /// `initial-any-policy-inhibit`: when true, `anyPolicy` is inhibited from
    /// the start of the path.
    pub inhibit_any_policy: bool,
}

#[cfg(test)]
impl PolicyOptions {
    /// Standard initial inputs with no additional policy requirements.
    pub fn none() -> Self {
        PolicyOptions::default()
    }

    /// Require the path to be valid for at least one policy in `policies`
    /// (`initial-explicit-policy = true`, `user-initial-policy-set =
    /// policies`). An empty `policies` slice means "any policy is acceptable"
    /// is NOT in force - it requires a policy yet accepts none, so every chain
    /// is rejected; pass at least one OID (or `any_policy`) for a useful
    /// constraint.
    pub fn require(policies: &[&PolicyOid]) -> Self {
        PolicyOptions {
            initial_policies: Some(policies.iter().copied().cloned().collect()),
            require_explicit_policy: true,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
        }
    }
}

/// A node in the `valid_policy_tree` (RFC 5280 §6.1.2). Nodes are stored in a
/// flat arena indexed by `usize`; `parent` links to the node's parent (the
/// root nodes created at depth 0 have `parent == usize::MAX`).
#[derive(Clone, Debug)]
struct Node<'a> {
    /// `valid_policy`: the policy OID this node asserts.
    valid_policy: &'a PolicyOid,
    /// `expected_policy_set`: the set of policy OIDs that, in the next
    /// certificate, are considered equivalent to `valid_policy` (RFC 5280
    /// §6.1.2(a)).
    expected_policy_set: Vec<&'a PolicyOid>,
    /// Index of the parent node, or `usize::MAX` for a depth-0 root.
    parent: usize,
    /// Depth in the tree (number of certificates processed when this node was
    /// created). The root nodes are depth 0.
    depth: usize,
}

/// The policy tree: an arena of [`Node`]s. `depth` tracks how many
/// certificates have been processed (the current leaf row of the tree).
#[derive(Clone)]
struct PolicyTree<'a> {
    nodes: Vec<Node<'a>>,
    depth: usize,
}

impl PolicyTree<'_> {
    /// The initial tree (RFC 5280 §6.1.2): a single root node with
    /// `valid_policy = anyPolicy` and `expected_policy_set = { anyPolicy }`.
    fn initial() -> Self {
        PolicyTree {
            nodes: alloc::vec![Node {
                valid_policy: &ANY,
                expected_policy_set: alloc::vec![&ANY],
                parent: usize::MAX,
                depth: 0,
            }],
            depth: 0,
        }
    }

    /// Indices of nodes at the current deepest depth (the "leaves" of the tree
    /// against which the next certificate's policies are matched).
    fn leaf_indices(&self) -> Vec<usize> {
        let d = self.depth;
        (0..self.nodes.len())
            .filter(|&i| self.nodes[i].depth == d)
            .collect()
    }

    /// RFC 5280 §6.1.3(d): prune the tree of any node that has no child once a
    /// certificate row has been processed. Walk from the deepest row upward,
    /// deleting parents whose entire subtree has been removed. We model
    /// deletion by retaining only nodes that are on a path to a current-depth
    /// leaf.
    fn prune(&mut self) {
        // Mark every node reachable upward from a current-depth node.
        let mut keep = alloc::vec![false; self.nodes.len()];
        for i in 0..self.nodes.len() {
            if self.nodes[i].depth == self.depth {
                let mut cur = i;
                while cur != usize::MAX && !keep[cur] {
                    keep[cur] = true;
                    cur = self.nodes[cur].parent;
                }
            }
        }
        // Compact, rebuilding parent indices.
        let mut remap = alloc::vec![usize::MAX; self.nodes.len()];
        let mut new_nodes = Vec::new();
        for (old, node) in self.nodes.drain(..).enumerate() {
            if keep[old] {
                remap[old] = new_nodes.len();
                new_nodes.push(node);
            }
        }
        for node in &mut new_nodes {
            if node.parent != usize::MAX {
                node.parent = remap[node.parent];
            }
        }
        self.nodes = new_nodes;
    }
}

#[derive(Clone)]
pub(super) struct PolicyState<'a> {
    tree: PolicyTree<'a>,
    explicit: u32,
    mapping: u32,
    any: u32,
    max_nodes: usize,
    user_set: Option<&'a [PolicyOid]>,
}

impl<'a> PolicyState<'a> {
    pub fn new(
        #[cfg(test)] opts: &'a PolicyOptions,
        anchor: PolicyLimits,
        max_nodes: usize,
    ) -> Result<Self, CertificateReason> {
        if max_nodes == 0 {
            return Err(CertificateReason::PolicyNodes);
        }
        // RFC 5937 §2 converts field presence at the anchor to a boolean
        // input, even for a positive SkipCerts value. An unrestricted
        // counter need only exceed every possible path length.
        let initial = |required, limit: Option<u32>| {
            if required || limit.is_some() {
                0
            } else {
                u32::MAX
            }
        };
        #[cfg(test)]
        let (explicit, mapping, any, user_set) = (
            opts.require_explicit_policy,
            opts.inhibit_policy_mapping,
            opts.inhibit_any_policy,
            opts.initial_policies.as_deref(),
        );
        #[cfg(not(test))]
        let (explicit, mapping, any, user_set) = (false, false, false, None);
        Ok(Self {
            tree: PolicyTree::initial(),
            explicit: initial(explicit, anchor.explicit),
            mapping: initial(mapping, anchor.mapping),
            any: initial(any, anchor.any),
            max_nodes,
            user_set,
        })
    }

    // RFC 5280 §6.1.3(d)-(f). An empty tree can never grow again.
    fn process(&mut self, policies: &'a Policies, rollover: bool) -> Result<(), CertificateReason> {
        if policies.oids.is_empty() {
            self.tree.nodes.clear();
        } else if !self.tree.nodes.is_empty() {
            process_certificate_policies(
                &mut self.tree,
                &policies.oids,
                self.any > 0 || rollover,
                self.max_nodes,
            )?;
            self.tree.prune();
        }
        self.check_explicit()
    }

    fn check_explicit(&self) -> Result<(), CertificateReason> {
        if self.explicit == 0 && self.tree.nodes.is_empty() {
            return Err(CertificateReason::Policy);
        }
        Ok(())
    }

    pub fn intermediate(
        &mut self,
        policies: &'a Policies,
        self_issued: bool,
    ) -> Result<(), CertificateReason> {
        self.process(policies, self_issued)?;
        if !policies.mappings.is_empty() {
            process_mappings(
                &mut self.tree,
                &policies.mappings,
                self.mapping > 0,
                self.max_nodes,
            )?;
        }
        // §6.1.4(h)-(j). Rollover CAs still impose their own limits.
        if !self_issued {
            self.explicit = self.explicit.saturating_sub(1);
            self.mapping = self.mapping.saturating_sub(1);
            self.any = self.any.saturating_sub(1);
        }
        let limits = policies.limits;
        self.explicit = self.explicit.min(limits.explicit.unwrap_or(u32::MAX));
        self.mapping = self.mapping.min(limits.mapping.unwrap_or(u32::MAX));
        self.any = self.any.min(limits.any.unwrap_or(u32::MAX));
        self.check_explicit()
    }

    pub fn finish(&mut self, policies: &'a Policies) -> Result<(), CertificateReason> {
        // The self-issued exceptions never apply to the target. §6.1.5
        // decrements explicit_policy once even for a self-issued leaf.
        self.process(policies, false)?;
        if (self.explicit <= 1 || policies.limits.explicit == Some(0))
            && !has_acceptable_policy(&self.tree, self.user_set)
        {
            return Err(CertificateReason::Policy);
        }
        Ok(())
    }
}

/// RFC 5280 §6.1.3(d), growing the tree one row deeper.
fn process_certificate_policies<'a>(
    tree: &mut PolicyTree<'a>,
    policy_oids: &'a [PolicyOid],
    allow_any: bool,
    max_nodes: usize,
) -> Result<(), CertificateReason> {
    let parent_leaves = tree.leaf_indices();
    let parent_depth = tree.depth;
    let new_depth = parent_depth + 1;

    // Separate anyPolicy from the concrete policies of this cert.
    let has_any = policy_oids.contains(&ANY);

    let mut new_nodes: Vec<Node<'a>> = Vec::new();
    // Bound the row as it grows, accounting for already committed nodes.
    let remaining = max_nodes - tree.nodes.len();

    // (d)(1): for each policy P (not anyPolicy) in certificatePolicies:
    for p in policy_oids.iter().filter(|p| *p != &ANY) {
        // (d)(1)(i): find parent leaf nodes whose expected_policy_set
        // contains P; create a child of each.
        let mut matched = false;
        for &pi in &parent_leaves {
            if tree.nodes[pi].expected_policy_set.contains(&p) {
                matched = true;
                push_node(
                    remaining,
                    &mut new_nodes,
                    Node {
                        valid_policy: p,
                        expected_policy_set: alloc::vec![p],
                        parent: pi,
                        depth: new_depth,
                    },
                )?;
            }
        }
        // (d)(1)(ii): if no node matched and a parent leaf has
        // valid_policy == anyPolicy, create a child of that anyPolicy node.
        if !matched {
            for &pi in &parent_leaves {
                if tree.nodes[pi].valid_policy == &ANY {
                    push_node(
                        remaining,
                        &mut new_nodes,
                        Node {
                            valid_policy: p,
                            expected_policy_set: alloc::vec![p],
                            parent: pi,
                            depth: new_depth,
                        },
                    )?;
                }
            }
        }
    }

    // (d)(2): expand anyPolicy against each parent's expected set.
    if has_any && allow_any {
        for &pi in &parent_leaves {
            for &e in &tree.nodes[pi].expected_policy_set {
                let already = new_nodes
                    .iter()
                    .any(|nn| nn.parent == pi && nn.valid_policy == e);
                if !already {
                    push_node(
                        remaining,
                        &mut new_nodes,
                        Node {
                            valid_policy: e,
                            expected_policy_set: alloc::vec![e],
                            parent: pi,
                            depth: new_depth,
                        },
                    )?;
                }
            }
        }
    }

    // Commit the new row and advance depth.
    for node in new_nodes {
        tree.nodes.push(node);
    }
    tree.depth = new_depth;
    Ok(())
}

/// Appends a node if the row has room within the policy-tree budget.
fn push_node<'a>(
    remaining: usize,
    new_nodes: &mut Vec<Node<'a>>,
    node: Node<'a>,
) -> Result<(), CertificateReason> {
    if new_nodes.len() >= remaining {
        return Err(CertificateReason::PolicyNodes);
    }
    new_nodes.push(node);
    Ok(())
}

/// RFC 5280 §6.1.4(b).
fn process_mappings<'a>(
    tree: &mut PolicyTree<'a>,
    mappings: &'a [(PolicyOid, PolicyOid)],
    allowed: bool,
    max_nodes: usize,
) -> Result<(), CertificateReason> {
    if allowed {
        apply_policy_mappings(tree, mappings, max_nodes)?;
    } else {
        // Mapping is inhibited: RFC 5280 §6.1.4(b)(2) - delete each node
        // of depth i whose valid_policy is an issuerDomainPolicy that is
        // mapped. We prune such nodes from the current leaf row.
        let d = tree.depth;
        let mapped: Vec<&PolicyOid> = mappings.iter().map(|(i, _)| i).collect();
        // Decide which nodes survive, then compact while remapping the
        // surviving nodes' `parent` indices. Without the remap, draining
        // and rebuilding `tree.nodes` shifts positions, so a surviving
        // node's stored `parent` could point at the wrong node (or out of
        // bounds) before `prune()` walks it. This is currently masked only
        // because the dropped nodes always sit in the tail (leaf) row, but
        // we make it robust regardless of where they fall.
        let keep: Vec<bool> = tree
            .nodes
            .iter()
            .map(|node| !(node.depth == d && mapped.contains(&node.valid_policy)))
            .collect();
        let mut remap = alloc::vec![usize::MAX; tree.nodes.len()];
        let mut survive = Vec::new();
        for (old, node) in tree.nodes.drain(..).enumerate() {
            if keep[old] {
                remap[old] = survive.len();
                survive.push(node);
            }
        }
        for node in &mut survive {
            if node.parent != usize::MAX {
                // A surviving node's parent is always itself surviving (we
                // only ever drop leaf-row nodes, which have no children),
                // so the remap entry is valid; fall back to `usize::MAX`
                // defensively if that invariant ever changes.
                node.parent = remap.get(node.parent).copied().unwrap_or(usize::MAX);
            }
        }
        tree.nodes = survive;
        tree.prune();
    }
    Ok(())
}

/// RFC 5280 §6.1.4(b)(1). Group by issuer before editing the row so a
/// synthesized node gets the entire set, even for interleaved mappings.
fn apply_policy_mappings<'a>(
    tree: &mut PolicyTree<'a>,
    mappings: &'a [(PolicyOid, PolicyOid)],
    max_nodes: usize,
) -> Result<(), CertificateReason> {
    use alloc::collections::{BTreeMap, BTreeSet};
    let mut by_issuer = BTreeMap::<&PolicyOid, BTreeSet<&PolicyOid>>::new();
    for (issuer, subject) in mappings {
        by_issuer.entry(issuer).or_default().insert(subject);
    }
    // anyPolicy cannot be mapped, so the sole anyPolicy node, if
    // present, is a child of the previous row's anyPolicy node.
    let mut any_parent = None;
    let mut matched = BTreeSet::new();
    for node in tree.nodes.iter_mut().filter(|n| n.depth == tree.depth) {
        if node.valid_policy == &ANY {
            any_parent = Some(node.parent);
        } else if let Some(subjects) = by_issuer.get(node.valid_policy) {
            node.expected_policy_set = subjects.iter().copied().collect();
            matched.insert(node.valid_policy);
        }
    }
    if let Some(parent) = any_parent {
        for (issuer, subjects) in by_issuer {
            if !matched.contains(issuer) {
                push_node(
                    max_nodes,
                    &mut tree.nodes,
                    Node {
                        valid_policy: issuer,
                        expected_policy_set: subjects.into_iter().collect(),
                        parent,
                        depth: tree.depth,
                    },
                )?;
            }
        }
    }
    Ok(())
}

/// RFC 5280 §6.1.5(g). Only branches reaching the leaf count. Read
/// each branch in the anchor domain (the shallowest concrete policy,
/// before any mappings). Only an all-anyPolicy branch satisfies every
/// requested policy. An empty user set never intersects the tree.
fn has_acceptable_policy(tree: &PolicyTree<'_>, user_set: Option<&[PolicyOid]>) -> bool {
    let Some(set) = user_set else {
        return !tree.nodes.is_empty();
    };
    if set.is_empty() {
        return false;
    }
    tree.leaf_indices().into_iter().any(|mut index| {
        let mut policy = &ANY;
        while index != usize::MAX {
            let node = &tree.nodes[index];
            if node.valid_policy != &ANY {
                policy = node.valid_policy;
            }
            index = node.parent;
        }
        policy == &ANY || set.contains(policy)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_registry::SignaturePolicy;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::AlertDescription;
    use crate::tls::pki::search::{ChainPurpose, CheckTime, Verifier};
    use crate::tls::pki::store::RootCertStore;
    use crate::tls::pki::test_support::validity;
    use crate::tls::refusal::expect::*;
    use crate::x509::extension;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Extension, Time};
    use alloc::vec;
    use alloc::vec::Vec;
    use straumr_crypto::der::{Oid, OidBuf};
    use straumr_crypto::rsa::BoxedRsaPrivateKey;

    // Two example policy OIDs and the CA/B-forum DV policy.
    static P_A: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 1));
    const POLICY_A: &PolicyOid = &P_A; // domain-validated
    static P_B: PolicyOid =
        PolicyOid::from_static(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1));
    const POLICY_B: &PolicyOid = &P_B;
    static P_C: PolicyOid =
        PolicyOid::from_static(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 2));
    const POLICY_C: &PolicyOid = &P_C;

    /// Builds a 2-cert chain `[leaf, intermediate]` + a trust anchor, with the
    /// given extension lists on the intermediate and the leaf. Returns
    /// `(store, chain_der)`.
    fn build_chain(
        int_exts: &[Extension],
        leaf_exts: &[Extension],
    ) -> (RootCertStore, Vec<Vec<u8>>) {
        let root_k = rsa_test_key_a();
        let int_k = rsa_test_key_b();
        let leaf_k = rsa_test_key_b();

        let root_name = DistinguishedName::common_name("Policy Root");
        let int_name = DistinguishedName::common_name("Policy Intermediate");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        // Root (anchor).
        let root = Certificate::self_signed(&root_k, &root_name, &validity(), 1, true).unwrap();

        // Intermediate: CA, signed by root.
        let mut int_all = vec![extension::basic_constraints(true, None).unwrap()];
        int_all.extend_from_slice(int_exts);
        let intermediate = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&root_k),
            &root_name,
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa(int_k.public_key().clone()),
            &validity(),
            2,
            &int_all,
        )
        .unwrap();

        // Leaf: signed by intermediate.
        let mut leaf_all = vec![
            extension::basic_constraints(false, None).unwrap(),
            extension::subject_alt_name(&[crate::x509::GeneralName::Dns("leaf.example".into())])
                .unwrap(),
        ];
        leaf_all.extend_from_slice(leaf_exts);
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&int_k),
            &int_name,
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa(leaf_k.public_key().clone()),
            &validity(),
            3,
            &leaf_all,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = vec![leaf.to_der().to_vec(), intermediate.to_der().to_vec()];
        (store, chain)
    }

    fn verify(
        store: &RootCertStore,
        chain: &[Vec<u8>],
        opts: &PolicyOptions,
    ) -> Result<(), crate::tls::Error> {
        let empty = crate::tls::pki::CrlStore::new();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let policy = SignaturePolicy::modern();
        let mut verifier = Verifier::new(
            store,
            &empty,
            CheckTime::At(&now),
            &policy,
            ChainPurpose::Server,
        );
        verifier.options = opts.clone();
        verifier.verify(chain).map(|_| ())
    }

    fn anchor_with(extra: &[Extension]) -> Vec<u8> {
        let mut extensions = vec![extension::basic_constraints(true, None).unwrap()];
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

    #[test]
    fn anchor_policy_fields_are_initial_flags_and_isolated_per_anchor() {
        let (unrestricted, missing) = build_chain(&[], &[]);
        let concrete = extension::certificate_policies(&[POLICY_A]).unwrap();
        let (_, valid) = build_chain(
            core::slice::from_ref(&concrete),
            core::slice::from_ref(&concrete),
        );
        let (_, wildcard) = build_chain(
            core::slice::from_ref(&concrete),
            &[extension::certificate_policies(&[&ANY]).unwrap()],
        );
        let (_, mapped) = build_chain(
            &[
                concrete,
                extension::policy_mappings(&[(POLICY_A, POLICY_B)]).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_B]).unwrap()],
        );
        let default = PolicyOptions::none();
        let required = PolicyOptions::require(&[POLICY_A]);
        for (mut field, chain, opts) in [
            (
                extension::policy_constraints(Some(9), None).unwrap(),
                &missing,
                &default,
            ),
            (
                extension::policy_constraints(None, Some(9)).unwrap(),
                &mapped,
                &required,
            ),
            (extension::inhibit_any_policy(9), &wildcard, &required),
        ] {
            verify(&unrestricted, chain, opts).unwrap();
            for critical in [true, false] {
                field.critical = critical;
                let mut roots = RootCertStore::new();
                roots
                    .add_der(anchor_with(core::slice::from_ref(&field)))
                    .unwrap();
                assert_eq!(
                    why(verify(&roots, chain, opts)),
                    Fault::from(Reason::Policy)
                );
                verify(&roots, &valid, opts).unwrap();
                // Same subject and key, different local constraints.
                roots.add_der(anchor_with(&[])).unwrap();
                verify(&roots, chain, opts).unwrap();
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
            foreign_qualifier: false,
            limits: PolicyLimits {
                explicit: Some(2),
                mapping: Some(1),
                any: Some(1),
            },
        };
        let mut rekey = Policies {
            oids: vec![PolicyOid::ANY],
            mappings: vec![],
            foreign_qualifier: false,
            limits: PolicyLimits::default(),
        };
        let absent = Policies {
            oids: vec![],
            mappings: vec![],
            foreign_qualifier: false,
            limits: PolicyLimits::default(),
        };
        let opts = PolicyOptions::none();
        let mut prefix = PolicyState::new(&opts, PolicyLimits::default(), 32).unwrap();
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

    #[test]
    fn default_options_allow_absent_policies() {
        let (store, chain) = build_chain(&[], &[]);
        verify(&store, &chain, &PolicyOptions::none()).unwrap();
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
                let (store, chain) =
                    build_chain(core::slice::from_ref(issuer), core::slice::from_ref(leaf));
                let verdict = verify(&store, &chain, &PolicyOptions::require(&[POLICY_A]));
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
            let (store, chain) = build_chain(&[], &extensions);
            let verdict = verify(&store, &chain, &PolicyOptions::none());
            assert_eq!(why(verdict), Fault::at(reason, 0));
        }

        // No strict reader calls such a certificate malformed, so each that goes on to trust
        // one has to refuse it by itself.
        use crate::tls::{ReferenceName, StoreError, config::NameCheck, pki::platform_leaf};
        let name = ReferenceName::parse("leaf.example").unwrap();
        for critical in [false, true] {
            let odd = policies(unknown, &high, critical);
            let (_, chain) = build_chain(&[], core::slice::from_ref(&odd));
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

    #[test]
    fn matching_required_policy_passes() {
        // Both intermediate and leaf assert POLICY_A; requiring POLICY_A
        // succeeds.
        let (store, chain) = build_chain(
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
        );
        verify(&store, &chain, &PolicyOptions::require(&[POLICY_A])).unwrap();
    }

    #[test]
    fn leaf_missing_required_policy_is_rejected() {
        // requireExplicitPolicy is set (via PolicyOptions::require) and the
        // leaf lacks the required policy → empty tree → reject.
        let (store, chain) = build_chain(
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
            &[extension::certificate_policies(&[POLICY_B]).unwrap()],
        );
        assert!(verify(&store, &chain, &PolicyOptions::require(&[POLICY_A])).is_err());
    }

    #[test]
    fn absent_policies_with_explicit_required_is_rejected() {
        // No certificatePolicies at all → tree becomes NULL at the first cert
        // → with explicit policy required, reject.
        let (store, chain) = build_chain(&[], &[]);
        assert!(verify(&store, &chain, &PolicyOptions::require(&[POLICY_A])).is_err());
    }

    #[test]
    fn any_policy_in_chain_satisfies_required_policy() {
        // Intermediate asserts anyPolicy, leaf asserts POLICY_A. Requiring
        // POLICY_A succeeds (anyPolicy expands to cover it).
        let (store, chain) = build_chain(
            &[extension::certificate_policies(&[&ANY]).unwrap()],
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
        );
        verify(&store, &chain, &PolicyOptions::require(&[POLICY_A])).unwrap();
    }

    /// Regression (RFC 5280 §6.1.5(g)(iii)): an `anyPolicy` node at depth 1
    /// must NOT expand to the caller's whole required set - the leaf still
    /// constrains the path. Only an `anyPolicy` node surviving in the *leaf*
    /// row licenses the expansion.
    #[test]
    fn any_policy_at_depth_one_does_not_satisfy_unrelated_policy() {
        // Intermediate asserts anyPolicy, leaf asserts POLICY_A only. The path
        // is valid for POLICY_A, not for POLICY_B.
        let int_exts = [extension::certificate_policies(&[&ANY]).unwrap()];
        let leaf_exts = [extension::certificate_policies(&[POLICY_A]).unwrap()];
        let (store, chain) = build_chain(&int_exts, &leaf_exts);
        assert!(verify(&store, &chain, &PolicyOptions::require(&[POLICY_B])).is_err());
        // ... while the policy the leaf really asserts is still accepted.
        let (store2, chain2) = build_chain(&int_exts, &leaf_exts);
        verify(&store2, &chain2, &PolicyOptions::require(&[POLICY_A])).unwrap();
    }

    /// The converse: when the whole path (intermediate *and* leaf) asserts
    /// anyPolicy, an anyPolicy node survives in the leaf row and the
    /// user-initial-policy-set is accepted wholesale.
    #[test]
    fn any_policy_through_leaf_expands_to_user_set() {
        let (store, chain) = build_chain(
            &[extension::certificate_policies(&[&ANY]).unwrap()],
            &[extension::certificate_policies(&[&ANY]).unwrap()],
        );
        verify(&store, &chain, &PolicyOptions::require(&[POLICY_B])).unwrap();
    }

    /// Regression (RFC 5280 §6.1.5(a)): the wrap-up decrement of
    /// `explicit_policy` was missing, so a `requireExplicitPolicy = 1` on the
    /// last intermediate - which constrains exactly the leaf - never reached 0
    /// and the requirement was silently dropped.
    #[test]
    fn require_explicit_policy_one_applies_to_the_leaf() {
        let opts = PolicyOptions {
            initial_policies: Some(vec![POLICY_A.clone()]),
            require_explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
        };
        // Intermediate: policies A + requireExplicitPolicy = 1 (i.e. "from the
        // next certificate on, a policy is required"). Leaf asserts only
        // POLICY_B → no acceptable policy → reject.
        let (store, chain) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_A]).unwrap(),
                extension::policy_constraints(Some(1), None).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_B]).unwrap()],
        );
        assert!(verify(&store, &chain, &opts).is_err());
        // Same constraint, leaf carries POLICY_A → accepted.
        let (store2, chain2) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_A]).unwrap(),
                extension::policy_constraints(Some(1), None).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
        );
        verify(&store2, &chain2, &opts).unwrap();
    }

    #[test]
    fn inhibit_any_policy_blocks_any_policy_expansion() {
        // initial-any-policy-inhibit = true: anyPolicy is inhibited from the
        // start of the path. The intermediate asserts ONLY anyPolicy, so with
        // anyPolicy inhibited it creates no anyPolicy node; the leaf's
        // concrete POLICY_A then has no parent to attach to → empty tree →
        // reject.
        let int_exts = [extension::certificate_policies(&[&ANY]).unwrap()];
        let leaf_exts = [extension::certificate_policies(&[POLICY_A]).unwrap()];
        let (store, chain) = build_chain(&int_exts, &leaf_exts);
        let mut opts = PolicyOptions::require(&[POLICY_A]);
        opts.inhibit_any_policy = true;
        assert!(verify(&store, &chain, &opts).is_err());
        // Sanity: WITHOUT inhibiting anyPolicy the same shape passes (the
        // intermediate's anyPolicy node lets the leaf's POLICY_A attach).
        let (store2, chain2) = build_chain(&int_exts, &leaf_exts);
        verify(&store2, &chain2, &PolicyOptions::require(&[POLICY_A])).unwrap();
    }

    #[test]
    fn policy_mapping_translates() {
        // Intermediate asserts POLICY_B and maps POLICY_B -> POLICY_C; leaf
        // asserts POLICY_C. A caller requiring POLICY_B is satisfied because
        // the mapping links the issuer-domain POLICY_B to the leaf's POLICY_C.
        let (store, chain) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_B]).unwrap(),
                extension::policy_mappings(&[(POLICY_B, POLICY_C)]).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_C]).unwrap()],
        );
        verify(&store, &chain, &PolicyOptions::require(&[POLICY_B])).unwrap();
        // Requiring POLICY_C is REJECTED: after the mapping, the path is valid
        // for the issuer/anchor-domain policy POLICY_B (which the relying
        // party reasons about); the subject-domain POLICY_C lives only below
        // the mapping and is not what the user-initial-policy-set is matched
        // against (RFC 5280 §6.1.5(g) intersection is in the user domain).
        let (store2, chain2) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_B]).unwrap(),
                extension::policy_mappings(&[(POLICY_B, POLICY_C)]).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_C]).unwrap()],
        );
        assert!(verify(&store2, &chain2, &PolicyOptions::require(&[POLICY_C])).is_err());
    }

    /// Policies are told apart by all of their identifiers, on the way down as well.
    #[test]
    fn policies_with_identifiers_of_any_size() {
        let policies = of_any_size();
        for asserted in &policies {
            let named = extension::certificate_policies(&[asserted]).unwrap();
            let (store, plain) =
                build_chain(core::slice::from_ref(&named), core::slice::from_ref(&named));
            for wanted in &policies {
                let options = PolicyOptions::require(&[wanted]);
                assert_eq!(verify(&store, &plain, &options).is_ok(), wanted == asserted);
                // The leaf has what the issuer's own policy is mapped to, or another.
                let (store, mapped) = build_chain(
                    &[
                        extension::certificate_policies(&[POLICY_A]).unwrap(),
                        extension::policy_mappings(&[(POLICY_A, asserted)]).unwrap(),
                    ],
                    &[extension::certificate_policies(&[wanted]).unwrap()],
                );
                let options = PolicyOptions::require(&[POLICY_A]);
                assert_eq!(
                    verify(&store, &mapped, &options).is_ok(),
                    wanted == asserted
                );
            }
        }
    }

    fn of_any_size() -> [PolicyOid; 4] {
        crate::x509::oid::of_any_size().map(PolicyOid::from)
    }

    #[test]
    fn mapping_through_any_policy_preserves_the_issuer_domain() {
        for subject in [POLICY_B, POLICY_C] {
            let (store, chain) = build_chain(
                &[
                    extension::certificate_policies(&[&ANY]).unwrap(),
                    extension::policy_mappings(&[(POLICY_A, POLICY_B), (POLICY_A, POLICY_C)])
                        .unwrap(),
                ],
                &[extension::certificate_policies(&[subject]).unwrap()],
            );
            let mut opts = PolicyOptions::require(&[POLICY_A]);
            verify(&store, &chain, &opts).unwrap();
            // The concrete match takes precedence over anyPolicy fallback.
            assert_eq!(
                why(verify(&store, &chain, &PolicyOptions::require(&[subject]))),
                Fault::from(Reason::Policy)
            );
            opts.inhibit_policy_mapping = true;
            assert_eq!(
                why(verify(&store, &chain, &opts)),
                Fault::from(Reason::Policy)
            );
            opts.initial_policies = Some(vec![subject.clone()]);
            verify(&store, &chain, &opts).unwrap();
        }
    }

    #[test]
    fn mapped_siblings_share_the_tree_cap_and_do_not_duplicate_existing_nodes() {
        let opts = PolicyOptions::require(&[POLICY_A]);
        let policies = Policies {
            oids: vec![PolicyOid::ANY, POLICY_B.clone()],
            mappings: vec![
                (POLICY_A.clone(), POLICY_B.clone()),
                (POLICY_B.clone(), POLICY_C.clone()),
                (POLICY_A.clone(), POLICY_C.clone()),
            ],
            foreign_qualifier: false,
            limits: PolicyLimits::default(),
        };
        let state = |cap| PolicyState::new(&opts, PolicyLimits::default(), cap).unwrap();
        // Root, anyPolicy and B fill three slots. Only A needs a new node.
        assert_eq!(
            state(3).intermediate(&policies, false),
            Err(CertificateReason::PolicyNodes)
        );
        let mut allowed = state(4);
        allowed.intermediate(&policies, false).unwrap();
        assert_eq!(allowed.tree.nodes.len(), 4);
        let sibling = &allowed.tree.nodes[3];
        assert_eq!(sibling.parent, 0);
        assert_eq!(sibling.valid_policy, POLICY_A);
        assert_eq!(sibling.expected_policy_set, [POLICY_B, POLICY_C]);
    }

    #[test]
    fn inhibit_policy_mapping_blocks_translation() {
        // Same mapping shape, but mapping is inhibited from the start. The
        // issuer-domain POLICY_B node is deleted when the mapping would apply,
        // so requiring POLICY_B fails (leaf only carries POLICY_C).
        let (store, chain) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_B]).unwrap(),
                extension::policy_mappings(&[(POLICY_B, POLICY_C)]).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_C]).unwrap()],
        );
        let mut opts = PolicyOptions::require(&[POLICY_B]);
        opts.inhibit_policy_mapping = true;
        assert!(verify(&store, &chain, &opts).is_err());
    }

    #[test]
    fn require_explicit_via_cert_policy_constraints() {
        // No initial explicit-policy requirement, but the intermediate carries
        // policyConstraints{requireExplicitPolicy=0}. The leaf lacks the
        // required policy, so the tree is empty and explicit_policy reaches 0
        // → reject. Caller constrains to POLICY_A.
        let (store, chain) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_A]).unwrap(),
                extension::policy_constraints(Some(0), None).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_B]).unwrap()],
        );
        // Caller only constrains the policy set (no initial explicit policy);
        // the cert's policyConstraints supplies the explicit requirement.
        let opts = PolicyOptions {
            initial_policies: Some(vec![POLICY_A.clone()]),
            require_explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
        };
        assert!(verify(&store, &chain, &opts).is_err());
        // And when the leaf DOES carry POLICY_A, the same constraint passes.
        let (store2, chain2) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_A]).unwrap(),
                extension::policy_constraints(Some(0), None).unwrap(),
            ],
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
        );
        verify(&store2, &chain2, &opts).unwrap();
    }

    #[test]
    fn user_set_disjoint_from_chain_is_rejected() {
        // Chain asserts POLICY_A throughout; caller requires POLICY_C only.
        // No intersection → reject.
        let (store, chain) = build_chain(
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
        );
        assert!(verify(&store, &chain, &PolicyOptions::require(&[POLICY_C])).is_err());
    }

    #[test]
    fn inhibited_mapping_prune_remaps_parent_indices() {
        // Regression: when policyMapping is inhibited, the inhibited-mapping
        // path drains and rebuilds `tree.nodes`. A dropped node that is NOT in
        // the tail position shifts later nodes' positions, so surviving nodes'
        // `parent` indices must be remapped or the subsequent `prune()` walks
        // the wrong parents (or out of bounds).
        //
        // Construct a tree where node 1 (depth 0, a root child) is dropped,
        // node 0 (depth 0) survives and is the parent of node 2 (depth 1).
        // Before the fix, node 2's parent (0) happened to remain valid only by
        // luck; here we force the dropped node to precede a surviving parent so
        // a naive (no-remap) compaction would corrupt the link.
        let mut tree = PolicyTree {
            nodes: vec![
                // 0: surviving depth-0 node (the real parent of node 2).
                Node {
                    valid_policy: POLICY_A,
                    expected_policy_set: vec![POLICY_A],
                    parent: usize::MAX,
                    depth: 0,
                },
                // 1: depth-1 node to be DROPPED (mapped issuerDomainPolicy).
                Node {
                    valid_policy: POLICY_B,
                    expected_policy_set: vec![POLICY_B],
                    parent: 0,
                    depth: 1,
                },
                // 2: depth-1 surviving node whose parent is node 0.
                Node {
                    valid_policy: POLICY_C,
                    expected_policy_set: vec![POLICY_C],
                    parent: 0,
                    depth: 1,
                },
            ],
            depth: 1,
        };

        let mappings = [(POLICY_B.clone(), POLICY_A.clone())];
        process_mappings(&mut tree, &mappings, false, 3).unwrap();

        // Node 0 stays at index 0; old node 2 moves to index 1 and its parent
        // (old 0) must remap to 0 - which it still does here, but the link is
        // now correct *by remap*, not by accident.
        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(tree.nodes[1].valid_policy, POLICY_C);
        assert_eq!(tree.nodes[1].parent, 0);
        assert_eq!(tree.nodes[0].valid_policy, POLICY_A);
        assert_eq!(tree.nodes[0].parent, usize::MAX);

        // prune() must not panic and must keep the surviving depth-1 node and
        // its parent.
        tree.prune();
        assert!(tree.nodes.iter().any(|n| n.valid_policy == POLICY_C));
        assert!(tree.nodes.iter().any(|n| n.valid_policy == POLICY_A));
        for n in &tree.nodes {
            assert!(n.parent == usize::MAX || n.parent < tree.nodes.len());
        }
    }

    #[test]
    fn critical_policy_constraints_apply_with_default_inputs() {
        let crit_pc = {
            let mut e = extension::policy_constraints(Some(0), None).unwrap();
            e.critical = true;
            e
        };
        let (store, chain) = build_chain(
            &[
                extension::certificate_policies(&[POLICY_A]).unwrap(),
                crit_pc.clone(),
            ],
            &[extension::certificate_policies(&[POLICY_A]).unwrap()],
        );
        let (no_policy, missing) = build_chain(&[crit_pc], &[]);
        assert!(verify(&no_policy, &missing, &PolicyOptions::none()).is_err());
        // Default inputs still process critical policy constraints.
        verify(&store, &chain, &PolicyOptions::none()).unwrap();
        // Policy-aware path: processed; chain valid for POLICY_A.
        verify(&store, &chain, &PolicyOptions::require(&[POLICY_A])).unwrap();
    }

    /// Builds `[leaf, int_k, ..., int_1]` - `intermediates` CA certificates
    /// below the anchor, each carrying `int_exts`, and a leaf carrying
    /// `leaf_exts`. All CAs reuse key B (names differ per level), so the
    /// path is signature-valid; only the policy extensions vary.
    fn build_deep_chain(
        intermediates: usize,
        int_exts: &[Extension],
        leaf_exts: &[Extension],
    ) -> (RootCertStore, Vec<Vec<u8>>) {
        let root_k = rsa_test_key_a();
        let ca_b = rsa_test_key_b();
        let root_name = DistinguishedName::common_name("Policy Root");
        let root = Certificate::self_signed(&root_k, &root_name, &validity(), 1, true).unwrap();

        let mut int_all = vec![extension::basic_constraints(true, None).unwrap()];
        int_all.extend_from_slice(int_exts);
        let mut top_down: Vec<Vec<u8>> = Vec::new();
        let mut issuer_name = root_name;
        let mut signer: &BoxedRsaPrivateKey = &root_k;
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
            extension::basic_constraints(false, None).unwrap(),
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

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let mut chain = vec![leaf.to_der().to_vec()];
        chain.extend(top_down.into_iter().rev());
        (store, chain)
    }

    #[test]
    fn depth_limit_reserves_space_for_leaf_and_allows_shorter_paths() {
        let depth = crate::x509::limits::VERIFY_LIMITS.depth;
        let (mut roots, chain) = build_deep_chain(depth, &[], &[]);
        assert_eq!(
            why(verify(&roots, &chain, &PolicyOptions::none())),
            Fault::from(Reason::PathDepth)
        );
        // Trust the topmost intermediate directly, so the remaining
        // path now has exactly the permitted number of certificates.
        roots.add_der(chain.last().unwrap().clone()).unwrap();
        verify(&roots, &chain, &PolicyOptions::none()).unwrap();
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

    /// CVE-2023-0464: every CA asserts `m` policies and maps
    /// each of them to all `m` - the tree then has `m^d` nodes at depth `d`.
    /// With m = 10 a path of three CAs plus the leaf would need
    /// 1 + 10 + 100 + 1000 nodes; the 1000-node cap rejects it (quickly),
    /// while the same construction one level shallower (111 nodes) is
    /// still accepted, so the cap does not trip on moderate fan-out.
    #[test]
    fn exponential_policy_tree_is_capped() {
        let policies = policy_set(10);
        let refs: Vec<&PolicyOid> = policies.iter().collect();
        let pairs: Vec<(&PolicyOid, &PolicyOid)> = refs
            .iter()
            .flat_map(|a| refs.iter().map(move |b| (*a, *b)))
            .collect();
        assert_eq!(pairs.len(), 100);
        let int_exts = [
            extension::certificate_policies(&refs).unwrap(),
            extension::policy_mappings(&pairs).unwrap(),
        ];
        let leaf_exts = [extension::certificate_policies(&refs).unwrap()];

        // 4-cert path: rejected by the node cap.
        let (store, chain) = build_deep_chain(3, &int_exts, &leaf_exts);
        assert_eq!(chain.len(), 4);
        assert_eq!(
            why(verify(&store, &chain, &PolicyOptions::require(&[refs[0]]))),
            Fault::from(Reason::PolicyNodes)
        );

        // 2-cert path (111 nodes): the same policies validate.
        let (store, chain) = build_deep_chain(1, &int_exts, &leaf_exts);
        assert_eq!(chain.len(), 2);
        verify(&store, &chain, &PolicyOptions::require(&[refs[0]])).unwrap();
        let path: Vec<_> = chain
            .iter()
            .map(|der| Certificate::decode_checked(der).unwrap().fields.policies)
            .collect();
        let options = PolicyOptions::require(&[refs[0]]);
        let check = |limit| {
            let mut state = PolicyState::new(&options, PolicyLimits::default(), limit)?;
            state.intermediate(&path[1], false)?;
            state.finish(&path[0])
        };
        assert_eq!(check(110), Err(CertificateReason::PolicyNodes));
        check(111).unwrap();
    }

    /// 20 policies fully cross-mapped is 400 `policyMappings` pairs -
    /// over the per-certificate parse cap - so the chain is rejected at parse
    /// time before any tree is built. The parse caps themselves: 256 entries
    /// accepted, 257 rejected, for both extensions.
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
        let policies = policy_set(20);
        let refs: Vec<&PolicyOid> = policies.iter().collect();
        let pairs: Vec<(&PolicyOid, &PolicyOid)> = refs
            .iter()
            .flat_map(|a| refs.iter().map(move |b| (*a, *b)))
            .collect();
        assert_eq!(pairs.len(), 400);
        let int_exts = [
            extension::certificate_policies(&refs).unwrap(),
            join(
                extension::policy_mappings(&pairs[..200]).unwrap(),
                &extension::policy_mappings(&pairs[200..]).unwrap(),
            ),
        ];
        let leaf_exts = [extension::certificate_policies(&refs).unwrap()];
        let (store, chain) = build_deep_chain(3, &int_exts, &leaf_exts);
        assert_eq!(
            why(verify(&store, &chain, &PolicyOptions::require(&[refs[0]]))),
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
        let many = policy_set(257);
        let many_refs: Vec<&PolicyOid> = many.iter().collect();
        let ok = build(&[extension::certificate_policies(&many_refs[..256]).unwrap()]);
        assert_eq!(ok.certificate_policies().unwrap().unwrap().len(), 256);
        assert_eq!(
            extension::certificate_policies(&many_refs),
            Err(Error::LimitExceeded(ParseLimit::CertificatePolicies))
        );
        let over = build(&[join(
            extension::certificate_policies(&many_refs[..256]).unwrap(),
            &extension::certificate_policies(&many_refs[256..]).unwrap(),
        )]);
        assert_eq!(
            over.certificate_policies().err(),
            Some(Error::LimitExceeded(ParseLimit::CertificatePolicies))
        );

        let map_pairs: Vec<(&PolicyOid, &PolicyOid)> =
            many_refs.iter().map(|p| (*p, many_refs[0])).collect();
        let ok = build(&[extension::policy_mappings(&map_pairs[..256]).unwrap()]);
        assert_eq!(ok.policy_mappings().unwrap().unwrap().len(), 256);
        assert_eq!(
            extension::policy_mappings(&map_pairs),
            Err(TOO_MANY_MAPPINGS)
        );
        let over = build(&[join(
            extension::policy_mappings(&map_pairs[..256]).unwrap(),
            &extension::policy_mappings(&map_pairs[256..]).unwrap(),
        )]);
        assert_eq!(over.policy_mappings().err(), Some(TOO_MANY_MAPPINGS));
    }
}
