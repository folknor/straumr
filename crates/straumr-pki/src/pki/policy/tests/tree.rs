use super::*;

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
        let initial = |limit: Option<crate::x509::CertificateCount>| limit.map_or(u32::MAX, |_| 0);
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
                        let has = |n: &Node<'_>| n.parent == Some(parent) && n.valid == expected;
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
        let issuers: BTreeSet<_> = policies
            .mappings
            .iter()
            .map(PolicyMapping::issuer)
            .collect();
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
            let of_issuer = policies.mappings.iter().filter(|m| m.issuer() == issuer);
            let subjects: Vec<_> = of_issuer.map(PolicyMapping::subject).collect();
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
            if let Some(limit) = limit.map(|n| n.0).filter(|limit| *limit < *counter) {
                *counter = limit;
            }
        }
    }

    /// 6.1.5 (a), (b) and (g), for a user-initial-policy-set of any-policy.
    fn wrap_up(&self, policies: &Policies) -> bool {
        let mut explicit = self.explicit.saturating_sub(1);
        if policies.limits.explicit == Some(crate::x509::CertificateCount(0)) {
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
    advances: u32,
}

impl<'a> Both<'a> {
    fn new(anchor: PolicyLimits) -> Self {
        let (tree, state) = (Tree::new(anchor), PolicyState::new(anchor.into()));
        assert_eq!(tree.row(), state.row);
        Self {
            tree,
            state,
            refused: false,
            advances: 0,
        }
    }

    /// `false` if the state refuses the path. The RFC can take until the last certificate
    /// for that, see [`target`](Self::target).
    fn intermediate(&mut self, policies: &'a Policies, self_issued: bool) -> bool {
        let tree = &mut self.tree;
        self.refused |= !tree.certificate(policies, tree.any > 0 || self_issued);
        tree.prepare(policies, self_issued);
        self.advances += u32::from(!self_issued);
        let holds = self.state.intermediate(policies, self_issued).is_ok();
        if holds {
            let state = &self.state;
            assert!(!self.refused, "{policies:?}");
            assert_eq!(tree.row(), state.row, "{policies:?}");
            assert_eq!(
                [tree.explicit, tree.mapping, tree.any].map(|n| if n == u32::MAX - self.advances {
                    Counter::Unbounded
                } else {
                    Counter::Finite(n)
                }),
                [state.explicit, state.mapping, state.any]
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
            .map(|(_, (issuer, subject))| {
                PolicyMapping::try_from(extension::Mapping { issuer, subject }).unwrap()
            })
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
            for mapping in [None, Some(crate::x509::CertificateCount(0))] {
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
            leaf.limits.explicit = Some(crate::x509::CertificateCount(0));
            leaf
        })
        .collect();
    let mut verdicts = [0; 2];
    for mapping in [None, Some(crate::x509::CertificateCount(0))] {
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
    let mut x = straumr_test_support::random::Stream::seeded(0x5280_5937_u64);
    let mut below = move |n: u64| x.word() % n;
    let mut verdicts = [0; 2];
    for _ in 0..40_000 {
        let mut some = || {
            let mut limit = || {
                (below(2) == 0)
                    .then(|| crate::x509::CertificateCount(u32::try_from(below(4)).unwrap()))
            };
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
            for limit in [
                None,
                Some(crate::x509::CertificateCount(0)),
                Some(crate::x509::CertificateCount(1)),
            ] {
                let mut state = PolicyState::new(PolicyLimits::default().into());
                state.explicit = Counter::Finite(explicit);
                let mut leaf = policies(1, u64::from(!missing), 0);
                leaf.limits.explicit = limit;
                let refused =
                    missing && (explicit < 2 || limit == Some(crate::x509::CertificateCount(0)));
                assert_eq!(
                    state.finish(&leaf).is_err(),
                    refused,
                    "{explicit} {limit:?}"
                );
            }
        }
    }
}
