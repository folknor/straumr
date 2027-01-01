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
//! Qualifiers are not kept. `CertRole::check_critical_extensions` refuses one that RFC 5280 does
//! not define in a critical extension.

use super::error::CertificateReason;
use crate::x509::{
    PolicyOid,
    extension::PolicyMapping,
    extension::{Policies, PolicyLimits},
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
            .map(core::iter::Iterator::collect);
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
    fn map(&mut self, mappings: &'a [PolicyMapping], allowed: bool) {
        let Self::Concrete(row) = self else { return };
        let mut subjects = Vec::new();
        if allowed {
            let mapped = mappings
                .iter()
                .filter(|mapping| row.contains(mapping.issuer()));
            subjects.extend(mapped.map(PolicyMapping::subject));
        }
        for mapping in mappings {
            row.remove(mapping.issuer());
        }
        row.extend(subjects);
    }
}

fn has_any(policies: &Policies) -> bool {
    policies.oids.contains(&PolicyOid::ANY)
}

/// RFC 5937 section 2 uses only the presence of each anchor constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AnchorPolicyFlags {
    explicit: bool,
    mapping: bool,
    any: bool,
}
impl From<PolicyLimits> for AnchorPolicyFlags {
    fn from(l: PolicyLimits) -> Self {
        Self {
            explicit: l.explicit.is_some(),
            mapping: l.mapping.is_some(),
            any: l.any.is_some(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counter {
    Unbounded,
    Finite(u32),
}
impl Counter {
    fn initial(required: bool) -> Self {
        if required {
            Self::Finite(0)
        } else {
            Self::Unbounded
        }
    }
    fn due(self) -> bool {
        self == Self::Finite(0)
    }
    fn advance(&mut self) {
        if let Self::Finite(n) = self {
            *n = n.saturating_sub(1);
        }
    }
    fn tighten(&mut self, limit: Option<crate::x509::CertificateCount>) {
        if let Some(crate::x509::CertificateCount(n)) = limit {
            *self = Self::Finite(match *self {
                Self::Unbounded => n,
                Self::Finite(old) => old.min(n),
            });
        }
    }
}

/// What a path has come to with its last certificate.
#[derive(Clone, Debug)]
pub(super) struct PolicyState<'a> {
    row: Row<'a>,
    /// How many more certificates that are not self-issued may come before the path has to be
    /// valid for a policy, before no mapping is allowed, and before `anyPolicy` does not count.
    explicit: Counter,
    mapping: Counter,
    any: Counter,
}
impl<'a> PolicyState<'a> {
    pub fn new(anchor: AnchorPolicyFlags) -> Self {
        Self {
            row: Row::Any,
            explicit: Counter::initial(anchor.explicit),
            mapping: Counter::initial(anchor.mapping),
            any: Counter::initial(anchor.any),
        }
    }

    pub fn intermediate(
        &mut self,
        policies: &'a Policies,
        self_issued: bool,
    ) -> Result<(), CertificateReason> {
        self.row.advance(policies, !self.any.due() || self_issued);
        self.check_explicit()?;
        self.row.map(&policies.mappings, !self.mapping.due());
        // Section 6.1.4 (h) to (j). Rollover CAs still impose their own limits.
        if !self_issued {
            self.explicit.advance();
            self.mapping.advance();
            self.any.advance();
        }
        let limits = policies.limits;
        self.explicit.tighten(limits.explicit);
        self.mapping.tighten(limits.mapping);
        self.any.tighten(limits.any);
        // An empty row stays empty, so no certificate below can put this right.
        self.check_explicit()
    }

    fn check_explicit(&self) -> Result<(), CertificateReason> {
        if self.explicit.due() && self.row.is_empty() {
            return Err(CertificateReason::Policy);
        }
        Ok(())
    }

    /// The last certificate, sections 6.1.3 (f) and 6.1.5. It is never excepted for being
    /// self-issued, neither from a limit on `anyPolicy` nor from the last step of `explicit`.
    pub fn finish(&self, policies: &'a Policies) -> Result<(), CertificateReason> {
        let demanded = matches!(self.explicit, Counter::Finite(0 | 1))
            || policies.limits.explicit == Some(crate::x509::CertificateCount(0));
        if demanded && !self.row.survives(policies, !self.any.due()) {
            return Err(CertificateReason::Policy);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
