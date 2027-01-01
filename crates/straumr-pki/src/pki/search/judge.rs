//! Judge a path one edge at a time, whether discovered here or chosen by a platform.
use super::{Candidate, CandidateId, Issuer, Verifier, work::Work};
use crate::pki::{
    error::{CertificateReason, Fault, OcspRefusal, SignatureFault},
    keys::IssuerKey,
    name_constraints::check_names,
    policy::PolicyState,
    profile::{CertRole, ChainPurpose},
    revocation::{check_revocation, check_staple},
    store::{Grant, TrustAnchor},
    verify::{JudgedLeaf, LeafKind, PeerRole, ValidityCheck, decode_peer},
};
use crate::x509::{
    CaStatus, NameConstraints,
    cert::{CaConstraints, CertificateRef},
};
use alloc::{boxed::Box, vec::Vec};

/// A limit ends the walk even when an earlier response proves a more serious fault.
pub(super) struct StapleFault {
    pub(super) stopped: Fault,
    pub(super) earlier: Option<Box<Fault>>,
}
impl From<Fault> for StapleFault {
    fn from(stopped: Fault) -> Self {
        Self {
            stopped,
            earlier: None,
        }
    }
}
pub(super) enum CompletionError<'a> {
    Edge(&'a Candidate<'a>, Issuer<'a>, Box<StapleFault>),
    Path(Fault),
}
pub(super) enum Step<'a> {
    Leaf(bool),
    Issuer(PathState<'a>),
}
/// RFC 5280 §6.1 state for one prefix. A recursive call borrows the
/// prefix and advances a private copy. Sibling issuers therefore share
/// only immutable certificate data and the verification-wide Work.
#[derive(Clone)]
pub(super) struct PathState<'a> {
    grant: Grant,
    pub(super) crl_checked: usize,
    pub(super) anchor: &'a TrustAnchor,
    /// The intermediates, from the anchor down.
    pub(super) path: Vec<&'a Candidate<'a>>,
    remaining: u32,
    names: Vec<&'a NameConstraints>,
    policies: PolicyState<'a>,
    purpose: ChainPurpose,
}

impl<'a> PathState<'a> {
    fn anchor(
        grant: Grant,
        purpose: ChainPurpose,
        anchor: &'a TrustAnchor,
    ) -> Result<Self, CertificateReason> {
        let mut state = Self {
            grant,
            crl_checked: 0,
            anchor,
            path: Vec::new(),
            remaining: u32::MAX,
            names: Vec::new(),
            policies: PolicyState::new(anchor.policy_limits),
            purpose,
        };
        state.constrain(&anchor.constraints, anchor.names(), CertRole::Anchor)?;
        Ok(state)
    }

    /// For one fixed purpose, intersecting EKUs is a rejection as soon
    /// as any issuer excludes that purpose.
    fn constrain(
        &mut self,
        ca: &'a CaConstraints,
        names: impl IntoIterator<Item = &'a NameConstraints>,
        role: CertRole,
    ) -> Result<(), CertificateReason> {
        if !role.permits_eku(&ca.eku, &self.purpose.required_eku()) {
            return Err(CertificateReason::Purpose);
        }
        if let CaStatus::Ca {
            path_len: Some(limit),
        } = ca.status
        {
            self.remaining = self.remaining.min(limit.0);
        }
        self.names.extend(names);
        Ok(())
    }

    fn descend(
        &self,
        child: &'a Candidate<'a>,
        work: &mut Work,
    ) -> Result<Self, CertificateReason> {
        let mut next = self.clone();
        if !child.cert.self_issued() {
            next.remaining = next
                .remaining
                .checked_sub(1)
                .ok_or(CertificateReason::PathLen)?;
            check_names(&child.cert, &self.names, None, &mut work.comparisons)?;
        }
        let ca = &child.cert.constraints;
        next.constrain(ca, &ca.names, CertRole::Intermediate)?;
        next.policies
            .intermediate(&child.cert.policies, child.cert.self_issued())?;
        next.path.push(child);
        Ok(next)
    }

    fn finish(&self, leaf: &'a Candidate<'a>, work: &mut Work) -> Result<(), CertificateReason> {
        work.close()?;
        check_names(
            &leaf.cert,
            &self.names,
            Some(self.purpose),
            &mut work.comparisons,
        )?;
        self.policies.finish(&leaf.cert.policies)
    }

    /// The certificates of the path from the anchor down to `leaf`, each with
    /// the issuer above it.
    pub(super) fn edges(
        &self,
        leaf: Option<&'a Candidate<'a>>,
    ) -> impl Iterator<Item = (&'a Candidate<'a>, Issuer<'a>)> {
        let issuers = core::iter::once(Issuer::Anchor(self.anchor))
            .chain(self.path.iter().copied().map(Issuer::Intermediate));
        self.path.iter().copied().chain(leaf).zip(issuers)
    }
}

#[cfg(feature = "system-trust")]
impl Verifier<'_> {
    /// Holds a path that somebody else chose to every rule that the search has for one it
    /// finds. Each certificate on it counts: what the search would do without is not left
    /// out, since the other verifier may have accepted the path for that very certificate.
    ///
    /// `path` goes from the leaf up to `anchor`, whose certificate is the last one, and no
    /// certificate is on it twice. The leaf alone is a pin, and whether it can be one is for the
    /// caller to know: the extra roots of `SystemTrust` are all self-issued, and any
    /// of those can (see `search_anchors`). The staples are those of the
    /// chain that was `sent`, which starts with the same leaf, and a fault is laid to a
    /// certificate by its place there. One that the system had from elsewhere has none.
    pub(in crate::pki) fn verify_chosen(
        &self,
        chosen: crate::pki::presentation::SuppliedPath<'_>,
        leaf: JudgedLeaf<'_>,
    ) -> Result<(), Fault> {
        let crate::pki::presentation::SuppliedPath { sent, path, anchor } = chosen;
        let exact = path.len() == 1;
        let below = if exact { path } else { &path[..path.len() - 1] };
        // SuppliedPath already charged every certificate, including the anchor.
        use super::PathHeight;
        let identity = |height: PathHeight| {
            sent.first_sent(&below[height.0])
                .map_or_else(|| CandidateId::from(height), CandidateId::from)
        };
        let mut work = Work::new(self.judgement);
        if !super::fits_path(below.len() - 1) {
            return Err(CertificateReason::PathDepth.into());
        }
        // The platform already checked the leaf profile. The caller's root
        // also requires our own time and trust checks on the very same DER.
        if leaf.parsed.fields.der != below[0] {
            return Err(Fault::at(
                CertificateReason::UnknownIssuer,
                crate::ChainIndex(0),
            ));
        }
        leaf.parsed
            .valid_at(self.rules.time)
            .map_err(|error| Fault::at(error.into(), crate::ChainIndex(0)))?;
        let (target, kind) = self.target(leaf)?;
        let mut candidates = alloc::vec![target];
        candidates[0].staples = sent.staples(&below[0]);
        for (height, der) in below.iter().enumerate().skip(1) {
            let id = identity(PathHeight(height));
            let mut candidate = self
                .intermediate(der, id)
                .map_err(|reason| Fault::at(reason, id.position()))?;
            candidate.staples = sent.staples(der);
            candidates.push(candidate);
        }
        let leaf = &candidates[0];
        let mut state = self.start(leaf, kind, anchor, exact, &mut work)?;
        if !exact {
            let mut issuer = Issuer::Anchor(anchor);
            for child in candidates.iter().rev() {
                if child.cert.issuer_der() != issuer.view().name {
                    return Err(Fault::at(
                        CertificateReason::UnknownIssuer,
                        child.id.position(),
                    ));
                }
                if let Step::Issuer(next) = self.step(&state, issuer, child, &mut work)? {
                    state = next;
                    issuer = Issuer::Intermediate(child);
                }
            }
        }
        self.check_completed(&state, leaf, &mut work)
            .map_err(|error| match error {
                CompletionError::Path(fault) => fault,
                CompletionError::Edge(_, _, fault) => {
                    let StapleFault {
                        mut stopped,
                        earlier,
                    } = *fault;
                    if let Some(previous) = earlier {
                        stopped.remember(*previous);
                    }
                    stopped
                }
            })
    }
}

impl Verifier<'_> {
    pub(super) fn target<'d>(
        &self,
        leaf: JudgedLeaf<'d>,
    ) -> Result<(Candidate<'d>, LeafKind), Fault> {
        let candidate = self
            .candidate(leaf.parsed, CandidateId::Leaf)
            .map_err(|reason| Fault::at(reason, crate::ChainIndex(0)))?;
        Ok((candidate, leaf.kind))
    }

    pub(super) fn intermediate<'d>(
        &self,
        der: &'d [u8],
        id: CandidateId,
    ) -> Result<Candidate<'d>, CertificateReason> {
        let parsed = decode_peer(
            der,
            PeerRole::Intermediate(self.rules.policy, ValidityCheck::At(self.rules.time)),
        )?;
        self.candidate(parsed, id)
    }

    fn candidate<'d>(
        &self,
        parsed: CertificateRef<'d>,
        id: CandidateId,
    ) -> Result<Candidate<'d>, CertificateReason> {
        let CertificateRef {
            fields: cert, key, ..
        } = parsed;
        let key = IssuerKey::new(key);
        let fingerprint = self.rules.distrust.check(cert.der, cert.spki_der(), &key)?;
        Ok(Candidate {
            fingerprint,
            id,
            cert,
            key,
            staples: Vec::new(),
        })
    }

    /// Where every path from `anchor` begins. One that is `exact` is the pinned leaf and
    /// ends there too.
    pub(super) fn start<'a>(
        &'a self,
        leaf: &'a Candidate<'a>,
        kind: LeafKind,
        anchor: &'a TrustAnchor,
        exact: bool,
        work: &mut Work,
    ) -> Result<PathState<'a>, Fault> {
        let grant = anchor
            .grant(exact)
            .ok_or(CertificateReason::ExactAnchorRequired)?;
        if kind == LeafKind::ExactAnchor && grant == Grant::Issue {
            // Of the leaf, whichever certificate led to this anchor.
            return Err(Fault::at(
                CertificateReason::ExactAnchorRequired,
                leaf.id.position(),
            ));
        }
        self.rules.distrust.check_anchor(anchor)?;
        let mut state = PathState::anchor(grant, self.purpose, anchor)?;
        if grant != Grant::Issue {
            // Preserve signature and CRL checks for self-issued pins.
            if grant == Grant::SelfIssuedPin {
                state.crl_checked =
                    usize::from(self.check_edge(leaf, Issuer::Anchor(anchor), work)?);
            }
            state
                .finish(leaf, work)
                .map_err(|reason| Fault::at(reason, leaf.id.position()))?;
        }
        Ok(state)
    }

    /// From `issuer` down to `child`, and the state for what is below that. `None` below
    /// the leaf.
    pub(super) fn step<'a>(
        &self,
        state: &PathState<'a>,
        issuer: Issuer<'a>,
        child: &'a Candidate<'a>,
        work: &mut Work,
    ) -> Result<Step<'a>, Fault> {
        let checked = self.check_edge(child, issuer, work)?;
        if child.id == CandidateId::Leaf {
            state.finish(child, work).map(|()| Step::Leaf(checked))
        } else {
            state.descend(child, work).map(|mut next| {
                next.crl_checked += usize::from(checked);
                Step::Issuer(next)
            })
        }
        .map_err(|reason| Fault::at(reason, child.id.position()))
    }

    fn check_edge(
        &self,
        child: &Candidate<'_>,
        issuer: Issuer<'_>,
        work: &mut Work,
    ) -> Result<bool, Fault> {
        let issuer = issuer.view();
        work.signature(child, issuer.key, self.rules.policy)?
            .map_err(|fault| match fault {
                SignatureFault::Refused(why) => {
                    Fault::signature(why, child.id.position(), issuer.position)
                }
                SignatureFault::Invalid(cause) => Fault::at(
                    CertificateReason::InvalidSignature(Some(cause)),
                    child.id.position(),
                ),
            })?;
        check_revocation(
            (child.cert.issuer(), &child.cert.serial),
            child.id.position(),
            &issuer,
            &self.rules,
            &mut work.signatures,
        )
    }
    /// The checks themselves. With a fault over a response goes the certificate that it
    /// is about and the issuer above.
    pub(super) fn check_completed<'a>(
        &self,
        state: &PathState<'a>,
        leaf: &'a Candidate<'a>,
        work: &mut Work,
    ) -> Result<(), CompletionError<'a>> {
        for (child, issuer) in state.edges(Some(leaf)) {
            // The path of an exact pin ends at the leaf, and the pin of a leaf
            // that a CA issued says nothing about that CA. A response cannot
            // be judged then, and RFC 6066 section 8 has a client refuse one
            // that does not satisfy it. A path through the CA may still judge
            // it. Ignoring the response here would let the pin rescue a
            // leaf after its CA proved it revoked. Even a readable status
            // needs authentication, and the leaf could sign its own.
            let issuer_unknown = state.grant == Grant::ExternalPin;
            match child.staples.first() {
                Some(staple) if issuer_unknown => Err(StapleFault::from(Fault::stapled(
                    CertificateReason::OcspResponse(OcspRefusal::NoIssuer),
                    staple.first,
                    staple.entry,
                ))),
                _ => self.check_staples(child, issuer, work),
            }
            .map_err(|fault| CompletionError::Edge(child, issuer, Box::new(fault)))?;
        }
        match self.refused_issuer(state) {
            None => Ok(()),
            Some(issuer) => {
                let position = match issuer {
                    Issuer::Anchor(_) => None,
                    Issuer::Intermediate(cert) => cert.id.position(),
                };
                let fault = Fault::at(CertificateReason::P256Issuer, position);
                Err(CompletionError::Path(fault))
            }
        }
    }

    /// The issuer nearest to the leaf whose key is not permitted on this path.
    pub(super) fn refused_issuer<'a>(&self, state: &PathState<'a>) -> Option<Issuer<'a>> {
        if state.grant != Grant::Issue {
            return None;
        }
        let anchor = state.anchor;
        let bound = self.issuers.rule(Some(&anchor.cert_sha256));
        state
            .path
            .iter()
            .rev()
            .copied()
            .find(|c| bound.refuses(c.key.key()))
            .map(Issuer::Intermediate)
            .or_else(|| {
                bound
                    .refuses(anchor.key.key())
                    .then_some(Issuer::Anchor(anchor))
            })
    }

    /// All responses of one certificate, for the gravest fault among them
    /// whatever their order.
    fn check_staples(
        &self,
        child: &Candidate<'_>,
        issuer: Issuer<'_>,
        work: &mut Work,
    ) -> Result<(), StapleFault> {
        let issuer = issuer.view();
        let mut verdict: Result<(), Fault> = Ok(());
        for staple in &child.staples {
            let Err(reason) = check_staple(
                staple,
                &child.cert,
                &issuer,
                &self.rules,
                &mut work.signatures,
            ) else {
                continue;
            };
            // A judgement on neither the response nor the certificate.
            if matches!(reason, CertificateReason::Limit(_)) {
                // What an earlier response has shown is known all the same.
                return Err(StapleFault {
                    stopped: reason.into(),
                    earlier: verdict.err().map(Box::new),
                });
            }
            let fault = Fault::stapled(reason, staple.first, staple.entry);
            match &mut verdict {
                Ok(()) => verdict = Err(fault),
                Err(kept) => kept.remember(fault),
            }
        }
        verdict.map_err(Into::into)
    }
}
