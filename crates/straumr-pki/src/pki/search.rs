//! Bounded path construction. Each branch shares the same work allowance.
//!
//! An OCSP response can only be authenticated by the issuer it speaks for, and
//! only a complete, checked path says who that is. So the responses the peer
//! stapled are judged where a path would leave the search
//! (`Verifier::complete_path`), each on a certificate of that path against the
//! one a step up. One that does not vouch for its certificate rules the path
//! out, like a CRL, and the search goes on. A response on a certificate that is
//! on no path is not judged: nobody is there to judge it by.
//!
//! The keys of the issuers are judged in the same place, last of all, so no path
//! with one that the `IssuerPolicy` does not permit leaves the search. It is
//! known beforehand which ones those are, and the search first goes only where no
//! path needs them: the work it would spend there is missing for the paths that
//! are permitted. What was left out is looked at if none of those holds, and
//! only to say why.
//!
//! A platform chooses the path itself. Where it accepted one only for a root that the
//! caller supplied, that path is walked here with the same steps (`verify_chosen`), without a search.

mod judge;
pub(super) mod work;
use super::{
    CertificatePolicyRef, Presentation,
    crls::{Lists, StapledCrl},
    error::{CertificateReason, Fault, PathLimit},
    issuers::IssuerPolicy,
    judgement::{Judgement, SearchDetail},
    keys::IssuerKey,
    limits::VERIFY_LIMITS,
    revocation::{IssuerView, Rules, Staple},
    store::{Grant, TrustAnchor},
    verify::{JudgedLeaf, LeafKind, ValidityCheck, VerifiedLeaf},
};
#[cfg(test)]
use super::{CrlStore, DistrustList, RootCertStore};
pub(crate) use crate::pki::profile::ChainPurpose;
#[cfg(test)]
use crate::signature_registry::SignaturePolicy;
use crate::x509::{Time, cert::CertFields};
use alloc::{boxed::Box, vec::Vec};
use judge::{CompletionError, PathState, Step};
use work::Work;

/// Reserve one position for the leaf below all intermediates.
fn fits_path(intermediates: usize) -> bool {
    intermediates < VERIFY_LIMITS.depth
}

/// Identity within this judgement. A platform path position never names a
/// certificate in the peer's presentation, even if the numbers coincide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathHeight(usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateId {
    Leaf,
    Presented(crate::ChainIndex),
    Platform(PathHeight),
}
impl From<PathHeight> for CandidateId {
    fn from(height: PathHeight) -> Self {
        Self::Platform(height)
    }
}
impl From<crate::ChainIndex> for CandidateId {
    fn from(entry: crate::ChainIndex) -> Self {
        match entry {
            crate::ChainIndex(0) => Self::Leaf,
            _ => Self::Presented(entry),
        }
    }
}
impl CandidateId {
    fn position(self) -> Option<crate::ChainIndex> {
        match self {
            Self::Leaf => Some(crate::ChainIndex(0)),
            Self::Presented(entry) => Some(entry),
            Self::Platform(_) => None,
        }
    }
}

struct Candidate<'a> {
    id: CandidateId,
    cert: CertFields<'a>,
    fingerprint: crate::CertSha256,
    key: IssuerKey,
    /// Every response the peer sent with this certificate.
    staples: Vec<Staple>,
}

pub(crate) struct Verifier<'a> {
    rules: Rules<'a>,
    issuers: &'a IssuerPolicy,
    purpose: ChainPurpose,
    judgement: Judgement,
}

impl<'a> Verifier<'a> {
    pub(crate) fn of(
        trust: &CertificatePolicyRef<'a>,
        time: &'a Time,
        purpose: ChainPurpose,
        judgement: Judgement,
    ) -> Self {
        let (policy, issuers) = trust.policies();
        let (roots, crls) = (trust.roots, trust.crls);
        Self {
            rules: Rules {
                roots,
                distrust: trust.distrust,
                crls: Lists::of(crls),
                time,
                policy,
            },
            issuers,
            purpose,
            judgement,
        }
    }

    /// The same, with the CRL that the peer stapled beside the configured ones.
    pub(crate) fn with_stapled_crl(mut self, crl: Option<&'a StapledCrl>) -> Self {
        self.rules.crls = self.rules.crls.with_stapled(crl);
        self
    }
}

#[cfg(test)]
impl<'a> Verifier<'a> {
    /// For tests that are not about issuer keys. Build the real trust request
    /// with the shipped issuer default, so a change to that policy reaches
    /// every path fixture without having to repeat it in each graph.
    pub(crate) fn new(
        roots: &'a RootCertStore,
        crls: &'a CrlStore,
        time: &'a Time,
        policy: &'a SignaturePolicy,
        purpose: ChainPurpose,
    ) -> Self {
        let trust = CertificatePolicyRef::implicit(roots, crls, policy);
        Self::of(&trust, time, purpose, Judgement::begin())
    }

    pub(crate) fn distrusting(mut self, list: &'a DistrustList) -> Self {
        self.rules.distrust = list;
        self
    }
}

/// Evidence and limits specific to exploring alternative paths.
struct Findings<'a> {
    work: &'a mut Work,
    failure: Fault,
    // A staple refusal holds below this exact issuer on every path.
    // Neither a general path constraint nor exhaustion belongs here.
    // Each completed path can add at most one refusal, even for an exact
    // pin. The closure allowance bounds this scan. Insertion order gives
    // the first fault for a repeated edge without a map replacement rule.
    refused: Vec<(CandidateId, IssuerId, Fault)>,
    expansions: usize,
}
impl Findings<'_> {
    fn refuse<G: Goal>(&mut self, fault: Fault, _: G) -> Outcome<G::Found> {
        let limit = matches!(fault.reason, CertificateReason::Limit(_));
        let over = limit || (G::EXPLAIN && fault.reason == CertificateReason::Revoked);
        // Exhausting diagnostic work cannot displace a known path fault.
        if !(G::EXPLAIN && limit && self.failure.reason.is_path_fault()) {
            self.failure.remember(fault);
        }
        if over {
            Outcome::Over
        } else {
            Outcome::Refused
        }
    }
    fn expand(&mut self) -> Result<(), CertificateReason> {
        self.expansions += 1;
        if self.expansions > VERIFY_LIMITS.expansions {
            return Err(CertificateReason::Limit(PathLimit::Expansions));
        }
        Ok(())
    }

    fn refusal(&self, child: CandidateId, issuer: &IssuerId) -> Option<&Fault> {
        self.refused
            .iter()
            .find(|(i, above, _)| *i == child && above == issuer)
            .map(|(_, _, cause)| cause)
    }
}
/// The certificates that can matter to a leaf, by the names of their issuers and
/// breadth first. This only selects and orders. Trust flows the other way.
///
/// There are two kinds of anchors: below the exempt ones any key may issue, and
/// below the ordinary ones only those that are permitted. What a leaf can reach
/// differs, and so does the order. Both are found in one pass, or there would be
/// no telling which anchor of the two kinds comes first.
struct Discovery<'a> {
    /// The leaf, and then everything of the pool that may be above it.
    all: Vec<&'a Candidate<'a>>,
    /// The same without certificates that may not issue, and what only they lead
    /// to.
    permitted: Vec<&'a Candidate<'a>>,
    /// Each issuer name when it is first reached, the leaf's before all.
    names: Vec<Reached<'a>>,
}

/// An issuer name that `child` has led to, and for anchors of which kind.
#[derive(Clone, Copy)]
struct Reached<'a> {
    child: &'a Candidate<'a>,
    exempt: bool,
    ordinary: bool,
}

impl<'a> Discovery<'a> {
    fn new(pool: &'a [Candidate<'a>], may_issue: impl Fn(&Candidate<'_>) -> bool) -> Self {
        let leaf = &pool[0];
        let mut queue = alloc::vec![Reached {
            child: leaf,
            exempt: true,
            ordinary: true,
        }];
        let mut names: Vec<Reached<'_>> = Vec::new();
        let mut cursor = 0;
        while cursor < queue.len() {
            let mut reached = queue[cursor];
            cursor += 1;
            let name = reached.child.cert.issuer_der();
            // Each of the bounded pool's names is expanded at most once for a kind.
            for before in names.iter().filter(|n| n.child.cert.issuer_der() == name) {
                reached.exempt &= !before.exempt;
                reached.ordinary &= !before.ordinary;
            }
            if !(reached.exempt || reached.ordinary) {
                continue;
            }
            names.push(reached);
            for child in pool[1..].iter().filter(|c| c.cert.subject_der() == name) {
                let next = Reached {
                    child,
                    exempt: reached.exempt,
                    ordinary: reached.ordinary && may_issue(child),
                };
                if next.exempt || next.ordinary {
                    queue.push(next);
                }
            }
        }
        let of = |kind: fn(&Reached<'a>) -> bool| {
            let found = queue.iter().filter(|c| kind(c));
            found.map(|c| c.child).collect()
        };
        Self {
            all: of(|c| c.exempt),
            permitted: of(|c| c.ordinary),
            names,
        }
    }

    /// The first certificate for each issuer name, whatever keys are in between.
    fn sources(&self) -> impl Iterator<Item = &'a Candidate<'a>> {
        self.names.iter().filter(|n| n.exempt).map(|n| n.child)
    }

    /// The names of issuers with one of the `picked` certificates between them and
    /// the leaf, on some way up.
    fn names_behind(
        &self,
        picked: impl Fn(&Candidate<'_>) -> bool,
    ) -> Vec<crate::x509::NameRef<'a>> {
        let mut names: Vec<crate::x509::NameRef<'_>> = Vec::new();
        // The certificates can lead back to each other, so until nothing is new.
        loop {
            let found = self.all[1..].iter().find(|c| {
                (picked(c) || names.contains(&c.cert.subject_der()))
                    && !names.contains(&c.cert.issuer_der())
            });
            match found {
                Some(c) => names.push(c.cert.issuer_der()),
                None => return names,
            }
        }
    }
}

enum Outcome<T> {
    Holds(T),
    Refused,
    Over,
}

/// Looking for evidence cannot produce a verified path, even if a path
/// already tried in the first pass is reached again.
trait Goal: Copy {
    type Found;
    const EXPLAIN: bool;
    fn success(
        self,
        state: &PathState<'_>,
        leaf: &Candidate<'_>,
        leaf_checked: bool,
    ) -> Outcome<Self::Found>;
}
#[derive(Clone, Copy)]
struct Find;
impl Goal for Find {
    type Found = super::VerifiedPath;
    const EXPLAIN: bool = false;
    fn success(
        self,
        state: &PathState<'_>,
        leaf: &Candidate<'_>,
        leaf_checked: bool,
    ) -> Outcome<Self::Found> {
        Outcome::Holds(super::VerifiedPath {
            anchor: state.anchor.cert_sha256,
            crl_checked: state.crl_checked + usize::from(leaf_checked),
            ocsp_checked: leaf.staples.len()
                + state.path.iter().map(|c| c.staples.len()).sum::<usize>(),
        })
    }
}
#[derive(Clone, Copy)]
struct Explain;
impl Goal for Explain {
    type Found = core::convert::Infallible;
    const EXPLAIN: bool = true;
    fn success(self, _: &PathState<'_>, _: &Candidate<'_>, _: bool) -> Outcome<Self::Found> {
        Outcome::Refused
    }
}
#[derive(Clone, Copy)]
struct Route<'a, G> {
    order: &'a [&'a Candidate<'a>],
    goal: G,
}

/// A leaf that is itself an anchor can also be reached through
/// another certificate. Only the direct match can claim a pin.
#[derive(Clone, Copy)]
enum Link {
    Exact,
    Issuer(CandidateId),
}
impl Candidate<'_> {
    fn link(&self, anchor: &TrustAnchor) -> Link {
        if self.id == CandidateId::Leaf && self.fingerprint == anchor.cert_sha256 {
            Link::Exact
        } else {
            Link::Issuer(self.id)
        }
    }
}
#[derive(Clone, Copy)]
enum Issuer<'a> {
    Anchor(&'a TrustAnchor),
    Intermediate(&'a Candidate<'a>),
}

/// Names an issuer within one search. The key alone would not do: certificates
/// for one key differ in the encoding an OCSP `CertID` hashes and in key usage.
#[derive(PartialEq, Eq)]
enum IssuerId {
    Anchor(crate::CertSha256),
    Intermediate(CandidateId),
}

impl<'a> Issuer<'a> {
    fn diagnostic(self) -> crate::pki::judgement::PathIssuer {
        use crate::pki::judgement::PathIssuer;
        match self {
            Self::Anchor(a) => PathIssuer::Anchor(a.cert_sha256),
            Self::Intermediate(c) => PathIssuer::Intermediate(c.fingerprint),
        }
    }

    fn id(self) -> IssuerId {
        match self {
            Self::Anchor(a) => IssuerId::Anchor(a.cert_sha256),
            Self::Intermediate(c) => IssuerId::Intermediate(c.id),
        }
    }

    fn view(self) -> IssuerView<'a> {
        match self {
            Self::Anchor(a) => IssuerView {
                fingerprint: a.cert_sha256,
                position: None,
                name: a.subject_der.borrow(),
                spki: a.spki_der.borrow(),
                key: &a.key,
                usage: a.usage(),
            },
            Self::Intermediate(c) => IssuerView {
                fingerprint: c.fingerprint,
                position: c.id.position(),
                name: c.cert.subject_der(),
                spki: c.cert.spki_der(),
                key: &c.key,
                usage: c.cert.usage,
            },
        }
    }
}

#[cfg(test)]
impl Verifier<'_> {
    fn build_path<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedLeaf<'d>, Fault> {
        self.search(&Presentation::bare(chain)?)
    }
}

impl Verifier<'_> {
    pub fn verify<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedLeaf<'d>, Fault> {
        self.presented(&Presentation::bare(chain)?)
    }

    pub(super) fn presented<'d>(&self, sent: &Presentation<'d>) -> Result<VerifiedLeaf<'d>, Fault> {
        self.search(sent)
    }

    fn search<'d>(&self, sent: &Presentation<'d>) -> Result<VerifiedLeaf<'d>, Fault> {
        let chain = sent.chain;
        let mut work = Work::new(self.judgement);
        // What is wrong with this one is the verdict, and not told as a detail.
        let leaf = JudgedLeaf::new(
            &chain[0],
            self.purpose,
            self.rules.policy,
            ValidityCheck::At(self.rules.time),
        )
        .map_err(|reason| Fault::at(reason, crate::ChainIndex(0)))?;
        let (target, kind) = self.target(leaf)?;
        let mut candidates = alloc::vec![target];
        let mut rejected = Vec::new();
        for (index, der) in chain.iter().enumerate().skip(1) {
            let index = crate::ChainIndex(index);
            if sent.first_sent(der) != Some(index) {
                continue;
            }
            match self.intermediate(der, CandidateId::from(index)) {
                Ok(c) => candidates.push(c),
                Err(e) => {
                    work.signatures
                        .trail
                        .tell(SearchDetail::CertificateRejected {
                            index,
                            cause: e.diagnostic(),
                        });
                    // A readable subject explains why an issuer was unusable
                    // even when strict decoding failed. Only the name is a
                    // hint. Neither the certificate nor its verdict enters
                    // the pool of candidates.
                    if let Ok(c) = crate::x509::CertificateInspection::from_der(der.clone())
                        && let Ok(name) = c.subject_der()
                    {
                        rejected.push((name.owned(), index, e));
                    }
                }
            }
        }
        for candidate in &mut candidates {
            candidate.staples = sent.staples(candidate.cert.der);
        }
        let path = self.search_anchors(&candidates, &rejected, kind, &mut work)?;
        let target = candidates.swap_remove(0);
        Ok(VerifiedLeaf {
            path,
            leaf: target.cert,
            leaf_key: target.key.into_key(),
        })
    }

    /// Tries the anchors that a path from the leaf may end at.
    fn search_anchors(
        &self,
        pool: &[Candidate<'_>],
        rejected: &[(
            crate::x509::EncodedName<Vec<u8>>,
            crate::ChainIndex,
            CertificateReason,
        )],
        kind: LeafKind,
        work: &mut Work,
    ) -> Result<super::VerifiedPath, Fault> {
        let mut findings = Findings {
            work,
            failure: CertificateReason::UnknownIssuer.into(),
            refused: Vec::new(),
            expansions: 0,
        };
        let found = Discovery::new(pool, |c| !self.issuers.rule(None).refuses(c.key.key()));
        for child in found.sources() {
            // A name match alone cannot attribute another certificate's
            // expiration or other refusal to this child.
            if let Some((_, index, cause)) = rejected
                .iter()
                .find(|(n, _, _)| n.borrow() == child.cert.issuer_der())
            {
                let cause = CertificateReason::RejectedIssuerCandidate(Box::new(cause.clone()));
                findings.failure.remember(Fault::at(cause, *index));
            }
        }

        match self.find_path(&found, kind, &mut findings) {
            Outcome::Holds(path) => Ok(path),
            Outcome::Over => Err(findings.failure),
            Outcome::Refused => Err(self.explain(&found, kind, findings)),
        }
    }

    fn find_path(
        &self,
        found: &Discovery<'_>,
        kind: LeafKind,
        findings: &mut Findings<'_>,
    ) -> Outcome<super::VerifiedPath> {
        let leaf = found.all[0];
        let roots = self.rules.roots;
        // Below exempt anchors the keys of the issuers do not matter. Below the
        // others nothing with a P-256 key can be on a path, and what it leads to
        // must not even change the order in which the rest is tried.
        let exempt = |a: &TrustAnchor| !self.issuers.rule(Some(&a.cert_sha256)).restricts();
        let anywhere = Route {
            order: &found.all,
            goal: Find,
        };
        let permitted = |a: &TrustAnchor| {
            if exempt(a) {
                Some(anywhere)
            } else if self.issuers.rule(Some(&a.cert_sha256)).refuses(a.key.key()) {
                None
            } else {
                Some(Route {
                    order: &found.permitted,
                    goal: Find,
                })
            }
        };
        // Prefer a direct issuer, then an exact pin that somebody else issued,
        // then longer paths.
        let direct = roots
            .anchors_with_subject(leaf.cert.issuer_der())
            .filter_map(|a| {
                // A pin is no issuer, whatever its key.
                let link = leaf.link(a);
                let route = match link {
                    Link::Exact => anywhere,
                    Link::Issuer(_) => permitted(a)?,
                };
                Some((link, a, route))
            });
        // What is self-issued has the name of its issuer, so `direct` finds its pin,
        // also if it may issue: a server's own self-signed certificate often says CA.
        // One that may issue and that somebody else issued is in the store as an
        // authority, as an intermediate is, and is no pin. Whoever trusts it to certify
        // peers has not said that it is one. The two are not the same grant: an
        // `IssuerPolicy` can deny a key the first and never the second, and a server
        // that takes the authority of its clients would let that authority in as a client.
        let pins = roots
            .anchors_with_subject(leaf.cert.subject_der())
            .filter(|a| {
                matches!(leaf.link(a), Link::Exact) && a.grant(true) == Some(Grant::ExternalPin)
            })
            .map(|a| (Link::Exact, a, anywhere));
        let longer = found.names[1..].iter().flat_map(|reached| {
            roots
                .anchors_with_subject(reached.child.cert.issuer_der())
                .filter(|a| {
                    if exempt(a) {
                        reached.exempt
                    } else {
                        reached.ordinary
                    }
                })
                .filter_map(|a| Some((reached.child.link(a), a, permitted(a)?)))
        });

        for (link, anchor, route) in direct.chain(pins).chain(longer) {
            match self.try_anchor(leaf, kind, link, anchor, route, findings) {
                Outcome::Refused => {}
                answer => return answer,
            }
        }
        Outcome::Refused
    }

    fn explain(&self, found: &Discovery<'_>, kind: LeafKind, mut findings: Findings<'_>) -> Fault {
        let leaf = found.all[0];
        let roots = self.rules.roots;
        let general = self.issuers.rule(None);
        let restricts = general.restricts();
        let exempt = |a: &TrustAnchor| !self.issuers.rule(Some(&a.cert_sha256)).restricts();
        // The peer is refused. If a path was left out for its issuers, see whether
        // they are all that is wrong with it.
        if restricts && findings.failure.reason != CertificateReason::Revoked {
            let behind = found.names_behind(|c| general.refuses(c.key.key()));
            let left_out = |a: &TrustAnchor| {
                !exempt(a)
                    && (self.issuers.rule(Some(&a.cert_sha256)).refuses(a.key.key())
                        || behind.contains(&a.subject_der.borrow()))
            };
            let explain = Route {
                order: &found.all,
                goal: Explain,
            };
            'left_out: for child in found.sources() {
                for a in roots.anchors_with_subject(child.cert.issuer_der()) {
                    let link @ Link::Issuer(_) = child.link(a) else {
                        continue;
                    };
                    if !left_out(a) {
                        continue;
                    }
                    match self.try_anchor(leaf, kind, link, a, explain, &mut findings) {
                        Outcome::Over => break 'left_out,
                        Outcome::Refused => {}
                    }
                }
            }
        }
        let mut failure = findings.failure;
        // Unlike a delegated verdict we know every candidate that failed.
        // Only a missing issuer or a namesake with a different key
        // warrants testing an untrusted self signature. It cannot mask
        // distrust, policy, expiry or revocation.
        if leaf.cert.self_issued()
            && failure.reason.can_explain_as_self_signed()
            && !self
                .rules
                .roots
                .anchors_with_subject(leaf.cert.subject_der())
                .any(|a| a.key.digest() == leaf.key.digest())
        {
            // This check can only refine the diagnosis. Keep the refusal
            // already found when the search spent the last signature.
            if let Ok(Ok(())) = findings.work.signature(leaf, &leaf.key, self.rules.policy) {
                failure.remember(Fault::at(CertificateReason::SelfSigned, leaf.id.position()));
            }
        }
        // No other certificate and no anchor bears the name of the leaf's issuer,
        // so it is the one that is missing. Further up only names connect the certificates, and one that
        // merely shares a name may be what lacks an issuer.
        if failure.reason == CertificateReason::UnknownIssuer
            && found.all.len() == 1
            && self
                .rules
                .roots
                .anchors_with_subject(leaf.cert.issuer_der())
                .next()
                .is_none()
        {
            failure.position = leaf.id.position();
        }

        failure
    }

    /// The paths from this anchor down, or the exact leaf alone.
    fn try_anchor<'a, G: Goal>(
        &'a self,
        leaf: &'a Candidate<'a>,
        kind: LeafKind,
        link: Link,
        anchor: &'a TrustAnchor,
        route: Route<'a, G>,
        findings: &mut Findings<'_>,
    ) -> Outcome<G::Found> {
        if let Err(limit) = findings.expand() {
            return findings.refuse(limit.into(), route.goal);
        }
        let exact = matches!(link, Link::Exact);
        match self.start(leaf, kind, anchor, exact, findings.work) {
            Ok(state) if exact => match self.complete_path(&state, leaf, findings) {
                Ok(()) => route.goal.success(&state, leaf, false),
                Err(e) => findings.refuse(e, route.goal),
            },
            Ok(state) => self.walk(route, Issuer::Anchor(anchor), &state, findings),
            Err(e) => {
                let child = match link {
                    Link::Exact => CandidateId::Leaf,
                    Link::Issuer(id) => id,
                };
                findings
                    .work
                    .rejected(child, Issuer::Anchor(anchor), &e.reason);
                findings.refuse(e, route.goal)
            }
        }
    }

    /// The last checks of a path that holds otherwise, and what every path has
    /// to pass to leave the search: each response stapled on one of its
    /// certificates vouches for it, and its issuers have keys that are permitted.
    ///
    /// The refusal over a response is noted for exactly the certificate and issuer
    /// it is about, which need not be the last pair. The one over an issuer is not
    /// noted: it holds below this anchor and says nothing about another.
    fn complete_path<'a>(
        &self,
        state: &PathState<'a>,
        leaf: &'a Candidate<'a>,
        findings: &mut Findings<'_>,
    ) -> Result<(), Fault> {
        self.check_completed(state, leaf, findings.work)
            .map_err(|error| match error {
                CompletionError::Path(fault) => fault,
                CompletionError::Edge(child, issuer, fault) => {
                    let judge::StapleFault {
                        stopped: fault,
                        earlier,
                    } = *fault;
                    if let Some(previous) = earlier {
                        findings.failure.remember(*previous);
                    }
                    findings.work.rejected(child.id, issuer, &fault.reason);
                    if !matches!(fault.reason, CertificateReason::Limit(_)) {
                        findings
                            .refused
                            .push((child.id, issuer.id(), fault.clone()));
                    }
                    fault
                }
            })
    }

    fn walk<'a, G: Goal>(
        &self,
        route: Route<'a, G>,
        issuer: Issuer<'a>,
        state: &PathState<'a>,
        findings: &mut Findings<'_>,
    ) -> Outcome<G::Found> {
        let name = issuer.view().name;
        for &child in route.order {
            let leaf = child.id == CandidateId::Leaf;
            if child.cert.issuer_der() != name || state.path.iter().any(|c| c.id == child.id) {
                continue;
            }
            if leaf && G::EXPLAIN && self.refused_issuer(state).is_none() {
                continue;
            }
            // A path completed below may have shown that this one is refused
            // further up. Nothing else through here can stand then, and trying
            // would spend the allowance of the paths that can.
            if let Some(cause) = state
                .edges(None)
                .find_map(|(above, issuer)| findings.refusal(above.id, &issuer.id()))
            {
                let cause = cause.clone();
                findings.failure.remember(cause);
                break;
            }
            if let Some(cause) = findings.refusal(child.id, &issuer.id()) {
                let cause = cause.clone();
                findings.failure.remember(cause);
                continue;
            }
            // Reserve one position for the leaf. A shorter path can
            // still succeed under the same global work allowance.
            if !leaf && !fits_path(state.path.len() + 1) {
                findings
                    .failure
                    .remember(CertificateReason::PathDepth.into());
                findings
                    .work
                    .rejected(child.id, issuer, &CertificateReason::PathDepth);
                continue;
            }
            if let Err(limit) = findings.expand() {
                return findings.refuse(limit.into(), route.goal);
            }
            let outcome = match self.step(state, issuer, child, findings.work) {
                Ok(Step::Leaf(checked)) => match self.complete_path(state, child, findings) {
                    Ok(()) => route.goal.success(state, child, checked),
                    Err(e) => findings.refuse(e, route.goal),
                },
                Ok(Step::Issuer(next)) => {
                    self.walk(route, Issuer::Intermediate(child), &next, findings)
                }
                Err(e) => {
                    findings.work.rejected(child.id, issuer, &e.reason);
                    findings.refuse(e, route.goal)
                }
            };
            if !matches!(outcome, Outcome::Refused) {
                return outcome;
            }
        }
        Outcome::Refused
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod issuers_tests;
