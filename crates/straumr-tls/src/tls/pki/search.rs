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
//! caller supplied, that path is walked here with the same steps (`verify_chosen`), and
//! nothing is searched.
use super::crls::{Lists, StapledCrl};
use super::error::{CertificateReason, Fault, OcspRefusal, PathLimit, SignatureFault};
use super::judgement::{Judgement, SearchDetail, Trail};
use super::limits::VERIFY_LIMITS;
use super::policy::PolicyState;
use super::verify::*;
#[cfg(test)]
use super::{CrlStore, RootCertStore};
use super::{issuers::IssuerPolicy, store::Grant};
use super::{
    name_constraints::check_names,
    revocation::{IssuerView, Rules, Staple, check_revocation, check_staple},
    store::TrustAnchor,
};
use crate::tls::pki::profile::CaRole;
pub(in crate::tls) use crate::tls::pki::profile::ChainPurpose;
use crate::x509::cert::{CaConstraints, CertFields, ParsedCert};
use crate::{
    signature_registry::{SignaturePolicy, SignatureRefusal, Use},
    tls::{Error, pki::Trust},
    x509::{CaStatus, Certificate, KeyUsageBit, NameConstraints, Time},
};
use alloc::{boxed::Box, vec::Vec};
use straumr_crypto::keys::AnyPublicKey;
use straumr_diagnostics::{CrlRejection, TlsCrl};

use super::Presentation;
/// Reserve one position for the leaf below all intermediates.
fn fits_path(intermediates: usize) -> bool {
    intermediates < VERIFY_LIMITS.depth
}

struct Candidate<'a> {
    /// Position in the peer's chain. On a path that a platform chose there can be some that
    /// the peer did not send, with numbers past the end of the chain.
    index: usize,
    cert: CertFields<'a>,
    fingerprint: crate::CertSha256,
    key: IssuerKey,
    /// Every response the peer sent with this certificate.
    staples: Vec<Staple>,
}

pub(in crate::tls) struct Verifier<'a> {
    rules: Rules<'a>,
    issuers: &'a IssuerPolicy,
    purpose: ChainPurpose,
    judgement: Judgement,
}

impl<'a> Verifier<'a> {
    pub(in crate::tls) fn of(
        trust: &Trust<'a>,
        time: &'a Time,
        purpose: ChainPurpose,
        judgement: Judgement,
    ) -> Self {
        let (policy, issuers) = trust.policies();
        let (roots, crls) = (trust.roots, trust.crls);
        Self {
            rules: Rules {
                roots,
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
    pub(in crate::tls) fn with_stapled_crl(mut self, crl: Option<&'a StapledCrl>) -> Self {
        self.rules.crls = self.rules.crls.with_stapled(crl);
        self
    }
}

#[cfg(test)]
impl<'a> Verifier<'a> {
    /// For tests that are not about issuer keys. Build the real trust request
    /// with the shipped issuer default, so a change to that policy reaches
    /// every path fixture without having to repeat it in each graph.
    pub(in crate::tls) fn new(
        roots: &'a RootCertStore,
        crls: &'a CrlStore,
        time: &'a Time,
        policy: &'a SignaturePolicy,
        purpose: ChainPurpose,
    ) -> Self {
        let trust = Trust::resolved(roots, crls, policy, None);
        Self::of(&trust, time, purpose, Judgement::begin())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyId(crate::SpkiSha256);

/// An issuer's key with the digest that names it in the signature memos:
/// SHA-256 of the key's canonical SPKI encoding, so one key sent in two
/// encodings (an EC point compressed and not) is one memo entry and one
/// charge. Made together and only together, so a cached verdict can never
/// be looked up with another key's digest.
#[derive(Clone)]
pub(crate) struct IssuerKey {
    key: AnyPublicKey,
    digest: KeyId,
}

impl IssuerKey {
    pub(crate) fn new(key: AnyPublicKey) -> Self {
        let digest = KeyId(crate::SpkiSha256(straumr_crypto::hash::sha256(
            &key.to_spki_der(),
        )));
        Self { key, digest }
    }
    pub(crate) fn key(&self) -> &AnyPublicKey {
        &self.key
    }
    pub(crate) fn into_key(self) -> AnyPublicKey {
        self.key
    }
    pub(super) fn canonical_spki(&self) -> crate::SpkiSha256 {
        self.digest.0
    }
    pub(super) fn digest(&self) -> KeyId {
        self.digest
    }
}

pub(super) struct Work {
    edges: Vec<(usize, KeyId, Result<(), SignatureFault>)>,
    signatures: SignatureWork,
    /// The certificates whose staples failed, each below one issuer. That
    /// verdict holds on every path through the two, since nothing above them
    /// enters it. The evidence is part of it: a lookup can be levels below.
    refused: Vec<(usize, IssuerId, Fault)>,
    expansions: usize,
    closures: usize,
    comparisons: usize,
    /// The gravest fault so far.
    failure: Fault,
}

impl Work {
    /// For one search, from its beginning.
    fn new(judgement: Judgement) -> Self {
        Self {
            edges: Vec::new(),
            signatures: SignatureWork::new(judgement),
            refused: Vec::new(),
            expansions: 0,
            closures: 0,
            comparisons: 0,
            failure: CertificateReason::UnknownIssuer.into(),
        }
    }

    pub(super) fn compare_names(
        &mut self,
        names: usize,
        subtrees: usize,
    ) -> Result<(), CertificateReason> {
        self.comparisons = self
            .comparisons
            .saturating_add(names.saturating_mul(subtrees));
        if self.comparisons > VERIFY_LIMITS.comparisons {
            return Err(CertificateReason::Limit(PathLimit::Comparisons));
        }
        Ok(())
    }

    /// Tells that `child` does not hold below `anchor`, or below another certificate.
    fn rejected(&mut self, child: usize, issuer: Issuer<'_>, reason: &CertificateReason) {
        self.signatures.trail.tell(SearchDetail::PathRejected {
            child_index: child,
            anchor: issuer.is_anchor(),
            issuer: issuer.view().fingerprint.0,
            cause: reason.diagnostic(),
        });
    }

    /// Remembers why something was refused, and says whether to go on.
    fn refuse(&mut self, fault: Fault, explains: bool) -> Outcome {
        let limit = matches!(fault.reason, CertificateReason::Limit(_));
        // While looking for a path, even a revocation leaves other paths.
        // Once explaining a refusal, only a revocation settles it. Another
        // path can still show one after we have found a P-256 issuer.
        let over = limit || (explains && fault.reason == CertificateReason::Revoked);
        self.failure.remember_search(fault, explains);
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

    fn refusal(&self, child: usize, issuer: &IssuerId) -> Option<&Fault> {
        self.refused
            .iter()
            .find(|(i, above, _)| *i == child && above == issuer)
            .map(|(_, _, cause)| cause)
    }

    /// What the signature says, unless the allowance is used up.
    fn signature(
        &mut self,
        child: usize,
        cert: &CertFields<'_>,
        issuer: &IssuerKey,
        policy: &SignaturePolicy,
    ) -> Result<Result<(), SignatureFault>, CertificateReason> {
        let (key, digest) = (issuer.key(), issuer.digest());
        if let Some((_, _, verdict)) = self
            .edges
            .iter()
            .find(|(i, k, _)| *i == child && *k == digest)
        {
            return Ok(*verdict);
        }
        self.signatures.charge()?;
        let verdict = verify_cert_against_issuer(cert, key, policy);
        self.edges.push((child, digest, verdict));
        Ok(verdict)
    }
}

use crate::x509::{Exhausted, SignatureBudget};
impl From<Exhausted> for CertificateReason {
    fn from(_: Exhausted) -> Self {
        Self::Limit(PathLimit::Signatures)
    }
}

/// Certificate edges, CRLs and OCSP responses debit one allowance. A delegated
/// OCSP responder is often checked against the CRLs its issuer's other
/// certificates were. All of them tell what they find on one trail.
pub(super) struct SignatureWork {
    trail: Trail,
    budget: SignatureBudget,
    crls: Vec<(TlsCrl, KeyId, bool)>,
    /// Whether one of those the response of a chain entry may be signed by did sign
    /// it: the issuer (`None`) or a certificate in the response, by its position
    /// there. The issuer goes by its key. The entry fixes the response and
    /// the certificate it came with, and that one the name of its issuer. Time
    /// and policy are fixed for the search. Who comes into question is not part
    /// of it, since that depends on how the issuer's key is spelled.
    staples: Vec<StapleVerdict>,
}

struct StapleVerdict {
    entry: usize,
    signer: Option<usize>,
    issuer: KeyId,
    verdict: Result<(), CertificateReason>,
}

impl SignatureWork {
    pub fn new(judgement: Judgement) -> Self {
        Self {
            trail: Trail::new(judgement),
            budget: SignatureBudget::new(),
            crls: Vec::new(),
            staples: Vec::new(),
        }
    }

    /// Tells that a try to use this list came to nothing.
    pub fn skipped(
        &mut self,
        child_index: Option<usize>,
        issuer: crate::CertSha256,
        list: TlsCrl,
        cause: CrlRejection,
    ) {
        self.trail.tell(SearchDetail::CrlSkipped {
            list,
            child_index,
            issuer: issuer.0,
            cause,
        });
    }

    /// Tells that the response sent with `entry` could not establish a status.
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub fn staple_skipped(
        &mut self,
        entry: usize,
        child_index: usize,
        issuer: Option<crate::SpkiSha256>,
        cause: straumr_diagnostics::StapleRejection,
    ) {
        self.trail.tell(SearchDetail::StapleSkipped {
            index: entry,
            child_index,
            issuer: issuer.map(|hash| hash.0),
            cause,
        });
    }

    /// To be asked before each signature check.
    pub fn charge(&mut self) -> Result<(), Exhausted> {
        self.budget.charge()
    }

    pub fn check_crl(
        &mut self,
        id: TlsCrl,
        crl: crate::x509::Admitted<'_>,
        digest: KeyId,
    ) -> Result<bool, CertificateReason> {
        if let Some((_, _, ok)) = self.crls.iter().find(|(i, k, _)| *i == id && *k == digest) {
            return Ok(*ok);
        }
        self.charge()?;
        let ok = crl.verify().is_ok();
        self.crls.push((id, digest, ok));
        Ok(ok)
    }

    /// `authenticate` once for each response, signer and issuer key. It is handed
    /// what to call before each signature check. Running out of signatures is
    /// no verdict on the response.
    pub fn authenticate_staple(
        &mut self,
        entry: usize,
        signer: Option<usize>,
        issuer: KeyId,
        authenticate: impl FnOnce(
            &mut dyn FnMut() -> Result<(), CertificateReason>,
        ) -> Result<(), CertificateReason>,
    ) -> Result<(), CertificateReason> {
        if let Some(known) = self
            .staples
            .iter()
            .find(|k| k.entry == entry && k.signer == signer && k.issuer == issuer)
        {
            return known.verdict.clone();
        }
        let verdict = authenticate(&mut || self.charge().map_err(Into::into));
        if !matches!(verdict, Err(CertificateReason::Limit(_))) {
            self.staples.push(StapleVerdict {
                entry,
                signer,
                issuer,
                verdict: verdict.clone(),
            });
        }
        verdict
    }
}

#[cfg(test)]
impl SignatureWork {
    /// How many signatures were checked.
    pub fn spent(&self) -> usize {
        VERIFY_LIMITS.signatures - self.budget.0
    }
}

/// RFC 5280 §6.1 state for one prefix. A recursive call borrows the
/// prefix and advances a private copy. Sibling issuers therefore share
/// only immutable certificate data and the verification-wide Work.
#[derive(Clone)]
struct PathState<'a> {
    grant: Grant,
    anchor: &'a TrustAnchor,
    /// The intermediates, from the anchor down.
    path: Vec<&'a Candidate<'a>>,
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
            anchor,
            path: Vec::new(),
            remaining: u32::MAX,
            names: Vec::new(),
            policies: PolicyState::new(anchor.policy_limits),
            purpose,
        };
        state.constrain(&anchor.constraints, anchor.names(), CaRole::Anchor)?;
        Ok(state)
    }

    /// For one fixed purpose, intersecting EKUs is a rejection as soon
    /// as any issuer excludes that purpose.
    fn constrain(
        &mut self,
        ca: &'a CaConstraints,
        names: impl IntoIterator<Item = &'a NameConstraints>,
        role: CaRole,
    ) -> Result<(), CertificateReason> {
        if !role.permits_eku(&ca.eku, &self.purpose.required_eku()) {
            return Err(CertificateReason::Purpose);
        }
        if let CaStatus::Ca {
            path_len: Some(limit),
        } = ca.status
        {
            self.remaining = self.remaining.min(limit);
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
            check_names(&child.cert, &self.names, None, work)?;
        }
        let ca = &child.cert.constraints;
        next.constrain(ca, &ca.names, CaRole::Intermediate)?;
        next.policies
            .intermediate(&child.cert.policies, child.cert.self_issued())?;
        next.path.push(child);
        Ok(next)
    }

    fn finish(&self, leaf: &'a Candidate<'a>, work: &mut Work) -> Result<(), CertificateReason> {
        work.closures += 1;
        if work.closures > VERIFY_LIMITS.closures {
            return Err(CertificateReason::Limit(PathLimit::Closures));
        }
        check_names(&leaf.cert, &self.names, Some(self.purpose), work)?;
        self.policies.finish(&leaf.cert.policies)
    }

    /// The certificates of the path from the anchor down to `leaf`, each with
    /// the issuer above it.
    fn edges(
        &self,
        leaf: Option<&'a Candidate<'a>>,
    ) -> impl Iterator<Item = (&'a Candidate<'a>, Issuer<'a>)> {
        let issuers = core::iter::once(Issuer::Anchor(self.anchor))
            .chain(self.path.iter().copied().map(Issuer::Intermediate));
        self.path.iter().copied().chain(leaf).zip(issuers)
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
    fn names_behind(&self, picked: impl Fn(&Candidate<'_>) -> bool) -> Vec<&'a [u8]> {
        let mut names: Vec<&[u8]> = Vec::new();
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

/// How the search goes on after a path or an anchor. Why something was refused is
/// in [`Work::failure`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Holds,
    Refused,
    /// Whatever is left does not matter any more.
    Over,
}

/// What the search may use below one anchor.
#[derive(Clone, Copy)]
enum Phase {
    Search,
    Explain,
}

impl Phase {
    fn success(self) -> Outcome {
        match self {
            Self::Search => Outcome::Holds,
            Self::Explain => Outcome::Refused,
        }
    }
}

#[derive(Clone, Copy)]
struct Route<'a> {
    order: &'a [&'a Candidate<'a>],
    /// Looks for the reason of a refusal and passes over the paths that were
    /// tried before, those with permitted issuers only.
    phase: Phase,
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
    Intermediate(usize),
}

impl<'a> Issuer<'a> {
    fn is_anchor(self) -> bool {
        matches!(self, Self::Anchor(_))
    }

    fn id(self) -> IssuerId {
        match self {
            Self::Anchor(a) => IssuerId::Anchor(a.cert_sha256),
            Self::Intermediate(c) => IssuerId::Intermediate(c.index),
        }
    }

    fn view(self) -> IssuerView<'a> {
        match self {
            Self::Anchor(a) => IssuerView {
                fingerprint: a.cert_sha256,
                position: None,
                name: &a.subject_der,
                spki: &a.spki_der,
                key: &a.key,
                usage: a.usage(),
            },
            Self::Intermediate(c) => IssuerView {
                fingerprint: c.fingerprint,
                position: Some(c.index),
                name: c.cert.subject_der(),
                spki: c.cert.spki_der(),
                key: &c.key,
                usage: c.cert.usage,
            },
        }
    }
}

impl Verifier<'_> {
    fn candidate<'d>(
        &self,
        der: &'d [u8],
        index: usize,
    ) -> Result<Candidate<'d>, CertificateReason> {
        let ParsedCert { fields: cert, key } = decode_peer(der)?;
        // Installed anchors may have serial zero. Peer certificates must
        // have positive serials (RFC 5280 section 4.1.2.2).
        if !cert.serial.is_positive() {
            return Err(CertificateReason::InvalidSerial);
        }
        let key = IssuerKey::new(key);
        let fingerprint = self
            .rules
            .roots
            .check_distrust(cert.der, cert.spki_der(), &key)?;
        // The leaf signs the handshake, and may do so by other rules.
        let usage = if index == 0 {
            Use::Handshake
        } else {
            Use::Chain
        };
        self.rules
            .policy
            .admit_key(usage, key.key())
            .map_err(|_| CertificateReason::DisallowedKey)?;
        let role = if index == 0 {
            CaRole::Leaf
        } else {
            CaRole::Intermediate
        };
        role.check_critical_extensions(&cert)
            .map_err(CertificateReason::UnsupportedCritical)?;
        cert.validity.check(self.rules.time)?;
        let constraints = &cert.constraints;
        let usage = cert.usage;
        if index != 0 && !constraints.status.permits(usage, CaRole::Intermediate) {
            return Err(if matches!(constraints.status, CaStatus::Ca { .. }) {
                CertificateReason::MissingKeyUsage(KeyUsageBit::KeyCertSign)
            } else {
                CertificateReason::NotCa
            });
        }
        Ok(Candidate {
            fingerprint,
            index,
            cert,
            key,
            staples: Vec::new(),
        })
    }

    pub fn verify<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedChain<'d>, Error> {
        self.presented(&Presentation::new(chain, &[])?)
    }

    #[cfg(test)]
    fn build_path<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedChain<'d>, Fault> {
        self.search(&Presentation::new(chain, &[])?)
    }

    pub(super) fn presented<'d>(
        &self,
        sent: &Presentation<'d>,
    ) -> Result<VerifiedChain<'d>, Error> {
        self.search(sent).map_err(Error::from)
    }

    fn search<'d>(&self, sent: &Presentation<'d>) -> Result<VerifiedChain<'d>, Fault> {
        let chain = sent.chain;
        let mut work = Work::new(self.judgement);
        // What is wrong with this one is the verdict, and not told as a detail.
        let (target, kind) = self
            .candidate(&chain[0], 0)
            .and_then(|target| {
                let kind = check_leaf_profile(&target.cert, self.purpose)?;
                Ok((target, kind))
            })
            .map_err(|reason| Fault::at(reason, 0))?;
        let mut candidates = alloc::vec![target];
        let mut rejected = Vec::new();
        for (index, der) in chain.iter().enumerate().skip(1) {
            if sent.first_sent(der) != Some(index) {
                continue;
            }
            match self.candidate(der, index) {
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
                    if let Ok(c) = Certificate::from_der(der.clone())
                        && let Ok(name) = c.subject_der()
                    {
                        rejected.push((name.to_vec(), index, e));
                    }
                }
            }
        }
        for candidate in &mut candidates {
            candidate.staples = sent.staples(candidate.cert.der);
        }
        self.search_anchors(&candidates, &rejected, kind, &mut work)?;
        let target = candidates.swap_remove(0);
        Ok(VerifiedChain {
            leaf: target.cert,
            leaf_key: target.key.into_key(),
        })
    }

    /// Tries the anchors that a path from the leaf may end at.
    fn search_anchors(
        &self,
        pool: &[Candidate<'_>],
        rejected: &[(Vec<u8>, usize, CertificateReason)],
        kind: LeafKind,
        work: &mut Work,
    ) -> Result<(), Fault> {
        let leaf = &pool[0];
        let roots = self.rules.roots;
        // Below exempt anchors the keys of the issuers do not matter. Below the
        // others nothing with a P-256 key can be on a path, and what it leads to
        // must not even change the order in which the rest is tried.
        let restricts = self.issuers.restricts();
        let found = Discovery::new(pool, |c| !self.issuers.needs_exception(c.key.key()));
        for child in found.sources() {
            // A name match alone cannot attribute another certificate's
            // expiration or other refusal to this child.
            if let Some((_, index, cause)) = rejected
                .iter()
                .find(|(n, _, _)| n == child.cert.issuer_der())
            {
                let cause = CertificateReason::RejectedIssuerCandidate(Box::new(cause.clone()));
                work.failure.remember(Fault::at(cause, *index));
            }
        }

        let exempt = |a: &TrustAnchor| self.issuers.below(&a.cert_sha256).unrestricted;
        let anywhere = Route {
            order: &found.all,
            phase: Phase::Search,
        };
        let permitted = |a: &TrustAnchor| {
            if exempt(a) {
                Some(anywhere)
            } else if self.issuers.below(&a.cert_sha256).refuses(a.key.key()) {
                None
            } else {
                Some(Route {
                    order: &found.permitted,
                    phase: Phase::Search,
                })
            }
        };
        let exact = |child: &Candidate<'_>, a: &TrustAnchor| {
            child.index == leaf.index && a.cert_sha256 == leaf.fingerprint
        };

        // Prefer a direct issuer, then an exact pin that somebody else issued,
        // then longer paths.
        let direct = roots
            .anchors_with_subject(leaf.cert.issuer_der())
            .filter_map(|a| {
                // A pin is no issuer, whatever its key.
                let route = if exact(leaf, a) {
                    Some(anywhere)
                } else {
                    permitted(a)
                };
                Some((leaf, a, route?))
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
                a.grant(exact(leaf, a), leaf.cert.self_issued()) == Some(Grant::ExternalPin)
            })
            .map(|a| (leaf, a, anywhere));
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
                .filter_map(|a| Some((reached.child, a, permitted(a)?)))
        });
        for (child, anchor, route) in direct.chain(pins).chain(longer) {
            match self.try_anchor(leaf, kind, child, anchor, route, work) {
                Outcome::Holds => return Ok(()),
                Outcome::Refused => {}
                Outcome::Over => return Err(work.failure.clone()),
            }
        }

        // The peer is refused. If a path was left out for its issuers, see whether
        // they are all that is wrong with it.
        if restricts && work.failure.reason != CertificateReason::Revoked {
            let behind = found.names_behind(|c| self.issuers.needs_exception(c.key.key()));
            let left_out = |child: &Candidate<'_>, a: &TrustAnchor| {
                !exempt(a)
                    && !exact(child, a)
                    && (self.issuers.below(&a.cert_sha256).refuses(a.key.key())
                        || behind.contains(&&a.subject_der[..]))
            };
            let explain = Route {
                order: &found.all,
                phase: Phase::Explain,
            };
            'left_out: for child in found.sources() {
                for a in roots.anchors_with_subject(child.cert.issuer_der()) {
                    if !left_out(child, a) {
                        continue;
                    }
                    match self.try_anchor(leaf, kind, child, a, explain, work) {
                        Outcome::Over => break 'left_out,
                        Outcome::Refused => {}
                        // No accept: what is tried here has been refused already.
                        Outcome::Holds => debug_assert!(false, "a refused issuer passed"),
                    }
                }
            }
        }
        let mut failure = work.failure.clone();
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
            if let Ok(Ok(())) = work.signature(leaf.index, &leaf.cert, &leaf.key, self.rules.policy)
            {
                failure.remember(Fault::at(CertificateReason::SelfSigned, leaf.index));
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
            failure.position = Some(leaf.index);
        }
        Err(failure)
    }

    /// The paths from `anchor` down, for the anchor that `child` led to.
    fn try_anchor<'a>(
        &'a self,
        leaf: &'a Candidate<'a>,
        kind: LeafKind,
        child: &Candidate<'_>,
        anchor: &'a TrustAnchor,
        route: Route<'a>,
        work: &mut Work,
    ) -> Outcome {
        if let Err(limit) = work.expand() {
            return work.refuse(limit.into(), matches!(route.phase, Phase::Explain));
        }
        let exact = child.index == 0 && anchor.cert_sha256 == leaf.fingerprint;
        match self.start(leaf, kind, anchor, exact, work) {
            Ok(state) if exact => match self.complete_path(&state, leaf, work) {
                Ok(()) => route.phase.success(),
                Err(e) => work.refuse(e, matches!(route.phase, Phase::Explain)),
            },
            Ok(state) => self.walk(route, Issuer::Anchor(anchor), &state, work),
            Err(e) => {
                work.rejected(child.index, Issuer::Anchor(anchor), &e.reason);
                work.refuse(e, matches!(route.phase, Phase::Explain))
            }
        }
    }

    /// Where every path from `anchor` begins. One that is `exact` is the pinned leaf and
    /// ends there too.
    fn start<'a>(
        &'a self,
        leaf: &'a Candidate<'a>,
        kind: LeafKind,
        anchor: &'a TrustAnchor,
        exact: bool,
        work: &mut Work,
    ) -> Result<PathState<'a>, Fault> {
        let grant = anchor
            .grant(exact, leaf.cert.self_issued())
            .ok_or(CertificateReason::ExactAnchorRequired)?;
        if kind == LeafKind::ExactAnchor && grant == Grant::Issue {
            // Of the leaf, whichever certificate led to this anchor.
            return Err(Fault::at(
                CertificateReason::ExactAnchorRequired,
                leaf.index,
            ));
        }
        if self.rules.roots.anchor_cert_distrusted(anchor) {
            return Err(CertificateReason::Distrusted.into());
        }
        self.rules
            .roots
            .check_distrust_spki(&anchor.spki_der, &anchor.key)?;
        let state = PathState::anchor(grant, self.purpose, anchor)?;
        if grant != Grant::Issue {
            // Preserve signature and CRL checks for self-issued pins.
            if grant == Grant::SelfIssuedPin {
                self.check_edge(leaf, Issuer::Anchor(anchor), work)?;
            }
            state
                .finish(leaf, work)
                .map_err(|reason| Fault::at(reason, leaf.index))?;
        }
        Ok(state)
    }

    /// From `issuer` down to `child`, and the state for what is below that. `None` below
    /// the leaf.
    fn step<'a>(
        &self,
        state: &PathState<'a>,
        issuer: Issuer<'a>,
        child: &'a Candidate<'a>,
        work: &mut Work,
    ) -> Result<Option<PathState<'a>>, Fault> {
        self.check_edge(child, issuer, work)?;
        if child.index == 0 {
            state.finish(child, work).map(|()| None)
        } else {
            state.descend(child, work).map(Some)
        }
        .map_err(|reason| Fault::at(reason, child.index))
    }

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
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(super) fn verify_chosen(
        &self,
        chosen: super::presentation::SuppliedPath<'_>,
    ) -> Result<(), Fault> {
        let sent = chosen.sent;
        self.check_chosen(chosen).map_err(|mut fault| {
            fault.position = fault.position.filter(|&index| index < sent.chain.len());
            fault
        })
    }

    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    fn check_chosen(&self, chosen: super::presentation::SuppliedPath<'_>) -> Result<(), Fault> {
        let super::presentation::SuppliedPath { sent, path, anchor } = chosen;
        let exact = path.len() == 1;
        let below = if exact { path } else { &path[..path.len() - 1] };
        // Each has a number of its own, and the leaf alone has 0. Those from the peer have
        // their place in its chain, and the others come after it.
        let number = |height: usize| {
            let from_peer = sent.first_sent(&below[height]);
            from_peer.unwrap_or(sent.chain.len() + height)
        };
        super::check_chain_size(below).map_err(|fault| Fault {
            position: fault.position.map(number),
            ..fault
        })?;
        let mut work = Work::new(self.judgement);
        if !fits_path(below.len() - 1) {
            return Err(CertificateReason::PathDepth.into());
        }
        let candidates = below
            .iter()
            .enumerate()
            .map(|(height, der)| {
                let index = number(height);
                let mut candidate = self
                    .candidate(der, index)
                    .map_err(|reason| Fault::at(reason, index))?;
                candidate.staples = sent.staples(der);
                Ok(candidate)
            })
            .collect::<Result<Vec<_>, Fault>>()?;
        let leaf = &candidates[0];
        let kind = check_leaf_profile(&leaf.cert, self.purpose)
            .map_err(|reason| Fault::at(reason, leaf.index))?;
        let mut state = self.start(leaf, kind, anchor, exact, &mut work)?;
        if !exact {
            let mut issuer = Issuer::Anchor(anchor);
            for child in candidates.iter().rev() {
                if child.cert.issuer_der() != issuer.view().name {
                    return Err(Fault::at(CertificateReason::UnknownIssuer, child.index));
                }
                if let Some(next) = self.step(&state, issuer, child, &mut work)? {
                    state = next;
                    issuer = Issuer::Intermediate(child);
                }
            }
        }
        self.check_completed(&state, leaf, &mut work)
            .map_err(|(_, fault)| fault)
    }

    fn check_edge(
        &self,
        child: &Candidate<'_>,
        issuer: Issuer<'_>,
        work: &mut Work,
    ) -> Result<(), Fault> {
        use CertificateReason as Reason;
        let issuer = issuer.view();
        work.signature(child.index, &child.cert, issuer.key, self.rules.policy)?
            .map_err(|fault| match fault {
                // The child is signed well enough. An anchor's key is only held
                // to the policy here, a candidate's was before.
                SignatureFault::Refused(SignatureRefusal::DisallowedKey) => {
                    Fault::at(Reason::DisallowedKey, issuer.position)
                }
                SignatureFault::Refused(SignatureRefusal::UnsupportedAlgorithm) => {
                    Fault::at(Reason::UnsupportedAlgorithm, child.index)
                }
                SignatureFault::Refused(SignatureRefusal::DisallowedAlgorithm) => {
                    Fault::at(Reason::DisallowedAlgorithm, child.index)
                }
                SignatureFault::Invalid(cause) => {
                    Fault::at(Reason::InvalidSignature(Some(cause)), child.index)
                }
            })?;
        check_revocation(
            &child.cert,
            Some(child.index),
            &issuer,
            &self.rules,
            &mut work.signatures,
        )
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
        work: &mut Work,
    ) -> Result<(), Fault> {
        self.check_completed(state, leaf, work)
            .map_err(|(edge, fault)| {
                if let Some((child, issuer)) = edge {
                    work.rejected(child.index, issuer, &fault.reason);
                    if !matches!(fault.reason, CertificateReason::Limit(_)) {
                        work.refused.push((child.index, issuer.id(), fault.clone()));
                    }
                }
                fault
            })
    }

    /// The checks themselves. With a fault over a response goes the certificate that it
    /// is about and the issuer above.
    #[expect(
        clippy::type_complexity,
        reason = "The pair is what `edges` gives, and only the caller above takes it apart"
    )]
    fn check_completed<'a>(
        &self,
        state: &PathState<'a>,
        leaf: &'a Candidate<'a>,
        work: &mut Work,
    ) -> Result<(), (Option<(&'a Candidate<'a>, Issuer<'a>)>, Fault)> {
        for (child, issuer) in state.edges(Some(leaf)) {
            // The path of an exact pin ends at the leaf, and the pin of a leaf
            // that a CA issued says nothing about that CA. A response cannot
            // be judged then, and RFC 6066 section 8 has a client refuse one
            // that does not satisfy it. A path through the CA may still judge
            // it. (Against the pin itself, the leaf's own key could sign one.)
            let issuer_unknown = state.grant == Grant::ExternalPin;
            match child.staples.first() {
                Some(staple) if issuer_unknown => Err(Fault::stapled(
                    CertificateReason::OcspResponse(OcspRefusal::NoIssuer),
                    child.index,
                    staple.entry,
                )),
                _ => self.check_staples(child, issuer, work),
            }
            .map_err(|fault| (Some((child, issuer)), fault))?;
        }
        match self.refused_issuer(state) {
            None => Ok(()),
            Some(issuer) => {
                let position = match issuer {
                    Issuer::Anchor(_) => None,
                    Issuer::Intermediate(cert) => Some(cert.index),
                };
                let fault = Fault::at(CertificateReason::P256Issuer, position);
                Err((None, fault))
            }
        }
    }

    /// The issuer nearest to the leaf whose key is not permitted on this path.
    fn refused_issuer<'a>(&self, state: &PathState<'a>) -> Option<Issuer<'a>> {
        if state.grant != Grant::Issue {
            return None;
        }
        let anchor = state.anchor;
        let bound = self.issuers.below(&anchor.cert_sha256);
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
    ) -> Result<(), Fault> {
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
                if let Err(shown) = verdict {
                    work.failure.remember(shown);
                }
                return Err(reason.into());
            }
            let fault = Fault::stapled(reason, child.index, staple.entry);
            match &mut verdict {
                Ok(()) => verdict = Err(fault),
                Err(kept) => kept.remember(fault),
            }
        }
        verdict
    }

    fn walk<'a>(
        &self,
        route: Route<'a>,
        issuer: Issuer<'a>,
        state: &PathState<'a>,
        work: &mut Work,
    ) -> Outcome {
        let name = issuer.view().name;
        for &child in route.order {
            let leaf = child.index == 0;
            if child.cert.issuer_der() != name || state.path.iter().any(|c| c.index == child.index)
            {
                continue;
            }
            if leaf && matches!(route.phase, Phase::Explain) && self.refused_issuer(state).is_none()
            {
                continue;
            }
            // A path completed below may have shown that this one is refused
            // further up. Nothing else through here can stand then, and trying
            // would spend the allowance of the paths that can.
            if let Some(cause) = state
                .edges(None)
                .find_map(|(above, issuer)| work.refusal(above.index, &issuer.id()))
            {
                let cause = cause.clone();
                work.failure.remember(cause);
                break;
            }
            if let Some(cause) = work.refusal(child.index, &issuer.id()) {
                let cause = cause.clone();
                work.failure.remember(cause);
                continue;
            }
            // Reserve one position for the leaf. A shorter path can
            // still succeed under the same global work allowance.
            if !leaf && !fits_path(state.path.len() + 1) {
                work.failure.remember(CertificateReason::PathDepth.into());
                work.rejected(child.index, issuer, &CertificateReason::PathDepth);
                continue;
            }
            if let Err(limit) = work.expand() {
                return work.refuse(limit.into(), matches!(route.phase, Phase::Explain));
            }
            let outcome = match self.step(state, issuer, child, work) {
                Ok(None) => match self.complete_path(state, child, work) {
                    Ok(()) => route.phase.success(),
                    Err(e) => work.refuse(e, matches!(route.phase, Phase::Explain)),
                },
                Ok(Some(next)) => self.walk(route, Issuer::Intermediate(child), &next, work),
                Err(e) => {
                    work.rejected(child.index, issuer, &e.reason);
                    work.refuse(e, matches!(route.phase, Phase::Explain))
                }
            };
            if outcome != Outcome::Refused {
                return outcome;
            }
        }
        Outcome::Refused
    }
}

#[cfg(test)]
mod tests;
