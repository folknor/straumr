//! Bounded path construction. Each branch shares the same work allowance.
//!
//! An OCSP response can only be authenticated by the issuer it speaks for, and
//! only a complete, checked path says who that is. So the responses the peer
//! stapled are judged where a path would leave the search
//! (`Verifier::judge_staples`), each on a certificate of that path against the
//! one a step up. One that does not vouch for its certificate rules the path
//! out, like a CRL, and the search goes on. A response on a certificate that is
//! on no path is not judged: nobody is there to judge it by.
use super::crls::CrlId;
use super::error::{Limit, PathError};
use super::policy::PolicyState;
use super::verify::*;
use super::{
    CrlStore, RootCertStore,
    name_constraints::check_names,
    revocation::{IssuerView, Rules, Staple, check_revocation, check_staple},
    store::TrustAnchor,
};
pub(in crate::tls) use crate::x509::cert::ChainPurpose;
use crate::x509::cert::{CaConstraints, CertFields, ParsedCert};
use crate::{
    signature_registry::SignaturePolicy,
    tls::Error,
    x509::{
        AnyPublicKey, CaStatus, Certificate, KeyUsageBit, NameConstraints, OcspResponse, Time,
        cert::{CaRole, anchor_allows_path},
        limits::{VERIFY_LIMITS, VerifyLimits},
    },
};
use alloc::vec::Vec;
use straumr_diagnostics::{Event, report};

struct Candidate<'a> {
    /// Position in the peer's chain, for diagnostics.
    index: usize,
    cert: CertFields<'a>,
    fingerprint: Fingerprint,
    key: IssuerKey,
    /// Every response the peer sent with this certificate.
    staples: Vec<Staple>,
}

/// Only isolated path tests can waive validity and CRL currency checks.
#[derive(Clone, Copy)]
pub(in crate::tls) enum CheckTime<'a> {
    At(&'a Time),
    #[cfg(test)]
    Skip,
}

impl<'a> CheckTime<'a> {
    pub(super) fn instant(self) -> Option<&'a Time> {
        match self {
            Self::At(time) => Some(time),
            #[cfg(test)]
            Self::Skip => None,
        }
    }
}

pub(in crate::tls) struct Verifier<'a> {
    rules: Rules<'a>,
    purpose: ChainPurpose,
    /// The OCSP responses the peer stapled, by position in its chain.
    staples: &'a [Option<Vec<u8>>],
    #[cfg(test)]
    pub(super) options: super::policy::PolicyOptions,
}

impl<'a> Verifier<'a> {
    pub(in crate::tls) fn new(
        roots: &'a RootCertStore,
        crls: &'a CrlStore,
        time: CheckTime<'a>,
        policy: &'a SignaturePolicy,
        purpose: ChainPurpose,
    ) -> Self {
        Self {
            rules: Rules {
                roots,
                crls,
                time,
                policy,
            },
            purpose,
            staples: &[],
            #[cfg(test)]
            options: super::policy::PolicyOptions::none(),
        }
    }

    /// The same, for a peer that stapled `staples`: one place for each
    /// certificate it sent, none after the last that carried a response.
    pub(in crate::tls) fn with_staples(mut self, staples: &'a [Option<Vec<u8>>]) -> Self {
        self.staples = staples;
        self
    }
}

type Fingerprint = [u8; 32];

/// An issuer's key with the digest that names it in the signature memos:
/// SHA-256 of the key's canonical SPKI encoding, so one key sent in two
/// encodings (an EC point compressed and not) is one memo entry and one
/// charge. Made together and only together, so a cached verdict can never
/// be looked up with another key's digest.
#[derive(Clone)]
pub(crate) struct IssuerKey {
    key: AnyPublicKey,
    digest: Fingerprint,
}

impl IssuerKey {
    pub(crate) fn new(key: AnyPublicKey) -> Self {
        let digest = crate::hash::sha256(&key.to_spki_der());
        Self { key, digest }
    }
    pub(crate) fn key(&self) -> &AnyPublicKey {
        &self.key
    }
    pub(crate) fn into_key(self) -> AnyPublicKey {
        self.key
    }
    pub(super) fn digest(&self) -> Fingerprint {
        self.digest
    }
}

pub(super) struct Work {
    pub limits: &'static VerifyLimits,
    edges: Vec<(usize, Fingerprint, Result<(), PathError>)>,
    signatures: SignatureWork,
    /// The certificates whose staples failed, each below one issuer. That
    /// verdict holds on every path through the two, since nothing above them
    /// enters it.
    refused: Vec<(usize, IssuerId, PathError)>,
    expansions: usize,
    closures: usize,
    pub comparisons: usize,
}

impl Work {
    fn new() -> Self {
        Self {
            limits: &VERIFY_LIMITS,
            edges: Vec::new(),
            signatures: SignatureWork {
                remaining: VERIFY_LIMITS.signatures,
                crls: Vec::new(),
                staples: Vec::new(),
            },
            refused: Vec::new(),
            expansions: 0,
            closures: 0,
            comparisons: 0,
        }
    }

    fn expand(&mut self) -> Result<(), PathError> {
        self.expansions += 1;
        if self.expansions > self.limits.expansions {
            return Err(PathError::Limit(Limit::Expansions));
        }
        Ok(())
    }

    fn refusal(&self, child: usize, issuer: &IssuerId) -> Option<&PathError> {
        self.refused
            .iter()
            .find(|(i, above, _)| *i == child && above == issuer)
            .map(|(_, _, cause)| cause)
    }

    fn signature(
        &mut self,
        child: usize,
        cert: &CertFields<'_>,
        issuer: &IssuerKey,
        policy: &SignaturePolicy,
    ) -> Result<(), PathError> {
        let (key, digest) = (issuer.key(), issuer.digest());
        if let Some((_, _, verdict)) = self
            .edges
            .iter()
            .find(|(i, k, _)| *i == child && *k == digest)
        {
            return verdict.clone();
        }
        self.signatures.charge()?;
        let verdict = verify_cert_against_issuer(cert, key, policy);
        self.edges.push((child, digest, verdict.clone()));
        verdict
    }
}

/// Certificate edges, CRLs and OCSP responses debit one allowance. A delegated
/// OCSP responder is often checked against the CRLs its issuer's other
/// certificates were.
pub(super) struct SignatureWork {
    remaining: usize,
    crls: Vec<(CrlId, Fingerprint, bool)>,
    /// Whether a delegated responder signed the response of a chain entry, by
    /// the key it was authenticated under. The entry fixes the response and
    /// the certificate it came with, and that one the name of its issuer. Time
    /// and policy are fixed for the search.
    staples: Vec<(usize, Fingerprint, Result<bool, PathError>)>,
}

impl SignatureWork {
    fn charge(&mut self) -> Result<(), PathError> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(PathError::Limit(Limit::Signatures))?;
        Ok(())
    }

    pub fn check_crl(
        &mut self,
        id: CrlId,
        crl: &crate::x509::CertificateRevocationList,
        key: &AnyPublicKey,
        digest: Fingerprint,
    ) -> Result<bool, PathError> {
        if let Some((_, _, ok)) = self.crls.iter().find(|(i, k, _)| *i == id && *k == digest) {
            return Ok(*ok);
        }
        self.charge()?;
        let ok = crl.verify_signature_with(key).is_ok();
        self.crls.push((id, digest, ok));
        Ok(ok)
    }

    /// `authenticate` once for each response and issuer key. It is handed
    /// what to call before each signature check. Running out of signatures is
    /// no verdict on the response.
    pub fn authenticate_staple(
        &mut self,
        entry: usize,
        digest: Fingerprint,
        authenticate: impl FnOnce(&mut dyn FnMut() -> Result<(), PathError>) -> Result<bool, PathError>,
    ) -> Result<bool, PathError> {
        if let Some((_, _, verdict)) = self
            .staples
            .iter()
            .find(|(i, k, _)| *i == entry && *k == digest)
        {
            return verdict.clone();
        }
        let verdict = authenticate(&mut || self.charge());
        if !matches!(verdict, Err(PathError::Limit(_))) {
            self.staples.push((entry, digest, verdict.clone()));
        }
        verdict
    }
}

/// RFC 5280 §6.1 state for one prefix. A recursive call borrows the
/// prefix and advances a private copy. Sibling issuers therefore share
/// only immutable certificate data and the verification-wide Work.
#[derive(Clone)]
struct PathState<'a> {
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
        search: &'a Verifier<'_>,
        anchor: &'a TrustAnchor,
        limits: &VerifyLimits,
    ) -> Result<Self, PathError> {
        let mut state = Self {
            anchor,
            path: Vec::new(),
            remaining: u32::MAX,
            names: Vec::new(),
            policies: PolicyState::new(
                #[cfg(test)]
                &search.options,
                anchor.policy_limits,
                limits.policy_nodes,
            )?,
            purpose: search.purpose,
        };
        state.constrain(&anchor.constraints, CaRole::Anchor)?;
        Ok(state)
    }

    /// For one fixed purpose, intersecting EKUs is a rejection as soon
    /// as any issuer excludes that purpose.
    fn constrain(&mut self, ca: &'a CaConstraints, role: CaRole) -> Result<(), PathError> {
        if !role.permits_eku(&ca.eku, &self.purpose.required_eku()) {
            return Err(PathError::Purpose);
        }
        if let CaStatus::Ca {
            path_len: Some(limit),
        } = ca.status
        {
            self.remaining = self.remaining.min(limit);
        }
        if let Some(names) = &ca.names {
            self.names.push(names);
        }
        Ok(())
    }

    fn descend(&self, child: &'a Candidate<'a>, work: &mut Work) -> Result<Self, PathError> {
        let mut next = self.clone();
        if !child.cert.self_issued {
            next.remaining = next.remaining.checked_sub(1).ok_or(PathError::PathLen)?;
            check_names(&child.cert, &self.names, false, work)?;
        }
        next.constrain(&child.cert.constraints, CaRole::Intermediate)?;
        next.policies
            .intermediate(&child.cert.policies, child.cert.self_issued)?;
        next.path.push(child);
        Ok(next)
    }

    fn finish(&self, leaf: &'a Candidate<'a>, work: &mut Work) -> Result<(), PathError> {
        work.closures += 1;
        if work.closures > work.limits.closures {
            return Err(PathError::Limit(Limit::Closures));
        }
        check_names(
            &leaf.cert,
            &self.names,
            self.purpose == ChainPurpose::Server,
            work,
        )?;
        self.policies.clone().finish(&leaf.cert.policies)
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

#[derive(Clone, Copy)]
enum Issuer<'a> {
    Anchor(&'a TrustAnchor),
    Intermediate(&'a Candidate<'a>),
}

/// Names an issuer within one search. The key alone would not do: certificates
/// for one key differ in the encoding an OCSP `CertID` hashes and in key usage.
#[derive(PartialEq, Eq)]
enum IssuerId {
    Anchor(Fingerprint),
    Intermediate(usize),
}

impl<'a> Issuer<'a> {
    fn id(self) -> IssuerId {
        match self {
            Self::Anchor(a) => IssuerId::Anchor(a.cert_sha256),
            Self::Intermediate(c) => IssuerId::Intermediate(c.index),
        }
    }

    fn view(self) -> IssuerView<'a> {
        match self {
            Self::Anchor(a) => IssuerView {
                name: &a.subject_der,
                spki: &a.spki_der,
                key: &a.key,
                usage: a.key_usage,
            },
            Self::Intermediate(c) => IssuerView {
                name: c.cert.subject,
                spki: c.cert.spki,
                key: &c.key,
                usage: c.cert.usage,
            },
        }
    }
}

impl Verifier<'_> {
    fn candidate<'d>(&self, der: &'d [u8], index: usize) -> Result<Candidate<'d>, PathError> {
        let ParsedCert { fields: cert, key } = Certificate::decode_checked(der)?;
        // Installed anchors may have serial zero. Peer certificates must
        // have positive serials (RFC 5280 section 4.1.2.2).
        if !cert.serial.is_positive() {
            return Err(PathError::InvalidSerial);
        }
        let fingerprint = self.rules.roots.check_distrust(cert.der, cert.spki)?;
        self.rules
            .policy
            .admit_key(&key)
            .map_err(|_| PathError::DisallowedKey)?;
        let role = if index == 0 {
            CaRole::Leaf
        } else {
            CaRole::Intermediate
        };
        role.check_critical_extensions(&cert)
            .map_err(PathError::UnsupportedCritical)?;
        if let Some(now) = self.rules.time.instant()
            && !cert.validity.accepts(now)
        {
            return Err(PathError::Expired);
        }
        let constraints = &cert.constraints;
        let usage = cert.usage;
        if index != 0 && !constraints.status.permits(usage, CaRole::Intermediate) {
            return Err(if matches!(constraints.status, CaStatus::Ca { .. }) {
                PathError::KeyUsage(KeyUsageBit::KeyCertSign)
            } else {
                PathError::NotCa
            });
        }
        Ok(Candidate {
            fingerprint,
            index,
            cert,
            key: IssuerKey::new(key),
            staples: Vec::new(),
        })
    }

    pub fn verify<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedChain<'d>, Error> {
        self.build_path(chain)
            .inspect_err(|error| report!(Event::TlsPathVerificationFailed(error.diagnostic())))
            .map_err(Error::from)
    }

    /// The responses that came with `der`. A certificate sent twice has those of
    /// both entries, although only the first becomes a candidate.
    fn stapled_on(&self, chain: &[Vec<u8>], der: &[u8]) -> Vec<Staple> {
        chain
            .iter()
            .zip(self.staples)
            .enumerate()
            .filter(|(_, (cert, _))| *cert == der)
            .filter_map(|(entry, (_, staple))| {
                let response = OcspResponse::from_der(staple.clone()?).ok();
                Some(Staple { entry, response })
            })
            .collect()
    }

    fn build_path<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedChain<'d>, PathError> {
        super::check_chain_size(chain)?;
        let (target, kind) = self
            .candidate(&chain[0], 0)
            .and_then(|target| {
                let kind = check_leaf_profile(&target.cert, self.purpose)?;
                Ok((target, kind))
            })
            .inspect_err(|error| {
                report!(Event::TlsCertificateRejected {
                    index: 0,
                    cause: error.diagnostic()
                });
            })?;
        debug_assert!(self.staples.len() <= chain.len());
        let mut candidates = alloc::vec![target];
        let mut rejected = Vec::new();
        for (index, der) in chain.iter().enumerate().skip(1) {
            if candidates.iter().any(|c| c.cert.der == der) {
                continue;
            }
            match self.candidate(der, index) {
                Ok(c) => candidates.push(c),
                Err(e) => {
                    report!(Event::TlsCertificateRejected {
                        index,
                        cause: e.diagnostic()
                    });
                    // A readable subject explains why an issuer was unusable
                    // even when strict decoding failed. Only the name is a
                    // hint. Neither the certificate nor its verdict enters
                    // the pool of candidates.
                    if let Ok(c) = Certificate::from_der(der.clone())
                        && let Ok(name) = c.subject_der()
                    {
                        rejected.push(name.to_vec());
                    }
                }
            }
        }
        if !self.staples.is_empty() {
            for candidate in &mut candidates {
                candidate.staples = self.stapled_on(chain, candidate.cert.der);
            }
        }
        self.search_anchors(&candidates, &rejected, kind, &mut Work::new())?;
        let target = candidates.swap_remove(0);
        Ok(VerifiedChain {
            leaf: target.cert,
            leaf_key: target.key.into_key(),
        })
    }

    /// Discover reachable issuer names breadth-first, starting with the
    /// leaf. Each of the bounded pool's names is expanded at most once.
    /// This only selects and orders candidates. Trust flows the other way.
    fn search_anchors(
        &self,
        pool: &[Candidate<'_>],
        rejected: &[Vec<u8>],
        kind: LeafKind,
        work: &mut Work,
    ) -> Result<(), PathError> {
        let leaf = &pool[0];
        let mut failure = PathError::UnknownIssuer;
        let mut order = alloc::vec![leaf];
        let mut sources: Vec<&Candidate<'_>> = Vec::new();
        let mut cursor = 0;
        while cursor < order.len() {
            let child = order[cursor];
            cursor += 1;
            let name = child.cert.issuer;
            if sources.iter().any(|c| c.cert.issuer == name) {
                continue;
            }
            sources.push(child);
            // A name match alone cannot attribute another certificate's
            // expiration or other refusal to this child.
            if rejected.iter().any(|n| n == name) {
                failure.remember(PathError::RejectedIssuer);
            }
            order.extend(pool[1..].iter().filter(|c| c.cert.subject == name));
        }

        // Prefer a direct issuer, then an exact non-issuing pin (which
        // may itself have an external issuer), then longer paths.
        let direct = self
            .rules
            .roots
            .anchors_with_subject(leaf.cert.issuer)
            .map(|a| (leaf, a));
        let pins = self
            .rules
            .roots
            .anchors_with_subject(leaf.cert.subject)
            .filter(|a| !leaf.cert.self_issued && !a.issues() && a.cert_sha256 == leaf.fingerprint)
            .map(|a| (leaf, a));
        let others = sources.into_iter().skip(1).flat_map(|child| {
            self.rules
                .roots
                .anchors_with_subject(child.cert.issuer)
                .map(move |a| (child, a))
        });
        for (child, anchor) in direct.chain(pins).chain(others) {
            work.expand()?;
            let exact = child.index == 0 && anchor.cert_sha256 == leaf.fingerprint;
            let start = (|| {
                if !anchor_allows_path(anchor.issues(), exact)
                    || (kind == LeafKind::ExactAnchor && !exact)
                {
                    return Err(PathError::ExactAnchorRequired);
                }
                if self.rules.roots.anchor_cert_distrusted(anchor) {
                    return Err(PathError::Distrusted);
                }
                self.rules.roots.check_distrust_spki(&anchor.spki_der)?;
                let state = PathState::anchor(self, anchor, work.limits)?;
                if exact {
                    // Preserve signature and CRL checks for self-issued pins.
                    if leaf.cert.self_issued {
                        self.check_edge(leaf, Issuer::Anchor(anchor), work)?;
                    }
                    state.finish(leaf, work)?;
                }
                Ok(state)
            })();
            let result = match start {
                Ok(state) if exact => self.judge_staples(&state, leaf, work),
                Ok(state) => self.walk(&order, Issuer::Anchor(anchor), &state, work),
                Err(e) => {
                    report!(Event::TlsPathRejected {
                        index: child.index,
                        anchor: true,
                        cause: e.diagnostic(),
                    });
                    Err(e)
                }
            };
            match result {
                Err(e @ PathError::Limit(_)) => return Err(e),
                Err(e) => failure.remember(e),
                ok => return ok,
            }
        }
        // Only a missing issuer or a namesake with a different key
        // warrants testing an untrusted self signature. It cannot mask
        // distrust, policy, expiry or revocation.
        if leaf.cert.self_issued
            && matches!(
                failure,
                PathError::UnknownIssuer
                    | PathError::RejectedIssuer
                    | PathError::InvalidSignature
                    | PathError::ExactAnchorRequired
            )
        {
            let spki = leaf.key.key().to_spki_der();
            if !self
                .rules
                .roots
                .anchors_with_subject(leaf.cert.subject)
                .any(|a| a.spki_der == spki)
            {
                match work.signature(leaf.index, &leaf.cert, &leaf.key, self.rules.policy) {
                    Ok(()) => failure.remember(PathError::SelfSigned),
                    Err(e @ PathError::Limit(_)) => return Err(e),
                    Err(_) => {}
                }
            }
        }
        Err(failure)
    }

    fn check_edge(
        &self,
        child: &Candidate<'_>,
        issuer: Issuer<'_>,
        work: &mut Work,
    ) -> Result<(), PathError> {
        let issuer = issuer.view();
        work.signature(child.index, &child.cert, issuer.key, self.rules.policy)?;
        check_revocation(&child.cert, &issuer, &self.rules, &mut work.signatures)
    }

    /// The last check of a path that holds otherwise, and what every path has
    /// to pass to leave the search: each response stapled on one of its
    /// certificates vouches for it. The refusal is noted for exactly the
    /// certificate and issuer it is about, which need not be the last pair.
    fn judge_staples<'a>(
        &self,
        state: &PathState<'a>,
        leaf: &'a Candidate<'a>,
        work: &mut Work,
    ) -> Result<(), PathError> {
        for (child, issuer) in state.edges(Some(leaf)) {
            // The path of an exact pin ends at the leaf, and the pin of a leaf
            // that a CA issued says nothing about that CA. A response cannot
            // be judged then, and RFC 6066 section 8 has a client refuse one
            // that does not satisfy it. A path through the CA may still judge
            // it. (Against the pin itself, the leaf's own key could sign one.)
            let issuer_unknown = !child.cert.self_issued
                && matches!(issuer, Issuer::Anchor(a) if a.cert_sha256 == child.fingerprint);
            let verdict = if issuer_unknown && !child.staples.is_empty() {
                Err(PathError::OcspResponse)
            } else {
                self.check_staples(child, issuer, work)
            };
            if let Err(e) = verdict {
                report!(Event::TlsPathRejected {
                    index: child.index,
                    anchor: matches!(issuer, Issuer::Anchor(_)),
                    cause: e.diagnostic(),
                });
                if !matches!(e, PathError::Limit(_)) {
                    work.refused.push((child.index, issuer.id(), e.clone()));
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// All responses of one certificate, for the gravest fault among them
    /// whatever their order.
    fn check_staples(
        &self,
        child: &Candidate<'_>,
        issuer: Issuer<'_>,
        work: &mut Work,
    ) -> Result<(), PathError> {
        let issuer = issuer.view();
        let mut verdict = Ok(());
        for staple in &child.staples {
            match (
                check_staple(
                    staple,
                    &child.cert,
                    &issuer,
                    &self.rules,
                    &mut work.signatures,
                ),
                &mut verdict,
            ) {
                (Err(e @ PathError::Limit(_)), _) => return Err(e),
                (Err(e), Ok(())) => verdict = Err(e),
                (Err(e), Err(kept)) => kept.remember(e),
                (Ok(()), _) => {}
            }
        }
        verdict
    }

    fn walk<'a>(
        &self,
        order: &[&'a Candidate<'a>],
        issuer: Issuer<'a>,
        state: &PathState<'a>,
        work: &mut Work,
    ) -> Result<(), PathError> {
        let name = issuer.view().name;
        let mut failure = PathError::UnknownIssuer;
        for &child in order {
            let leaf = child.index == 0;
            if child.cert.issuer != name || state.path.iter().any(|c| c.index == child.index) {
                continue;
            }
            // A path completed below may have shown that this one is refused
            // further up. Nothing else through here can stand then, and trying
            // would spend the allowance of the paths that can.
            if let Some(cause) = state
                .edges(None)
                .find_map(|(above, issuer)| work.refusal(above.index, &issuer.id()))
            {
                failure.remember(cause.clone());
                break;
            }
            if let Some(cause) = work.refusal(child.index, &issuer.id()) {
                failure.remember(cause.clone());
                continue;
            }
            // Reserve one position for the leaf. A shorter path can
            // still succeed under the same global work allowance.
            if !leaf && state.path.len() + 1 >= work.limits.depth {
                failure.remember(PathError::PathDepth);
                report!(Event::TlsPathRejected {
                    index: child.index,
                    anchor: matches!(issuer, Issuer::Anchor(_)),
                    cause: PathError::PathDepth.diagnostic(),
                });
                continue;
            }
            work.expand()?;
            let step = self.check_edge(child, issuer, work).and_then(|()| {
                if leaf {
                    state.finish(child, work)?;
                    Ok(None)
                } else {
                    state.descend(child, work).map(Some)
                }
            });
            let result = match step {
                Ok(None) => self.judge_staples(state, child, work),
                Ok(Some(next)) => self.walk(order, Issuer::Intermediate(child), &next, work),
                Err(e) => {
                    report!(Event::TlsPathRejected {
                        index: child.index,
                        anchor: matches!(issuer, Issuer::Anchor(_)),
                        cause: e.diagnostic(),
                    });
                    Err(e)
                }
            };
            match result {
                Err(e @ PathError::Limit(_)) => return Err(e),
                Err(e) => failure.remember(e),
                ok => return ok,
            }
        }
        Err(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        signature_registry::SignatureRefusal,
        test_util::{rsa_test_key_a, rsa_test_key_b},
        tls::pki::test_support::validity,
        x509::DistinguishedName,
    };
    use straumr_diagnostics::CertificateRejection;

    #[test]
    fn critical_extension_is_local_to_the_refusal() {
        use crate::x509::{CertSigner, Extension};
        let key = rsa_test_key_a();
        let cert = Certificate::self_signed_with_extensions(
            &CertSigner::Rsa(&key),
            &DistinguishedName::common_name("unsupported"),
            &validity(),
            1,
            &[Extension {
                oid: alloc::vec![1, 2, 3, 4],
                critical: true,
                value: alloc::vec![5, 0],
            }],
        )
        .unwrap();
        let refusal = Verifier::new(
            &RootCertStore::new(),
            &CrlStore::new(),
            CheckTime::Skip,
            &SignaturePolicy::modern(),
            ChainPurpose::Client,
        )
        .build_path(&[cert.to_der().to_vec()])
        .unwrap_err();
        assert!(matches!(&refusal, PathError::UnsupportedCritical(oid) if oid.arcs() == [1,2,3,4]));
        assert_eq!(
            refusal.diagnostic(),
            CertificateRejection::UnsupportedCritical
        );
        assert_eq!(Error::from(refusal), Error::BadCertificate);
    }

    #[test]
    fn verified_hostname_uses_the_selected_leaf() {
        let cert = Certificate::rsa_server_cert(
            &rsa_test_key_a(),
            &DistinguishedName::common_name("ignored.example"),
            &validity(),
            "leaf.example",
        );
        let mut roots = RootCertStore::new();
        roots.add_der(cert.to_der().to_vec()).unwrap();
        let chain = [cert.to_der().to_vec()];
        let path = Verifier::new(
            &roots,
            &CrlStore::new(),
            CheckTime::Skip,
            &SignaturePolicy::modern(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
        assert!(core::ptr::eq(path.leaf.der, chain[0].as_slice()));
        path.verify_hostname(&crate::tls::ReferenceName::parse("leaf.example").unwrap())
            .unwrap();
        assert_eq!(
            path.verify_hostname(&crate::tls::ReferenceName::parse("ignored.example").unwrap()),
            Err(Error::CertificateNameMismatch)
        );
    }

    #[test]
    fn signature_cache_preserves_refusal_and_budget() {
        let cert = Certificate::self_signed(
            &rsa_test_key_a(),
            &DistinguishedName::common_name("leaf"),
            &validity(),
            1,
            false,
        )
        .unwrap();
        let key = IssuerKey::new(
            SignaturePolicy::modern()
                .key_from_spki(cert.spki_der().unwrap())
                .unwrap(),
        );
        let cert = Certificate::decode_checked(cert.to_der()).unwrap().fields;
        let policy = SignaturePolicy::empty();
        let mut work = Work::new();
        for _ in 0..2 {
            let refusal = work.signature(0, &cert, &key, &policy).unwrap_err();
            assert_eq!(
                refusal,
                PathError::Signature(SignatureRefusal::DisallowedAlgorithm)
            );
            assert_eq!(
                refusal.diagnostic(),
                CertificateRejection::DisallowedAlgorithm
            );
            assert_eq!(work.signatures.remaining, VERIFY_LIMITS.signatures - 1);
        }
    }

    #[test]
    fn untrusted_self_signature_cannot_override_anchor_distrust() {
        let name = DistinguishedName::common_name("namesake");
        let leaf =
            Certificate::self_signed(&rsa_test_key_a(), &name, &validity(), 1, false).unwrap();
        let ca = Certificate::self_signed(&rsa_test_key_b(), &name, &validity(), 2, true).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(ca.to_der().to_vec()).unwrap();
        roots.distrust_cert_sha256(ca.sha256_thumbprint());
        let crls = CrlStore::new();
        let policy = SignaturePolicy::modern();
        let verifier = Verifier::new(
            &roots,
            &crls,
            CheckTime::Skip,
            &policy,
            ChainPurpose::Server,
        );
        let chain = [leaf.to_der().to_vec()];
        let refusal = verifier.build_path(&chain).unwrap_err();
        assert_eq!(refusal, PathError::Distrusted);
        assert_eq!(refusal.diagnostic(), CertificateRejection::Distrusted);
        assert_eq!(verifier.verify(&chain).unwrap_err(), Error::BadCertificate);
    }
}
