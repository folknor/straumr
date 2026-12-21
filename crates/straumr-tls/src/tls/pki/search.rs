//! Bounded path construction. Each branch shares the same work allowance.
//! Only a complete, checked path may supply an OCSP issuer.
use super::crls::CrlId;
use super::policy::{Policies, PolicyState};
use super::store::CaConstraints;
use super::verify::*;
use super::{CrlStore, PolicyOptions, RootCertStore, store::TrustAnchor};
use crate::{
    signature_registry::SignaturePolicy,
    tls::Error,
    x509::{
        AnyPublicKey, CaStatus, Certificate, ExtendedKeyUsageRole, KeyUsage, NameConstraints, Time,
        cert::{CaRole, anchor_allows_path},
        limits::{VERIFY_LIMITS, VerifyLimits},
    },
};
use alloc::vec::Vec;
use straumr_diagnostics::{CertificateRejection, Event, report};

struct Candidate {
    /// Position in the peer's chain, for diagnostics.
    index: usize,
    cert: Certificate,
    fingerprint: Fingerprint,
    key: AnyPublicKey,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    self_issued: bool,
    usage: KeyUsage,
    constraints: CaConstraints,
    policies: Policies,
}

pub(super) struct Search<'a> {
    pub roots: &'a RootCertStore,
    pub crls: &'a CrlStore,
    pub time: Option<&'a Time>,
    pub policy: &'a SignaturePolicy,
    pub purpose: ChainPurpose,
    pub options: &'a PolicyOptions,
}

type Fingerprint = [u8; 32];

pub(super) struct Work {
    pub limits: &'static VerifyLimits,
    edges: Vec<(usize, Fingerprint, bool)>,
    signatures: SignatureWork,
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
            },
            expansions: 0,
            closures: 0,
            comparisons: 0,
        }
    }

    fn expand(&mut self) -> Result<(), Error> {
        self.expansions += 1;
        if self.expansions > self.limits.expansions {
            return Err(Error::PathLimit);
        }
        Ok(())
    }

    fn signature(
        &mut self,
        child: usize,
        cert: &Certificate,
        key: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<(), Error> {
        let digest = crate::hash::sha256(&key.to_spki_der());
        let ok = if let Some((_, _, ok)) = self
            .edges
            .iter()
            .find(|(i, k, _)| *i == child && *k == digest)
        {
            *ok
        } else {
            self.signatures.charge()?;
            let ok = verify_cert_against_issuer(cert, key, policy).is_ok();
            self.edges.push((child, digest, ok));
            ok
        };
        if ok {
            Ok(())
        } else {
            Err(Error::BadCertificate)
        }
    }
}

/// Certificate edges and CRLs debit one allowance. Only the CRL memo
/// is still useful after path selection, for a delegated OCSP responder.
#[derive(Clone, Debug)]
pub(super) struct SignatureWork {
    remaining: usize,
    crls: Vec<(CrlId, Fingerprint, bool)>,
}

impl SignatureWork {
    fn charge(&mut self) -> Result<(), Error> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::PathLimit)?;
        Ok(())
    }

    pub fn check_crl(
        &mut self,
        id: CrlId,
        crl: &crate::x509::CertificateRevocationList,
        key: &AnyPublicKey,
        digest: Fingerprint,
    ) -> Result<bool, Error> {
        if let Some((_, _, ok)) = self.crls.iter().find(|(i, k, _)| *i == id && *k == digest) {
            return Ok(*ok);
        }
        self.charge()?;
        let ok = crl.verify_signature_with(key).is_ok();
        self.crls.push((id, digest, ok));
        Ok(ok)
    }
}

/// RFC 5280 §6.1 state for one prefix. A recursive call borrows the
/// prefix and advances a private copy. Sibling issuers therefore share
/// only immutable certificate data and the verification-wide Work.
#[derive(Clone)]
struct PathState<'a> {
    path: Vec<usize>,
    remaining: u32,
    names: Vec<&'a NameConstraints>,
    policies: PolicyState<'a>,
    purpose: ChainPurpose,
}

impl<'a> PathState<'a> {
    fn anchor(
        search: &'a Search<'_>,
        anchor: &'a TrustAnchor,
        limits: &VerifyLimits,
    ) -> Result<Self, Error> {
        let mut state = Self {
            path: Vec::new(),
            remaining: u32::MAX,
            names: Vec::new(),
            policies: PolicyState::new(search.options, anchor.policy_limits, limits.policy_nodes)?,
            purpose: search.purpose,
        };
        state.constrain(&anchor.constraints)?;
        Ok(state)
    }

    /// For one fixed purpose, intersecting EKUs is a rejection as soon
    /// as any issuer excludes that purpose.
    fn constrain(&mut self, ca: &'a CaConstraints) -> Result<(), Error> {
        if !ca
            .eku
            .permits(self.purpose.required_eku(), ExtendedKeyUsageRole::Ca)
        {
            return Err(Error::BadCertificate);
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

    fn descend(&self, child: &'a Candidate, work: &mut Work) -> Result<Self, Error> {
        let mut next = self.clone();
        if !child.self_issued {
            next.remaining = next.remaining.checked_sub(1).ok_or(Error::BadCertificate)?;
            check_names(&child.cert, &self.names, false, work)?;
        }
        next.constrain(&child.constraints)?;
        next.policies
            .intermediate(&child.policies, child.self_issued)?;
        next.path.push(child.index);
        Ok(next)
    }

    fn finish(&self, leaf: &'a Candidate, work: &mut Work) -> Result<(), Error> {
        work.closures += 1;
        if work.closures > work.limits.closures {
            return Err(Error::PathLimit);
        }
        check_names(
            &leaf.cert,
            &self.names,
            self.purpose == ChainPurpose::Server,
            work,
        )?;
        self.policies.clone().finish(&leaf.policies)
    }
}

#[derive(Clone, Copy)]
enum Issuer<'a> {
    Anchor(&'a TrustAnchor),
    Intermediate(&'a Candidate),
}

impl Issuer<'_> {
    fn leaf_issuer(self) -> Result<IssuerIdentity, Error> {
        match self {
            Self::Anchor(a) => Ok(IssuerIdentity::from_anchor(a)),
            Self::Intermediate(c) => IssuerIdentity::from_cert(&c.cert),
        }
    }
}

impl Search<'_> {
    fn candidate(&self, der: &[u8], index: usize) -> Result<Candidate, Error> {
        let bad = |_| Error::BadCertificate;
        let (cert, key) = Certificate::decode_checked(der.to_vec()).map_err(bad)?;
        // Some installed trust anchors have serial zero. Peer certificates
        // on the selected path must have a positive serial (RFC 5280 §4.1.2.2).
        if !cert.serial_number().map_err(bad)?.is_positive() {
            return Err(Error::BadCertificate);
        }
        let fingerprint = self.roots.check_distrust(&cert)?;
        self.policy.admit_key(&key).map_err(bad)?;
        crate::x509::CertProfile::TlsPath
            .check_critical_extensions(&cert)
            .map_err(bad)?;
        if let Some(now) = self.time
            && !cert.validity().map_err(bad)?.accepts(now)
        {
            return Err(Error::CertificateExpired);
        }
        let constraints = CaConstraints::parse(&cert).map_err(bad)?;
        let usage = cert.key_usage().map_err(bad)?;
        if index != 0 && !constraints.status.permits(usage, CaRole::Intermediate) {
            return Err(Error::BadCertificate);
        }
        Ok(Candidate {
            fingerprint,
            constraints,
            usage,
            policies: Policies::parse(&cert).map_err(bad)?,
            self_issued: cert.is_self_issued().map_err(bad)?,
            index,
            subject: cert.subject_der().map_err(bad)?.to_vec(),
            issuer: cert.issuer_der().map_err(bad)?.to_vec(),
            cert,
            key,
        })
    }

    pub fn verify(&self, chain: &[Vec<u8>]) -> Result<VerifiedChain, Error> {
        super::check_chain_size(chain)?;
        let leaf = &chain[0];
        let (target, kind) = self
            .candidate(leaf, 0)
            .and_then(|target| {
                let kind = check_leaf_profile(&target.cert, self.purpose)?;
                Ok((target, kind))
            })
            .inspect_err(|error| {
                report!(Event::TlsCertificateRejected {
                    index: 0,
                    cause: rejection(error)
                });
            })?;
        let mut candidates = alloc::vec![target];
        let mut rejected = Vec::new();
        for (index, der) in chain.iter().enumerate().skip(1) {
            if candidates.iter().any(|c| c.cert.to_der() == der) {
                continue;
            }
            match self.candidate(der, index) {
                Ok(c) => candidates.push(c),
                Err(e) => {
                    report!(Event::TlsCertificateRejected {
                        index,
                        cause: rejection(&e)
                    });
                    if let Ok(c) = Certificate::from_der(der.clone())
                        && let Ok(name) = c.subject_der()
                    {
                        rejected.push((name.to_vec(), e));
                    }
                }
            }
        }
        let mut work = Work::new();
        let identity = self
            .search_anchors(&candidates, &rejected, kind, &mut work)
            .map_err(|e| self.blame_self_signed(&candidates[0], e))?;
        Ok(VerifiedChain {
            leaf_key: candidates.swap_remove(0).key,
            leaf_issuer: LeafIssuer {
                identity,
                signatures: work.signatures,
            },
        })
    }

    /// A self-signed leaf that no anchor vouches for failed for that reason,
    /// even if an unrelated anchor of the same name made it look forged.
    fn blame_self_signed(&self, leaf: &Candidate, e: Error) -> Error {
        if !leaf.self_issued {
            return e;
        }
        let spki = leaf.key.to_spki_der();
        if matches!(e, Error::UnknownIssuer | Error::BadCertificate)
            && !self
                .roots
                .anchors_with_subject(&leaf.subject)
                .any(|a| a.spki_der == spki)
            && verify_cert_against_issuer(&leaf.cert, &leaf.key, self.policy).is_ok()
        {
            Error::SelfSignedCertificate
        } else {
            e
        }
    }

    /// Discover reachable issuer names breadth-first, starting with the
    /// leaf. Each of the bounded pool's names is expanded at most once.
    /// This only selects and orders candidates. Trust flows the other way.
    fn search_anchors(
        &self,
        pool: &[Candidate],
        rejected: &[(Vec<u8>, Error)],
        kind: LeafKind,
        work: &mut Work,
    ) -> Result<IssuerIdentity, Error> {
        let leaf = &pool[0];
        let mut failure = Error::UnknownIssuer;
        let mut order = alloc::vec![leaf];
        let mut sources: Vec<&Candidate> = Vec::new();
        let mut cursor = 0;
        while cursor < order.len() {
            let child = order[cursor];
            cursor += 1;
            let name = child.issuer.as_slice();
            if sources.iter().any(|c| c.issuer == name) {
                continue;
            }
            sources.push(child);
            if let Some((_, e)) = rejected.iter().find(|(n, _)| n == name) {
                remember(&mut failure, e.clone());
            }
            order.extend(pool[1..].iter().filter(|c| c.subject == name));
        }

        // Prefer a direct issuer, then an exact non-issuing pin (which
        // may itself have an external issuer), then longer paths.
        let direct = self
            .roots
            .anchors_with_subject(&leaf.issuer)
            .map(|a| (leaf, a));
        let pins = self
            .roots
            .anchors_with_subject(&leaf.subject)
            .filter(|a| !leaf.self_issued && !a.issues() && a.cert_sha256 == leaf.fingerprint)
            .map(|a| (leaf, a));
        let others = sources.into_iter().skip(1).flat_map(|child| {
            self.roots
                .anchors_with_subject(&child.issuer)
                .map(move |a| (child, a))
        });
        for (child, anchor) in direct.chain(pins).chain(others) {
            work.expand()?;
            let exact = child.index == 0 && anchor.cert_sha256 == leaf.fingerprint;
            let start = (|| {
                if !anchor_allows_path(anchor.issues(), exact)
                    || (kind == LeafKind::ExactAnchor && !exact)
                    || self.roots.anchor_cert_distrusted(anchor)
                {
                    return Err(Error::BadCertificate);
                }
                self.roots.check_distrust_spki(&anchor.spki_der)?;
                let state = PathState::anchor(self, anchor, work.limits)?;
                if exact {
                    // Preserve signature and CRL checks for self-issued pins.
                    if leaf.self_issued {
                        self.check_edge(leaf, &anchor.key, anchor.key_usage, work)?;
                    }
                    state.finish(leaf, work)?;
                }
                Ok(state)
            })();
            let result = match start {
                Ok(_) if exact => return Ok(IssuerIdentity::from_anchor(anchor)),
                Ok(state) => self.walk(&order, Issuer::Anchor(anchor), &state, work),
                Err(e) => {
                    report!(Event::TlsPathRejected {
                        index: child.index,
                        anchor: true,
                        cause: rejection(&e),
                    });
                    Err(e)
                }
            };
            match result {
                Err(Error::PathLimit) => return Err(Error::PathLimit),
                Err(e) => remember(&mut failure, e),
                ok => return ok,
            }
        }
        Err(failure)
    }

    fn check_edge(
        &self,
        child: &Candidate,
        key: &AnyPublicKey,
        usage: KeyUsage,
        work: &mut Work,
    ) -> Result<(), Error> {
        work.signature(child.index, &child.cert, key, self.policy)?;
        check_revocation(
            &child.cert,
            key,
            usage,
            self.crls,
            self.time,
            self.policy,
            &mut work.signatures,
        )
    }

    fn walk<'a>(
        &self,
        order: &[&'a Candidate],
        issuer: Issuer<'a>,
        state: &PathState<'a>,
        work: &mut Work,
    ) -> Result<IssuerIdentity, Error> {
        let (name, key, usage) = match issuer {
            Issuer::Anchor(a) => (&a.subject_der, &a.key, a.key_usage),
            Issuer::Intermediate(c) => (&c.subject, &c.key, c.usage),
        };
        let mut failure = Error::UnknownIssuer;
        for &child in order {
            let leaf = child.index == 0;
            if &child.issuer != name
                || state.path.contains(&child.index)
                || (!leaf && state.path.len() + 1 >= work.limits.depth)
            {
                continue;
            }
            work.expand()?;
            let step = self.check_edge(child, key, usage, work).and_then(|()| {
                if leaf {
                    state.finish(child, work)?;
                    Ok(None)
                } else {
                    state.descend(child, work).map(Some)
                }
            });
            let result = match step {
                Ok(None) => return issuer.leaf_issuer(),
                Ok(Some(next)) => self.walk(order, Issuer::Intermediate(child), &next, work),
                Err(e) => {
                    if e != Error::PathLimit {
                        report!(Event::TlsPathRejected {
                            index: child.index,
                            anchor: matches!(issuer, Issuer::Anchor(_)),
                            cause: rejection(&e),
                        });
                    }
                    Err(e)
                }
            };
            match result {
                Err(Error::PathLimit) => return Err(Error::PathLimit),
                Err(e) => remember(&mut failure, e),
                ok => return ok,
            }
        }
        Err(failure)
    }
}

fn rejection(error: &Error) -> CertificateRejection {
    match error {
        Error::CertificateExpired => CertificateRejection::Expired,
        Error::CertificateRevoked => CertificateRejection::Revoked,
        Error::UnknownIssuer => CertificateRejection::UnknownIssuer,
        Error::PathLimit => CertificateRejection::PathLimit,
        _ => CertificateRejection::Invalid,
    }
}

fn remember(failure: &mut Error, e: Error) {
    if *failure == Error::UnknownIssuer
        || e == Error::CertificateRevoked
        || (*failure == Error::BadCertificate && e == Error::CertificateExpired)
    {
        *failure = e;
    }
}
