//! Bounded path construction. Each branch shares the same work allowance.
//! Only a complete, checked path may supply an OCSP issuer.
use super::crls::CrlId;
use super::error::{Limit, PathError};
use super::policy::PolicyState;
use super::verify::*;
use super::{
    CrlStore, RootCertStore, name_constraints::check_names, revocation::check_revocation,
    store::TrustAnchor,
};
pub(in crate::tls) use crate::x509::cert::ChainPurpose;
use crate::x509::cert::{CaConstraints, CertFields, ParsedCert};
use crate::{
    signature_registry::SignaturePolicy,
    tls::Error,
    x509::{
        AnyPublicKey, CaStatus, Certificate, KeyUsage, KeyUsageBit, NameConstraints, Time,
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
    roots: &'a RootCertStore,
    crls: &'a CrlStore,
    time: CheckTime<'a>,
    policy: &'a SignaturePolicy,
    purpose: ChainPurpose,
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
            roots,
            crls,
            time,
            policy,
            purpose,
            #[cfg(test)]
            options: super::policy::PolicyOptions::none(),
        }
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

    fn expand(&mut self) -> Result<(), PathError> {
        self.expansions += 1;
        if self.expansions > self.limits.expansions {
            return Err(PathError::Limit(Limit::Expansions));
        }
        Ok(())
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

/// Certificate edges and CRLs debit one allowance. Only the CRL memo
/// is still useful after path selection, for a delegated OCSP responder.
#[derive(Clone, Debug)]
pub(super) struct SignatureWork {
    remaining: usize,
    crls: Vec<(CrlId, Fingerprint, bool)>,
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
        search: &'a Verifier<'_>,
        anchor: &'a TrustAnchor,
        limits: &VerifyLimits,
    ) -> Result<Self, PathError> {
        let mut state = Self {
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
        next.path.push(child.index);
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
}

#[derive(Clone, Copy)]
enum Issuer<'a> {
    Anchor(&'a TrustAnchor),
    Intermediate(&'a Candidate<'a>),
}

impl Issuer<'_> {
    fn leaf_issuer(self) -> IssuerIdentity {
        match self {
            Self::Anchor(a) => IssuerIdentity::from_anchor(a),
            Self::Intermediate(c) => IssuerIdentity::from_cert(&c.cert),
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
        let fingerprint = self.roots.check_distrust(cert.der, cert.spki)?;
        self.policy
            .admit_key(&key)
            .map_err(|_| PathError::DisallowedKey)?;
        let role = if index == 0 {
            CaRole::Leaf
        } else {
            CaRole::Intermediate
        };
        role.check_critical_extensions(&cert)
            .map_err(PathError::UnsupportedCritical)?;
        if let Some(now) = self.time.instant()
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
        })
    }

    pub fn verify<'d>(&self, chain: &'d [Vec<u8>]) -> Result<VerifiedChain<'d>, Error> {
        self.build_path(chain)
            .inspect_err(|error| report!(Event::TlsPathVerificationFailed(error.diagnostic())))
            .map_err(Error::from)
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
        let mut work = Work::new();
        let identity = self.search_anchors(&candidates, &rejected, kind, &mut work)?;
        let target = candidates.swap_remove(0);
        Ok(VerifiedChain {
            leaf: target.cert,
            leaf_key: target.key.into_key(),
            leaf_issuer: LeafIssuer {
                identity,
                signatures: work.signatures,
            },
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
    ) -> Result<IssuerIdentity, PathError> {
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
            .roots
            .anchors_with_subject(leaf.cert.issuer)
            .map(|a| (leaf, a));
        let pins = self
            .roots
            .anchors_with_subject(leaf.cert.subject)
            .filter(|a| !leaf.cert.self_issued && !a.issues() && a.cert_sha256 == leaf.fingerprint)
            .map(|a| (leaf, a));
        let others = sources.into_iter().skip(1).flat_map(|child| {
            self.roots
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
                if self.roots.anchor_cert_distrusted(anchor) {
                    return Err(PathError::Distrusted);
                }
                self.roots.check_distrust_spki(&anchor.spki_der)?;
                let state = PathState::anchor(self, anchor, work.limits)?;
                if exact {
                    // Preserve signature and CRL checks for self-issued pins.
                    if leaf.cert.self_issued {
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
                .roots
                .anchors_with_subject(leaf.cert.subject)
                .any(|a| a.spki_der == spki)
            {
                match work.signature(leaf.index, &leaf.cert, &leaf.key, self.policy) {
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
        key: &IssuerKey,
        usage: KeyUsage,
        work: &mut Work,
    ) -> Result<(), PathError> {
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
        order: &[&'a Candidate<'a>],
        issuer: Issuer<'a>,
        state: &PathState<'a>,
        work: &mut Work,
    ) -> Result<IssuerIdentity, PathError> {
        let (name, key, usage) = match issuer {
            Issuer::Anchor(a) => (a.subject_der.as_slice(), &a.key, a.key_usage),
            Issuer::Intermediate(c) => (c.cert.subject, &c.key, c.cert.usage),
        };
        let mut failure = PathError::UnknownIssuer;
        for &child in order {
            let leaf = child.index == 0;
            if child.cert.issuer != name || state.path.contains(&child.index) {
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
            let step = self.check_edge(child, key, usage, work).and_then(|()| {
                if leaf {
                    state.finish(child, work)?;
                    Ok(None)
                } else {
                    state.descend(child, work).map(Some)
                }
            });
            let result = match step {
                Ok(None) => return Ok(issuer.leaf_issuer()),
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
