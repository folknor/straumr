//! Bounded path construction. Each branch shares the same work allowance.
//! Only a complete, checked path may supply an OCSP issuer.
use super::verify::*;
use super::{CrlStore, PathBudget, PolicyOptions, RootCertStore, store::TrustAnchor};
use crate::{
    signature_registry::SignaturePolicy,
    tls::Error,
    x509::{AnyPublicKey, Certificate, KeyUsageBits, Time},
};
use alloc::vec::Vec;
use straumr_diagnostics::{CertificateRejection, Event, report};

struct Candidate {
    /// Position in the peer's chain, for diagnostics.
    index: usize,
    cert: Certificate,
    key: AnyPublicKey,
    subject: Vec<u8>,
    issuer: Vec<u8>,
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

#[derive(Default)]
pub(super) struct Work {
    budget: PathBudget,
    edges: Vec<(usize, Fingerprint, bool)>,
    crls: Vec<(usize, Fingerprint, bool)>,
    expansions: usize,
    closures: usize,
    pub comparisons: usize,
}

impl Work {
    fn charge(&self) -> Result<(), Error> {
        if self.edges.len() + self.crls.len() >= self.budget.signatures {
            return Err(Error::PathLimit);
        }
        Ok(())
    }

    pub fn check_crl(
        &mut self,
        crl: &crate::x509::CertificateRevocationList,
        key: &AnyPublicKey,
        spki: &[u8],
    ) -> Result<bool, Error> {
        // The immutable CrlStore outlives Work, so an address identifies a
        // CRL throughout the search without hashing its DER on every visit.
        let id = core::ptr::from_ref(crl).addr();
        let digest = crate::hash::sha256(spki);
        if let Some((_, _, ok)) = self.crls.iter().find(|(i, k, _)| *i == id && *k == digest) {
            return Ok(*ok);
        }
        self.charge()?;
        let ok = crl.verify_signature_with(key).is_ok();
        self.crls.push((id, digest, ok));
        Ok(ok)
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
            self.charge()?;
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

impl Search<'_> {
    fn candidate(&self, der: &[u8], index: usize) -> Result<Candidate, Error> {
        let leaf = index == 0;
        let bad = |_| Error::BadCertificate;
        let (cert, key) = Certificate::decode_checked(der.to_vec()).map_err(bad)?;
        // Some installed trust anchors have serial zero. Peer certificates
        // on the selected path must have a positive serial (RFC 5280 §4.1.2.2).
        if !cert.serial_number().map_err(bad)?.is_positive() {
            return Err(Error::BadCertificate);
        }
        self.roots.check_distrust(&cert)?;
        check_key(&key, self.policy).map_err(bad)?;
        crate::x509::CertProfile::TlsPath
            .check_critical_extensions(&cert)
            .map_err(bad)?;
        if let Some(now) = self.time
            && !cert.validity().map_err(bad)?.accepts(now)
        {
            return Err(Error::CertificateExpired);
        }
        if leaf {
            // The anchor closure requires the exact local certificate for a CA leaf.
            check_leaf_profile(&cert, self.purpose, true)?;
        } else {
            let ca = cert
                .basic_constraints()
                .map_err(bad)?
                .is_some_and(|(ca, _)| ca);
            let ku = cert.key_usage().map_err(bad)?;
            if !ca || ku.is_some_and(|m| m & KeyUsageBits::KEY_CERT_SIGN.0 == 0) {
                return Err(Error::BadCertificate);
            }
        }
        Ok(Candidate {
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
        let mut candidates = alloc::vec![self.candidate(leaf, 0).inspect_err(|error| {
            report!(Event::TlsCertificateRejected {
                index: 0,
                cause: rejection(error)
            });
        })?];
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
        // Prefer short paths, but a name match alone conveys no trust.
        candidates[1..]
            .sort_by_cached_key(|c| self.roots.anchors_with_subject(&c.issuer).next().is_none());
        let mut work = Work::default();
        let issuer = self
            .walk(&candidates, &rejected, &mut alloc::vec![0], &mut work)
            .map_err(|e| self.blame_self_signed(&candidates[0], e))?;
        Ok(VerifiedChain {
            leaf_key: candidates.swap_remove(0).key,
            leaf_issuer: issuer,
        })
    }

    /// A self-signed leaf that no anchor vouches for failed for that reason,
    /// even if an unrelated anchor of the same name made it look forged.
    fn blame_self_signed(&self, leaf: &Candidate, e: Error) -> Error {
        let spki = leaf.key.to_spki_der();
        if matches!(e, Error::UnknownIssuer | Error::BadCertificate)
            && !self
                .roots
                .anchors_with_subject(&leaf.subject)
                .any(|a| a.spki_der == spki)
            && is_self_signed(&leaf.cert, self.policy)
        {
            Error::SelfSignedCertificate
        } else {
            e
        }
    }

    fn walk(
        &self,
        pool: &[Candidate],
        rejected: &[(Vec<u8>, Error)],
        path: &mut Vec<usize>,
        work: &mut Work,
    ) -> Result<LeafIssuer, Error> {
        let idx = path[path.len() - 1];
        let child = &pool[idx];
        let mut failure = rejected
            .iter()
            .find(|(n, _)| n == &child.issuer)
            .map_or(Error::UnknownIssuer, |(_, e)| e.clone());
        let pinned = idx == 0 && child.subject != child.issuer;
        let extra = self
            .roots
            .anchors_with_subject(&child.subject)
            .filter(|a| pinned && a.pinned.as_deref() == Some(child.cert.to_der()));
        for anchor in self.roots.anchors_with_subject(&child.issuer).chain(extra) {
            work.expansions += 1;
            if work.expansions > work.budget.expansions {
                return Err(Error::PathLimit);
            }
            match self.close(pool, path, anchor, work) {
                Err(Error::PathLimit) => return Err(Error::PathLimit),
                Err(e) => {
                    report!(Event::TlsPathRejected {
                        index: child.index,
                        anchor: true,
                        cause: rejection(&e),
                    });
                    remember(&mut failure, e);
                }
                ok => return ok,
            }
        }
        for (i, issuer) in pool.iter().enumerate().skip(1) {
            if child.issuer != issuer.subject || path.contains(&i) {
                continue;
            }
            work.expansions += 1;
            if path.len() >= work.budget.depth {
                break;
            }
            if work.expansions > work.budget.expansions {
                return Err(Error::PathLimit);
            }
            let step = (|| {
                work.signature(idx, &child.cert, &issuer.key, self.policy)?;
                check_revocation(
                    &child.cert,
                    &issuer.key,
                    issuer.cert.key_usage().map_err(|_| Error::BadCertificate)?,
                    self.crls,
                    self.time,
                    self.policy,
                    work,
                )
            })();
            let result = match step {
                // Failures further up were reported where they happened.
                Ok(()) => {
                    path.push(i);
                    let r = self.walk(pool, rejected, path, work);
                    path.pop();
                    r
                }
                Err(e) => {
                    if e != Error::PathLimit {
                        report!(Event::TlsPathRejected {
                            index: child.index,
                            anchor: false,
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

    fn close(
        &self,
        pool: &[Candidate],
        ids: &[usize],
        a: &TrustAnchor,
        work: &mut Work,
    ) -> Result<LeafIssuer, Error> {
        let i = ids[ids.len() - 1];
        let top = &pool[i];
        if self.roots.anchor_cert_distrusted(a) {
            return Err(Error::BadCertificate);
        }
        self.roots.check_distrust_spki(&a.spki_der)?;
        let exact = i == 0 && a.cert_sha256 == top.cert.sha256_thumbprint();
        if (a.pinned.is_some()
            || pool[0]
                .cert
                .basic_constraints()
                .map_err(|_| Error::BadCertificate)?
                .is_some_and(|(ca, _)| ca))
            && !exact
        {
            return Err(Error::BadCertificate);
        }
        if !exact || top.issuer == top.subject {
            work.signature(i, &top.cert, &a.key, self.policy)?;
            check_revocation(
                &top.cert,
                &a.key,
                a.key_usage,
                self.crls,
                self.time,
                self.policy,
                work,
            )?;
        }
        work.closures += 1;
        if work.closures > work.budget.closures {
            return Err(Error::PathLimit);
        }
        let path: Vec<_> = ids.iter().map(|i| pool[*i].cert.clone()).collect();
        enforce_constraints(&path, self.purpose)?;
        enforce_anchor_constraints(&path, a, self.purpose)?;
        enforce_name_constraints(&path, a.name_constraints.as_ref(), self.purpose, work)?;
        super::policy::check_policies(&path, self.options, work.budget.policy_nodes)?;
        match path.get(1) {
            Some(issuer) => LeafIssuer::from_cert(issuer),
            None => Ok(LeafIssuer::from_anchor(a)),
        }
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
