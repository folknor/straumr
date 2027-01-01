//! The work shared across branches, including the checks of a chosen path.
use super::{Candidate, CandidateId, Issuer};
use crate::pki::{
    error::{CertificateReason, PathLimit, SignatureFault},
    judgement::{Judgement, SearchDetail, Trail},
    keys::{AdmittedCrl, IssuerKey, KeyId},
    limits::VERIFY_LIMITS,
    verify::admit_certificate,
};
use crate::{
    model::{CrlRejection, PkiCrl},
    signature_registry::SignaturePolicy,
};
use alloc::vec::Vec;

#[derive(Default)]
pub(in crate::pki) struct Comparisons(usize);
impl Comparisons {
    pub(in crate::pki) fn compare_names(
        &mut self,
        names: usize,
        subtrees: usize,
    ) -> Result<(), CertificateReason> {
        self.0 = self.0.saturating_add(names.saturating_mul(subtrees));
        if self.0 > VERIFY_LIMITS.comparisons {
            return Err(CertificateReason::Limit(PathLimit::Comparisons));
        }
        Ok(())
    }
}
pub(super) struct Work {
    // Edges and CRLs together have at most one entry per signature spent.
    // Scan these short lists by position first. Only matching positions
    // need a key digest comparison, and neither table needs a hash index.
    edges: Vec<(CandidateId, KeyId, Result<(), SignatureFault>)>,
    pub(super) signatures: SignatureWork,
    pub(super) comparisons: Comparisons,
    closures: usize,
}
impl Work {
    pub(super) fn new(judgement: Judgement) -> Self {
        Self {
            edges: Vec::new(),
            signatures: SignatureWork::new(judgement),
            comparisons: Comparisons::default(),
            closures: 0,
        }
    }
    pub(super) fn close(&mut self) -> Result<(), CertificateReason> {
        self.closures += 1;
        if self.closures > VERIFY_LIMITS.closures {
            return Err(CertificateReason::Limit(PathLimit::Closures));
        }
        Ok(())
    }
    /// Tells that `child` does not hold below `anchor`, or below another certificate.
    pub(super) fn rejected(
        &mut self,
        child: CandidateId,
        issuer: Issuer<'_>,
        reason: &CertificateReason,
    ) {
        // A platform-only certificate has no presentation index to report.
        let Some(child_index) = child.position() else {
            return;
        };
        self.signatures.trail.tell(SearchDetail::PathRejected {
            child_index,
            issuer: issuer.diagnostic(),
            cause: reason.diagnostic(),
        });
    }

    /// What the signature says, unless the allowance is used up.
    pub(super) fn signature(
        &mut self,
        child: &Candidate<'_>,
        issuer: &IssuerKey,
        policy: &SignaturePolicy,
    ) -> Result<Result<(), SignatureFault>, CertificateReason> {
        let (key, digest) = (issuer.key(), issuer.digest());
        if let Some((_, _, verdict)) = self
            .edges
            .iter()
            .find(|(i, k, _)| *i == child.id && *k == digest)
        {
            return Ok(verdict.clone());
        }
        // As for CRLs, only execution spends a signature. The memo is
        // therefore bounded by that same allowance even for many namesakes.
        let admitted = match admit_certificate(&child.cert, key, policy) {
            Ok(pair) => pair,
            Err(reason) => return Ok(Err(reason)),
        };
        self.signatures.charge()?;
        let verdict = admitted.verify().map_err(SignatureFault::Invalid);
        self.edges.push((child.id, digest, verdict.clone()));
        Ok(verdict)
    }
}

use crate::pki::limits::{Exhausted, SignatureBudget};
impl From<Exhausted> for CertificateReason {
    fn from(_: Exhausted) -> Self {
        Self::Limit(PathLimit::Signatures)
    }
}

/// Certificate edges, CRLs and OCSP responses debit one allowance. A delegated
/// OCSP responder is often checked against the CRLs its issuer's other
/// certificates were. All of them tell what they find on one trail.
pub(in crate::pki) struct SignatureWork {
    pub(super) trail: Trail,
    pub(super) budget: SignatureBudget,
    // Shares the bound and lookup order of Work::edges.
    crls: Vec<(PkiCrl, KeyId, bool)>,
    /// Whether one of those the response of a chain entry may be signed by did sign
    /// it: the issuer (`None`) or a certificate in the response, by its position
    /// there. The issuer goes by its key. The entry fixes the response and
    /// the certificate it came with, and that one the name of its issuer. Time
    /// and policy are fixed for the search. Who comes into question is not part
    /// of it, since that depends on how the issuer's key is spelled.
    staples: Vec<StapleVerdict>,
}

struct StapleVerdict {
    entry: crate::OcspIndex,
    signer: Option<crate::x509::ocsp::EmbeddedIndex>,
    issuer: KeyId,
    verdict: Result<(), CertificateReason>,
}

#[cfg(feature = "system-trust")]
impl SignatureWork {
    /// Tells that the response sent with `entry` could not establish a status.
    pub fn staple_skipped(
        &mut self,
        entry: crate::OcspIndex,
        child_index: crate::ChainIndex,
        issuer: Option<crate::SpkiSha256>,
        cause: crate::model::StapleRejection,
    ) {
        self.trail.staple_skipped(entry, child_index, issuer, cause);
    }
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
        child_index: Option<crate::ChainIndex>,
        issuer: crate::CertSha256,
        list: PkiCrl,
        cause: CrlRejection,
    ) {
        self.trail.tell(SearchDetail::CrlSkipped {
            list,
            child_index,
            issuer,
            cause,
        });
    }

    /// To be asked before each signature check.
    pub fn charge(&mut self) -> Result<(), Exhausted> {
        self.budget.charge()
    }

    pub fn check_crl(
        &mut self,
        id: PkiCrl,
        crl: AdmittedCrl<'_>,
    ) -> Result<bool, CertificateReason> {
        let digest = crl.digest();
        if let Some((_, _, ok)) = self.crls.iter().find(|(i, k, _)| *i == id && *k == digest) {
            return Ok(*ok);
        }
        self.charge()?;
        let ok = crl.verify();
        self.crls.push((id, digest, ok));
        Ok(ok)
    }

    /// `authenticate` once for each response, signer and issuer key. It is handed
    /// what to call before each signature check. Running out of signatures is
    /// no verdict on the response.
    pub fn authenticate_staple(
        &mut self,
        entry: crate::OcspIndex,
        signer: Option<crate::x509::ocsp::EmbeddedIndex>,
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
