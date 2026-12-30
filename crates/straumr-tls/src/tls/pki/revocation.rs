//! CRL and stapled OCSP evaluation for certificate paths (RFC 6066 §8 /
//! RFC 8446 §4.4.2.1 / RFC 6960).
//!
//! A stapled `OCSPResponse` speaks about the certificate it came with and is
//! signed by (or delegated from) the certificate that *issued* that one. The
//! chain verifier ([`super::search`]) closes the path at the first
//! certificate anchored by the store and discards whatever the peer sent
//! above it, so the issuer is NOT simply the next certificate sent: when the
//! leaf anchors directly on a stored root, `chain[1]` - if present - is an
//! arbitrary peer-chosen certificate nobody validated. Evaluating the staple
//! against it would let a peer holding a revoked leaf append a self-signed
//! "issuer" and staple a self-signed `good` for it (and, less dramatically,
//! break stapling whenever `chain[1]` is a cross-certificate rather than the
//! anchor). The search supplies the issuer to `check_staple`: the matched
//! trust anchor or the CA one step up the path it completed.

#[cfg(test)]
use super::CrlStore;
use super::crls::{Coverage, Expiry, Lists};
use super::error::{CertificateReason, Fault, OcspRefusal};
use super::store::RootCertStore;
#[cfg(test)]
use crate::tls::pki::limits::VERIFY_LIMITS;
use crate::x509::{
    KeyUsage,
    cert::CertFields,
    ocsp::{CandidateSigner, OcspCheckError},
};

use crate::signature_registry::SignaturePolicy;
#[cfg(test)]
use crate::x509::Certificate;
use crate::x509::{OcspCertStatus, OcspCheckOptions, OcspError, OcspResponse, Time};
use alloc::boxed::Box;

pub(crate) use crate::x509::ocsp::verify::Pair;
use crate::x509::ocsp::verify::{Failure, SignerFailure, authenticate};
impl SignerFailure for CertificateReason {
    fn kind(&self) -> Failure {
        match self {
            Self::Limit(_) => Failure::Exhausted,
            Self::OcspResponse(OcspRefusal::Responder(_)) => Failure::Responder,
            _ => Failure::Ordinary,
        }
    }
}

/// A response as the peer sent it, for one certificate.
pub(super) struct Staple {
    /// The first occurrence of its certificate, even for a later response.
    pub(super) first: crate::tls::ChainIndex,
    /// Position in the peer's chain of the entry that carried it. It names the
    /// response, since one certificate can be sent twice.
    pub(super) entry: crate::tls::OcspIndex,
    /// Why it cannot be used is kept until a path has to do with it.
    pub(super) response: Result<OcspResponse, OcspError>,
}

impl Staple {
    pub(super) fn read(
        first: crate::tls::ChainIndex,
        entry: crate::tls::OcspIndex,
        data: &[u8],
    ) -> Self {
        Self {
            first,
            entry,
            response: OcspResponse::from_der(data.to_vec()),
        }
    }
}

/// What a certificate of a path is checked against: the certificate or anchor
/// one step up.
#[derive(Clone, Copy)]
pub(super) struct IssuerView<'a> {
    pub(super) fingerprint: crate::CertSha256,
    /// Where the peer sent it, `None` for a local anchor.
    pub(super) position: Option<crate::tls::ChainIndex>,
    pub(super) name: crate::x509::NameRef<'a>,
    /// Original issuer SPKI. Use its public key bits for `CertID` even when
    /// the key has other equivalent encodings.
    pub(super) spki: crate::x509::SpkiRef<'a>,
    pub(super) key: &'a super::keys::IssuerKey,
    pub(super) usage: KeyUsage,
}

/// The trust a path is judged under, at one time.
#[derive(Clone, Copy)]
pub(super) struct Rules<'a> {
    pub(super) roots: &'a RootCertStore,
    pub(super) crls: Lists<'a>,
    pub(super) time: &'a Time,
    pub(super) policy: &'a SignaturePolicy,
}

/// Judges a response that came with `cert` against `issuer`, which signed it.
/// Only `good` passes.
///
/// A response the issuer signed itself needs nothing more. One signed by a
/// delegated responder (RFC 6960 §4.2.2.2) rests on a CA-issued end-entity
/// certificate that never passed through the chain validator, so it is
/// held to what the path would have asked of it:
///
/// * the store's distrust list, by fingerprint and by public key;
/// * revocation, per RFC 6960 §4.2.2.2.1. A responder certificate carrying
///   `id-pkix-ocsp-nocheck` is exempt, as the CA asked. Otherwise it is
///   checked against `crls` exactly as the certificate it speaks for: no CRL
///   naming the issuer means none was asked for, a usable CRL decides, and
///   CRLs that name the issuer without one being usable leave its status
///   undetermined and the staple refused. A revoked or undetermined
///   responder makes the staple unusable, not `cert` revoked.
///
/// The response names its signer, and several certificates can answer to that. One
/// that passes all of this is enough.
///
/// Every signature check debits the allowance of the search. Running out of it
/// is told as such: it says nothing about the response.
pub(super) fn check_staple(
    staple: &Staple,
    cert: &CertFields<'_>,
    issuer: &IssuerView<'_>,
    rules: &Rules<'_>,
    work: &mut super::search::SignatureWork,
) -> Result<(), CertificateReason> {
    use CertificateReason::OcspResponse as Refused;
    let check = |error: OcspCheckError| Refused(OcspRefusal::Check(error));
    let response = staple
        .response
        .as_ref()
        .map_err(|error| Refused(OcspRefusal::Response(error.clone())))?;
    let opts = OcspCheckOptions::new(rules.policy, rules.time);
    let pair = Pair::edge(
        cert,
        issuer.name,
        issuer.spki,
        issuer.key.key(),
        issuer.usage,
    );
    let ((), status) = pair.evaluate(response, &opts, |signer| {
        let candidate = match signer {
            CandidateSigner::Issuer => None,
            CandidateSigner::Delegate(cert) => Some(cert.index),
        };
        let mut read = None;
        work.authenticate_staple(staple.entry, candidate, issuer.key.digest(), |charge| {
            read = authenticate(response, signer, &pair.authority, &opts, charge)?;
            Ok(())
        })?;
        let CandidateSigner::Delegate(embedded) = signer else {
            return Ok::<(), CertificateReason>(());
        };
        let refused = |reason| Refused(OcspRefusal::Responder(Box::new(reason)));
        // The memo has the verdict alone, so after an answer from there it is read again.
        let parsed = match read {
            Some(parsed) => parsed,
            None => {
                crate::x509::ocsp::verify::read_responder(embedded.der, opts.now).map_err(check)?
            }
        };
        let responder = parsed.fields;
        rules
            .roots
            .check_distrust(
                responder.der,
                responder.spki_der(),
                &super::keys::IssuerKey::new(parsed.key),
            )
            .map_err(refused)?;
        if !responder.ocsp_nocheck {
            check_revocation(&responder, None, issuer, rules, work).map_err(|fault| {
                match fault.reason {
                    // Of the whole search, and no word about the responder.
                    limit @ CertificateReason::Limit(_) => limit,
                    reason => refused(reason),
                }
            })?;
        }
        Ok(())
    })?;
    match status {
        OcspCertStatus::Good => Ok(()),
        OcspCertStatus::Revoked { .. } => Err(CertificateReason::Revoked),
        OcspCertStatus::Unknown => Err(Refused(OcspRefusal::StatusUnknown)),
    }
}

/// Decides the revocation status of `cert` from the CRLs in `crls` that
/// name its issuer (RFC 5280 §6.3).
///
/// The store decides whether coverage applies. Once requested, at
/// least one list must be current, numbered and signed under the issuer
/// key and policy. Any usable list can establish revocation.
///
/// A list without a `nextUpdate` can do that too, and nothing else. It never
/// says when a newer one is due, so whoever holds that back could go on
/// passing off a revoked certificate as good. It is not refused outright, as
/// that would forget what it does revoke.
///
/// `position` is where the peer sent `cert`. An issuer that may not sign CRLs is
/// at fault itself, and `cert` for the rest.
pub(super) fn check_revocation(
    cert: &CertFields<'_>,
    position: Option<crate::tls::ChainIndex>,
    issuer: &IssuerView<'_>,
    rules: &Rules<'_>,
    work: &mut super::search::SignatureWork,
) -> Result<bool, Fault> {
    let Coverage::Lists(candidates) = rules
        .crls
        .coverage(cert.issuer_der(), issuer.usage)
        .map_err(|reason| Fault::at(reason, issuer.position))?
    else {
        return Ok(false);
    };
    let policy = rules.policy;
    let mut skips = super::CrlSkips::default();
    let mut usable = false;
    use straumr_diagnostics::CrlRejection;
    for (id, crl, admission) in candidates {
        let mut skipped = |work: &mut super::search::SignatureWork, cause| {
            skips.record(id, cause);
            work.skipped(position, issuer.fingerprint, id, cause);
        };
        // RFC 5280 §5.1.1.2: the CRL's `signatureAlgorithm` must be one we
        // accept under `policy` - the same whitelist that gates cert-chain
        // signatures.
        let admitted = match issuer.key.admit_crl(crl, policy) {
            Ok(admitted) => admitted,
            Err(crate::x509::AdmissionFailure::Policy(reason)) => {
                skipped(work, reason.into());
                continue;
            }
            Err(crate::x509::AdmissionFailure::Algorithm(_)) => {
                skipped(work, CrlRejection::InvalidAlgorithm);
                continue;
            }
        };
        // Only a peer staple can have failed static admission. Keep the
        // policy diagnostic first when both checks refuse it.
        let next_update = match admission {
            Ok(Expiry::Until(end)) => Some(end),
            Ok(Expiry::RevokesOnly) => None,
            Err(reason) => {
                skipped(work, reason);
                continue;
            }
        };
        let this_update = crl.this_update();
        if !this_update.current_through(next_update.as_ref(), rules.time) {
            skipped(work, CrlRejection::OutsideValidity);
            continue;
        }
        if !work.check_crl(id, admitted)? {
            skipped(work, CrlRejection::InvalidSignature);
            continue;
        }
        // A list whose entries cannot be read is never constructed, so the
        // lookup has no failure to fold into RevocationUndetermined.
        if crl.contains_serial(&cert.serial) {
            return Err(Fault::at(CertificateReason::Revoked, position));
        }
        if next_update.is_none() {
            skipped(work, CrlRejection::MissingNextUpdate);
            continue;
        }
        usable = true;
    }
    if usable {
        Ok(true)
    } else {
        Err(Fault {
            skips: Some(skips.into()),
            ..Fault::at(CertificateReason::RevocationUndetermined, position)
        })
    }
}

#[cfg(test)]
mod ocsp_tests;

#[cfg(test)]
mod tests;
