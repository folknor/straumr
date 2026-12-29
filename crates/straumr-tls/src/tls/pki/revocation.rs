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
use super::crls::{Coverage, Lists};
use super::error::{CertificateReason, Fault, OcspRefusal, SignatureFault};
use super::store::RootCertStore;
#[cfg(test)]
use crate::x509::limits::VERIFY_LIMITS;
use crate::x509::{
    KeyPurpose, KeyUsage, SerialNumber, VerifiedStaple,
    cert::{CaRole, CertFields, ParsedCert},
    ocsp::{CandidateSigner, OcspCheckError},
};
use straumr_crypto::keys::AnyPublicKey;

use crate::signature_registry::{SignaturePolicy, Use};
use crate::x509::{
    Certificate, OcspCertStatus, OcspCheckOptions, OcspError, OcspResponse, OcspSigner, Time,
};
use alloc::{borrow::Cow, boxed::Box, vec::Vec};

impl OcspResponse {
    /// Checks the response using [`SignaturePolicy::modern()`] for every signature.
    /// Prefer the options form when you need to supply your own policy (e.g.
    /// the TLS layer threads its configured `signature_policy`) or a request
    /// nonce.
    pub fn check_for_cert(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        now: &Time,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(leaf, issuer, &OcspCheckOptions::new(&policy, now))
    }

    /// End-to-end validation of a stapled OCSP response. Combines the
    /// signature verification, freshness check, and `(leaf, issuer)`
    /// match into a single call returning the asserted `CertStatus`.
    ///
    /// - Signature verification: under the key of whoever the response names as
    ///   its signer (RFC 6960 §4.2.2.3). That is the issuer, or a delegated
    ///   responder whose certificate came with the response. Such a certificate
    ///   is verified against the issuer, and has to carry the
    ///   `id-kp-OCSPSigning` EKU (RFC 6960 §4.2.2.2) and be inside its own
    ///   validity period.
    /// - Freshness: requires `thisUpdate <= now` and `now < nextUpdate`. Without
    ///   a `nextUpdate`, `thisUpdate` may be no older than the maximum age in
    ///   `opts`.
    /// - Match: every `SingleResponse` about the certificate counts. A current
    ///   one that says revoked decides, and one that is not current is an
    ///   error even beside a good one.
    ///
    /// That `issuer` issued `leaf` is for the caller to have established: only
    /// the key, not the names, is held against the two here.
    ///
    /// [`OcspCheckError`] distinguishes signature and authorization
    /// failures from stale status, a missing row or a nonce mismatch.
    /// Policy gates both the response signature and any delegation.
    /// For ML-DSA an issuer's key usage must allow signing responses
    /// directly or signing the delegate's certificate, as applicable.
    /// For classical issuers the caller establishes the issuer's key usage.
    pub fn check_for_cert_with_options(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let pair = Pair::of(
            leaf,
            issuer.subject_der()?,
            issuer.spki_der()?,
            opts,
            Some(issuer),
        )?;
        Ok(self.check_with_allowance(&pair, opts)?.into_status())
    }

    /// [`check_for_cert_with_options`](Self::check_for_cert_with_options)
    /// for an issuer known only by its identity rather than a full
    /// certificate: `issuer_name_der` is the issuer's subject `Name` (full
    /// DER TLV) and `issuer_spki_der` its `SubjectPublicKeyInfo` (full DER
    /// TLV), both byte-exact as encoded in the issuing certificate.
    ///
    /// The caller must establish the issuer's key usage independently.
    /// The `CertID` hashes are
    /// computed over the issuer Name TLV and the `subjectPublicKey` BIT STRING
    /// content (RFC 6960 §4.1.1), and the issuer key verifies the response
    /// (or a delegated responder certificate). It lets a relying party whose
    /// leaf anchors *directly* on a trust anchor - of which only the Name and
    /// SPKI are retained - validate the staple against the anchor instead of
    /// against whatever unvalidated certificate the peer happened to send
    /// after the leaf.
    ///
    /// Returns both the status and the authenticated signer so the caller
    /// can apply local policy to the exact delegated certificate checked.
    pub fn check_for_cert_with_issuer_info(
        &self,
        leaf: &Certificate,
        issuer_name_der: &[u8],
        issuer_spki_der: &[u8],
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let pair = Pair::of(leaf, issuer_name_der, issuer_spki_der, opts, None)?;
        self.check_with_allowance(&pair, opts)
    }

    /// A check by itself, with all that may be spent on one.
    fn check_with_allowance(
        &self,
        pair: &Pair<'_>,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let mut budget = super::search::SignatureBudget::new();
        self.check_pair(pair, opts, || budget.charge().map_err(Into::into))
    }

    /// The check of a response about the lower one of `pair`. `charge` is asked before each
    /// signature check and says [`OcspCheckError::SignatureLimit`] if there may be no more. That
    /// ends the check, whoever else could have signed.
    pub(super) fn check_pair(
        &self,
        pair: &Pair<'_>,
        opts: &OcspCheckOptions<'_>,
        mut charge: impl FnMut() -> Result<(), OcspCheckError>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let (signer, status) = pair.evaluate(self, opts, |candidate| {
            authenticate(self, candidate, &pair.authority, opts, &mut charge).map(|cert| match cert
            {
                None => OcspSigner::Issuer,
                Some(cert) => OcspSigner::Delegated(cert.fields.into_certificate()),
            })
        })?;
        Ok(VerifiedStaple::authenticated(status, signer))
    }

    /// Like [`check_for_cert`](Self::check_for_cert), but additionally
    /// requires the response to echo the `expected_nonce` that the client
    /// embedded in its `OCSPRequest`. Use this when a fresh OCSPRequest is
    /// dispatched over a network (RFC 6960 §4.4.1): without nonce binding a
    /// captured stapled response can be replayed against a fresh request,
    /// defeating freshness even when `nextUpdate` is short.
    ///
    /// `expected_nonce` is the raw nonce value the client placed in the
    /// request (see [`crate::x509::OcspRequestBuilder::nonce`]). It must be:
    /// - present in the response;
    /// - byte-equal to `expected_nonce`.
    ///
    /// Missing and mismatched nonces have distinct errors. Callers that
    /// retrieve OCSP via stapling (RFC 6066 §8 / RFC 8446 §4.4.2.1) should
    /// stick with [`check_for_cert`](Self::check_for_cert) - the TLS layer
    /// has no fresh nonce to compare against - and rely on `nextUpdate`
    /// freshness instead.
    pub fn check_for_cert_with_nonce(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        now: &Time,
        expected_nonce: &[u8],
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(
            leaf,
            issuer,
            &OcspCheckOptions::new(&policy, now).with_nonce(expected_nonce)?,
        )
    }
}

/// What a response is checked by: of a certificate what tells it from others, and of the one
/// that issued it what verifies. Nothing else in the two certificates matters here.
pub(crate) struct Pair<'a> {
    target: Target<'a>,
    authority: Authority<'a>,
}

struct Target<'a> {
    serial: Cow<'a, SerialNumber>,
    // Preserve the child's encoding for CertID even on platforms that
    // link names with different encodings.
    issuer_name: &'a [u8],
}

struct Authority<'a> {
    subject: &'a [u8],
    spki: &'a [u8],
    key: Cow<'a, AnyPublicKey>,
    usage: Usage,
}

#[derive(Clone, Copy)]
enum Usage {
    Established,
    Certificate(KeyUsage),
}

fn needs_usage(key: &AnyPublicKey) -> bool {
    match key {
        AnyPublicKey::MlDsa(_) => true,
        AnyPublicKey::Rsa(_)
        | AnyPublicKey::RsaPss(..)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_) => false,
    }
}

enum Failure {
    Ordinary,
    Responder,
    Exhausted,
}

trait SignerFailure: From<OcspCheckError> {
    fn kind(&self) -> Failure;
}

impl SignerFailure for OcspCheckError {
    fn kind(&self) -> Failure {
        match self {
            Self::SignatureLimit => Failure::Exhausted,
            _ => Failure::Ordinary,
        }
    }
}

impl SignerFailure for CertificateReason {
    fn kind(&self) -> Failure {
        match self {
            Self::Limit(_) => Failure::Exhausted,
            Self::OcspResponse(OcspRefusal::Responder(_)) => Failure::Responder,
            _ => Failure::Ordinary,
        }
    }
}

impl<'a> Pair<'a> {
    fn of(
        cert: &'a Certificate,
        subject: &'a [u8],
        spki: &'a [u8],
        opts: &OcspCheckOptions<'_>,
        issuer: Option<&Certificate>,
    ) -> Result<Self, OcspCheckError> {
        let key = opts.policy.key_from_spki(Use::Chain, spki)?;
        let target = Target {
            issuer_name: cert.issuer_der()?,
            serial: Cow::Owned(cert.serial_number()?),
        };
        let usage = match issuer {
            Some(issuer) if needs_usage(&key) => Usage::Certificate(issuer.key_usage()?),
            _ => Usage::Established,
        };
        Ok(Self {
            target,
            authority: Authority {
                subject,
                spki,
                key: Cow::Owned(key),
                usage,
            },
        })
    }

    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn platform(
        serial: SerialNumber,
        issuer_name: &'a [u8],
        subject: &'a [u8],
        spki: &'a [u8],
        policy: &SignaturePolicy,
        usage: impl FnOnce() -> Option<KeyUsage>,
    ) -> Option<Self> {
        let key = policy.key_from_spki(Use::Chain, spki).ok()?;
        let usage = if needs_usage(&key) {
            Usage::Certificate(usage()?)
        } else {
            Usage::Established
        };
        Some(Self {
            target: Target {
                serial: Cow::Owned(serial),
                issuer_name,
            },
            authority: Authority {
                subject,
                spki,
                key: Cow::Owned(key),
                usage,
            },
        })
    }

    fn edge(cert: &'a CertFields<'_>, issuer: &IssuerView<'a>) -> Self {
        Self {
            target: Target {
                serial: Cow::Borrowed(&cert.serial),
                issuer_name: cert.issuer,
            },
            authority: Authority {
                subject: issuer.name,
                spki: issuer.spki,
                key: Cow::Borrowed(issuer.key.key()),
                usage: Usage::Certificate(issuer.usage),
            },
        }
    }

    fn evaluate<'r, T, E: SignerFailure>(
        &self,
        response: &'r OcspResponse,
        opts: &OcspCheckOptions<'_>,
        mut judge: impl FnMut(CandidateSigner<'r>) -> Result<T, E>,
    ) -> Result<(T, OcspCertStatus), E> {
        let authority = &self.authority;
        let names = [authority.subject, self.target.issuer_name];
        let mut failure = E::from(OcspCheckError::ResponderId);
        for signer in response.signers(&names, authority.spki)? {
            // Usage belongs to this certificate, even on a cache hit by key.
            let result = issuer_usage(&authority.key, authority.usage, signer)
                .map_err(E::from)
                .and_then(|()| judge(signer));
            match result {
                Ok(verified) => {
                    let status = response.checked_status(
                        &self.target.serial,
                        self.target.issuer_name,
                        authority.spki,
                        opts,
                    )?;
                    return Ok((verified, status));
                }
                Err(error) => match error.kind() {
                    Failure::Exhausted => return Err(error),
                    _ if matches!(failure.kind(), Failure::Responder) => {}
                    _ => failure = error,
                },
            }
        }
        Err(failure)
    }
}

/// Whether `signer`, one of [`OcspResponse::signers`], signed the response: the
/// issuer itself, or a responder it certified for that, whose
/// certificate is returned as it was read. Both the `BasicOCSPResponse` signature and the
/// responder certificate's are gated by the policy. `charge` is asked
/// before each signature check, and what it says ends the matter.
///
/// What the relying party thinks of the responder beyond that, its
/// distrust and its revocation, is still to be asked.
fn authenticate<'r, E: From<OcspCheckError>>(
    response: &OcspResponse,
    signer: CandidateSigner<'r>,
    authority: &Authority<'_>,
    opts: &OcspCheckOptions<'_>,
    mut charge: impl FnMut() -> Result<(), E>,
) -> Result<Option<ParsedCert<'r>>, E> {
    let policy = opts.policy;
    let issuer_key = authority.key.as_ref();
    let CandidateSigner::Delegate(embedded) = signer else {
        charge()?;
        response.verify_signature_with_policy(issuer_key, policy)?;
        return Ok(None);
    };
    let responder = Certificate::decode_checked(embedded.der).map_err(OcspCheckError::from)?;
    let ParsedCert { fields, key } = &responder;
    if fields.usage.forbidden_for(key).is_some() {
        return Err(OcspCheckError::ResponderKeyUsage.into());
    }
    check_responder(fields, authority.subject, opts.now)?;
    // The responder cert chains back to the issuer (single hop - RFC 6960
    // §4.2.2.2 requires the delegation come from the same CA that issued
    // the certificate the response covers). Gate the responder cert's own
    // signatureAlgorithm through `policy` before verifying it.
    charge()?;
    super::verify::verify_cert_against_issuer(fields, issuer_key, policy).map_err(
        |err| match err {
            SignatureFault::Refused(refusal) => crate::x509::Error::from(refusal).into(),
            SignatureFault::Invalid(cause) => OcspCheckError::ResponderSignature(cause),
        },
    )?;
    charge()?;
    response.verify_signature_with_policy(key, policy)?;
    Ok(Some(responder))
}

// An ML-DSA signature authorizing a responder is a certificate signature.
// A response signed by the issuer itself has the responder's usage instead.
fn issuer_usage(
    key: &AnyPublicKey,
    usage: Usage,
    signer: CandidateSigner<'_>,
) -> Result<(), OcspCheckError> {
    let Usage::Certificate(usage) = usage else {
        return Ok(());
    };
    let role = match signer {
        CandidateSigner::Delegate(_) => CaRole::Intermediate,
        CandidateSigner::Issuer => CaRole::OcspResponder,
    };
    let permitted =
        !needs_usage(key) || (usage.forbidden_for(key).is_none() && role.permits_usage(usage));
    if permitted {
        Ok(())
    } else {
        Err(OcspCheckError::ResponderKeyUsage)
    }
}

/// Whether a certificate has what a delegated responder of the CA named
/// `issuer_name_der` needs, its signature aside.
fn check_responder(
    responder: &CertFields<'_>,
    issuer_name_der: &[u8],
    now: &Time,
) -> Result<(), OcspCheckError> {
    // RFC 5280 §4.2.1.12 allows digitalSignature or nonRepudiation.
    let role = CaRole::OcspResponder;
    if responder.issuer != issuer_name_der {
        return Err(OcspCheckError::ResponderIssuer);
    }
    let usage = responder.usage;
    if !role.permits_usage(usage) {
        return Err(OcspCheckError::ResponderKeyUsage);
    }
    // A delegated responder may sign status responses. Its
    // basicConstraints and keyUsage must permit the responder role.
    if !responder.constraints.status.permits(usage, role) {
        return Err(OcspCheckError::ResponderCa);
    }
    if !role.permits_eku(&responder.constraints.eku, &KeyPurpose::OCSP_SIGNING) {
        return Err(OcspCheckError::ResponderPurpose);
    }
    // Responders are end entities. Their role has no processing
    // for name constraints or certificate policy extensions.
    role.check_critical_extensions(responder)
        .map_err(OcspCheckError::ResponderCriticalExtension)?;
    if !responder.validity.accepts(now) {
        return Err(OcspCheckError::ResponderValidity);
    }
    Ok(())
}

/// A response as the peer sent it, for one certificate.
pub(super) struct Staple {
    /// Position in the peer's chain of the entry that carried it. It names the
    /// response, since one certificate can be sent twice.
    pub(super) entry: usize,
    /// Why it cannot be used is kept until a path has to do with it.
    pub(super) response: Result<OcspResponse, OcspError>,
}

impl Staple {
    pub(super) fn decode(
        entries: &[Option<Vec<u8>>],
        include: impl Fn(usize) -> bool,
    ) -> Vec<Self> {
        entries
            .iter()
            .enumerate()
            .filter(|(entry, _)| include(*entry))
            .filter_map(|(entry, data)| {
                Some(Self {
                    entry,
                    response: OcspResponse::from_der(data.clone()?),
                })
            })
            .collect()
    }
}

/// What a certificate of a path is checked against: the certificate or anchor
/// one step up.
#[derive(Clone, Copy)]
pub(super) struct IssuerView<'a> {
    /// Where the peer sent it, `None` for a local anchor.
    pub(super) position: Option<usize>,
    pub(super) name: &'a [u8],
    /// Original issuer SPKI. Use its public key bits for `CertID` even when
    /// the key has other equivalent encodings.
    pub(super) spki: &'a [u8],
    pub(super) key: &'a super::search::IssuerKey,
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
    let unreadable = |error: crate::x509::Error| check(error.into());
    let response = staple
        .response
        .as_ref()
        .map_err(|error| Refused(OcspRefusal::Response(error.clone())))?;
    let opts = OcspCheckOptions::new(rules.policy, rules.time);
    let pair = Pair::edge(cert, issuer);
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
            None => Certificate::decode_checked(embedded.der).map_err(unreadable)?,
        };
        let responder = parsed.fields;
        rules
            .roots
            .check_distrust(
                responder.der,
                responder.spki,
                &super::search::IssuerKey::new(parsed.key),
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
    position: Option<usize>,
    issuer: &IssuerView<'_>,
    rules: &Rules<'_>,
    work: &mut super::search::SignatureWork,
) -> Result<(), Fault> {
    let Coverage::Lists(candidates) = rules
        .crls
        .coverage(cert.issuer, issuer.usage)
        .map_err(|reason| Fault::at(reason, issuer.position))?
    else {
        return Ok(());
    };
    let policy = rules.policy;
    let (issuer_key, issuer_digest) = (issuer.key.key(), issuer.key.digest());
    let mut skips = super::CrlSkips::default();
    let mut usable = false;
    use straumr_diagnostics::CrlRejection;
    for (id, crl) in candidates {
        let mut skipped = |work: &mut super::search::SignatureWork, cause| {
            skips.record(id, cause);
            work.skipped(id, cause);
        };
        // RFC 5280 §5.1.1.2: the CRL's `signatureAlgorithm` must be one we
        // accept under `policy` - the same whitelist that gates cert-chain
        // signatures.
        let admitted = match crl.admit_signature(issuer_key, policy) {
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
        if crl.required_number().is_err() {
            skipped(work, CrlRejection::MissingOrInvalidNumber);
            continue;
        }
        let next_update = crl.next_update();
        let this_update = crl.this_update();
        if !this_update.current_through(next_update.as_ref(), rules.time) {
            skipped(work, CrlRejection::OutsideValidity);
            continue;
        }
        if !work.check_crl(id, admitted, issuer_digest)? {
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
        Ok(())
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
