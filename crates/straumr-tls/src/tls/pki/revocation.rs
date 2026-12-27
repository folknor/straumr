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

use super::crls::{Coverage, CrlStore};
use super::error::{CertificateReason, Fault, OcspRefusal, SignatureFault};
use super::search::CheckTime;
use super::store::RootCertStore;
use crate::x509::{
    KeyPurpose, KeyUsage, SerialNumber, VerifiedStaple,
    cert::{CaRole, CertFields, ParsedCert},
    limits::VERIFY_LIMITS,
    ocsp::{Embedded, OcspCheckError},
};
use straumr_crypto::keys::AnyPublicKey;

use crate::signature_registry::{SignaturePolicy, Use};
use crate::x509::{
    Certificate, OcspCertStatus, OcspCheckOptions, OcspError, OcspResponse, OcspSigner, Time,
};
use alloc::boxed::Box;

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
        let mut pair = Pair::of(leaf, issuer.subject_der()?, issuer.spki_der()?, opts)?;
        if matches!(pair.key, AnyPublicKey::MlDsa(_)) {
            pair.usage = issuer.key_usage()?;
        }
        Ok(self.check_with_allowance(&pair, opts)?.status)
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
        let pair = Pair::of(leaf, issuer_name_der, issuer_spki_der, opts)?;
        self.check_with_allowance(&pair, opts)
    }

    /// A check by itself, with all that may be spent on one.
    fn check_with_allowance(
        &self,
        pair: &Pair<'_>,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let mut left = VERIFY_LIMITS.signatures;
        self.check_pair(pair, opts, || {
            left = left.checked_sub(1).ok_or(OcspCheckError::SignatureLimit)?;
            Ok(())
        })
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
        let mut signer = Err(OcspCheckError::ResponderId);
        for candidate in self.signers(&[pair.subject, pair.issuer_name], pair.spki)? {
            signer = issuer_usage(&pair.key, pair.usage, candidate.is_some())
                .and_then(|()| {
                    authenticate(self, candidate, pair.subject, &pair.key, opts, &mut charge)
                })
                .map(|cert| match cert {
                    None => OcspSigner::Issuer,
                    Some(cert) => OcspSigner::Delegated(cert.into_certificate()),
                });
            if matches!(signer, Ok(_) | Err(OcspCheckError::SignatureLimit)) {
                break;
            }
        }
        let signer = signer?;
        let status = self.checked_status(&pair.serial, pair.issuer_name, pair.spki, opts)?;
        Ok(VerifiedStaple { status, signer })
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
            &OcspCheckOptions::new(&policy, now).with_nonce(expected_nonce),
        )
    }
}

/// What a response is checked by: of a certificate what tells it from others, and of the one
/// that issued it what verifies. Nothing else in the two certificates matters here.
pub(crate) struct Pair<'a> {
    pub(crate) serial: SerialNumber,
    /// The issuer's name as the certificate has it, for the `CertID` and beside the other for
    /// the signer. A platform can pair two certificates whose names are equal and encoded
    /// differently.
    pub(crate) issuer_name: &'a [u8],
    /// The issuer's name as its own certificate has it, which one for a responder repeats.
    pub(crate) subject: &'a [u8],
    /// The `SubjectPublicKeyInfo` of the issuer as encoded, since a `CertID` hashes that.
    pub(crate) spki: &'a [u8],
    /// The key in it, admitted by the policy for chains.
    pub(crate) key: AnyPublicKey,
    /// Of the issuer. It counts for ML-DSA alone. For any other key whoever paired the two has
    /// established it, and `Absent` will do.
    pub(crate) usage: KeyUsage,
}

impl<'a> Pair<'a> {
    fn of(
        cert: &'a Certificate,
        subject: &'a [u8],
        spki: &'a [u8],
        opts: &OcspCheckOptions<'_>,
    ) -> Result<Self, OcspCheckError> {
        Ok(Self {
            // By the policy that judges the chain, so a lowered RSA floor that verifies the
            // chain also reads its issuer here.
            key: opts.policy.key_from_spki(Use::Chain, spki)?,
            issuer_name: cert.issuer_der()?,
            serial: cert.serial_number()?,
            subject,
            spki,
            usage: KeyUsage::Absent,
        })
    }
}

/// Whether `signer`, one of [`OcspResponse::signers`], signed the response: the
/// issuer itself (`None`), or a responder it certified for that, whose
/// certificate is returned. Both the `BasicOCSPResponse` signature and the
/// responder certificate's are gated by the policy. `charge` is asked
/// before each signature check, and what it says ends the matter.
///
/// What the relying party thinks of the responder beyond that, its
/// distrust and its revocation, is still to be asked.
fn authenticate<'r, E: From<OcspCheckError>>(
    response: &OcspResponse,
    signer: Option<Embedded<'r>>,
    issuer_name_der: &[u8],
    issuer_key: &AnyPublicKey,
    opts: &OcspCheckOptions<'_>,
    mut charge: impl FnMut() -> Result<(), E>,
) -> Result<Option<CertFields<'r>>, E> {
    let policy = opts.policy;
    let Some(embedded) = signer else {
        charge()?;
        response.verify_signature_with_policy(issuer_key, policy)?;
        return Ok(None);
    };
    let ParsedCert {
        fields: responder,
        key: responder_key,
    } = Certificate::decode_checked(embedded.der).map_err(OcspCheckError::from)?;
    if responder.usage.forbidden_for(&responder_key).is_some() {
        return Err(OcspCheckError::ResponderKeyUsage.into());
    }
    check_responder(&responder, issuer_name_der, opts.now)?;
    // The responder cert chains back to the issuer (single hop - RFC 6960
    // §4.2.2.2 requires the delegation come from the same CA that issued
    // the certificate the response covers). Gate the responder cert's own
    // signatureAlgorithm through `policy` before verifying it.
    charge()?;
    super::verify::verify_cert_against_issuer(&responder, issuer_key, policy).map_err(|err| {
        match err {
            SignatureFault::Refused(refusal) => crate::x509::Error::from(refusal).into(),
            SignatureFault::Invalid(cause) => OcspCheckError::ResponderSignature(cause),
        }
    })?;
    charge()?;
    response.verify_signature_with_policy(&responder_key, policy)?;
    Ok(Some(responder))
}

// An ML-DSA signature authorizing a responder is a certificate signature.
// A response signed by the issuer itself has the responder's usage instead.
fn issuer_usage(
    key: &AnyPublicKey,
    usage: KeyUsage,
    delegated: bool,
) -> Result<(), OcspCheckError> {
    let role = if delegated {
        CaRole::Intermediate
    } else {
        CaRole::OcspResponder
    };
    let permitted = match key {
        AnyPublicKey::MlDsa(_) => usage.forbidden_for(key).is_none() && role.permits_usage(usage),
        AnyPublicKey::Rsa(_)
        | AnyPublicKey::RsaPss(..)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_) => true,
    };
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

/// What a certificate of a path is checked against: the certificate or anchor
/// one step up.
#[derive(Clone, Copy)]
pub(super) struct IssuerView<'a> {
    /// Where the peer sent it, `None` for a local anchor.
    pub(super) position: Option<usize>,
    pub(super) name: &'a [u8],
    /// The `SubjectPublicKeyInfo` as encoded: a `CertID` hashes these bytes,
    /// not `key` encoded again.
    pub(super) spki: &'a [u8],
    pub(super) key: &'a super::search::IssuerKey,
    pub(super) usage: KeyUsage,
}

/// The trust a path is judged under, at one time.
#[derive(Clone, Copy)]
pub(super) struct Rules<'a> {
    pub(super) roots: &'a RootCertStore,
    pub(super) crls: &'a CrlStore,
    pub(super) time: CheckTime<'a>,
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
    // No time, no freshness: only isolated tests search without one.
    let now = rules
        .time
        .instant()
        .ok_or_else(|| check(OcspCheckError::InvalidTime))?;
    let opts = OcspCheckOptions::new(rules.policy, now);
    let judge = |signer: Option<Embedded<'_>>, work: &mut super::search::SignatureWork| {
        // The memo is by key. Two certificates for that key may authorize
        // different uses, so check this on every path outside the memo.
        issuer_usage(issuer.key.key(), issuer.usage, signer.is_some()).map_err(check)?;
        let candidate = signer.map(|cert| cert.index);
        work.authenticate_staple(staple.entry, candidate, issuer.key.digest(), |charge| {
            let issuer_key = issuer.key.key();
            authenticate(response, signer, issuer.name, issuer_key, &opts, charge).map(|_| ())
        })?;
        let Some(embedded) = signer else {
            return Ok(());
        };
        let refused = |reason| Refused(OcspRefusal::Responder(Box::new(reason)));
        let parsed = Certificate::decode_checked(embedded.der).map_err(unreadable)?;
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
    };
    let mut verdict = Err(check(OcspCheckError::ResponderId));
    for signer in response.signers(&[issuer.name], issuer.spki)? {
        match judge(signer, work) {
            Ok(()) => {
                verdict = Ok(());
                break;
            }
            Err(limit @ CertificateReason::Limit(_)) => return Err(limit),
            // Of a responder that did sign, what is wrong with it says most.
            Err(_) if matches!(verdict, Err(Refused(OcspRefusal::Responder(_)))) => {}
            Err(reason) => verdict = Err(reason),
        }
    }
    verdict?;
    match response.checked_status(&cert.serial, cert.issuer, issuer.spki, &opts)? {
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
    let undetermined = || Fault::at(CertificateReason::RevocationUndetermined, position);
    let mut usable = false;
    use straumr_diagnostics::CrlRejection;
    for (id, crl) in candidates {
        // RFC 5280 §5.1.1.2: the CRL's `signatureAlgorithm` must be one we
        // accept under `policy` - the same whitelist that gates cert-chain
        // signatures.
        let Ok(crl_sig_alg) = crl.signature_algorithm() else {
            work.skipped(id, CrlRejection::InvalidAlgorithm);
            continue;
        };
        if let Err(reason) = policy.check_chain_signature(issuer_key, &crl_sig_alg) {
            work.skipped(id, reason.into());
            continue;
        }
        if !matches!(crl.crl_number(), Ok(Some(_))) {
            work.skipped(id, CrlRejection::MissingOrInvalidNumber);
            continue;
        }
        let next_update = crl.next_update();
        if let Some(n) = rules.time.instant() {
            let this_update = crl.this_update();
            if !this_update.current_through(next_update.as_ref(), n) {
                work.skipped(id, CrlRejection::OutsideValidity);
                continue;
            }
        }
        if !work.check_crl(id, crl, issuer_key, issuer_digest)? {
            work.skipped(id, CrlRejection::InvalidSignature);
            continue;
        }
        // A list whose entries cannot be read is never constructed, so the
        // lookup has no failure to fold into RevocationUndetermined.
        if crl.contains_serial(&cert.serial) {
            return Err(Fault::at(CertificateReason::Revoked, position));
        }
        if next_update.is_none() {
            work.skipped(id, CrlRejection::MissingNextUpdate);
            continue;
        }
        usable = true;
    }
    if usable { Ok(()) } else { Err(undetermined()) }
}

#[cfg(test)]
mod ocsp_tests {
    use super::*;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::Error;
    use crate::tls::pki::{
        search::{ChainPurpose, Verifier},
        test_support::validity,
    };
    use crate::tls::refusal::expect::*;
    use crate::x509::{CertSigner, DistinguishedName, OcspResponseBuilder, extension};
    use alloc::{vec, vec::Vec};
    use straumr_crypto::keys::AnyPublicKey;
    use straumr_crypto::rsa::BoxedRsaPrivateKey;

    fn now() -> Time {
        Time::utc(2026, 5, 1, 0, 0, 0)
    }

    /// Verifies a chain with a response stapled on its leaf.
    fn check_stapled_ocsp(
        store: &RootCertStore,
        chain: &[Vec<u8>],
        ocsp_der: &[u8],
        policy: &SignaturePolicy,
        now: &Time,
    ) -> Result<(), Error> {
        check_with_crls(store, &CrlStore::new(), chain, ocsp_der, policy, now)
    }

    fn check_with_crls(
        store: &RootCertStore,
        crls: &CrlStore,
        chain: &[Vec<u8>],
        ocsp_der: &[u8],
        policy: &SignaturePolicy,
        now: &Time,
    ) -> Result<(), Error> {
        Verifier::new(
            store,
            crls,
            CheckTime::At(now),
            policy,
            ChainPurpose::Server,
        )
        .with_staples(&[Some(ocsp_der.to_vec())])
        .verify(chain)
        .map(|_| ())
    }

    /// A `good` staple for `leaf`, with the `CertID` computed over `issuer`
    /// and signed by `signer`.
    fn good_staple(leaf: &Certificate, issuer: &Certificate, signer: &CertSigner<'_>) -> Vec<u8> {
        OcspResponseBuilder::good(
            leaf,
            issuer,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(signer)
        .unwrap()
        .to_der()
        .to_vec()
    }

    /// A `revoked` staple for `leaf`, over `issuer`, signed by `signer`.
    fn revoked_staple(
        leaf: &Certificate,
        issuer: &Certificate,
        signer: &CertSigner<'_>,
    ) -> Vec<u8> {
        OcspResponseBuilder::revoked(
            leaf,
            issuer,
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2026, 6, 1, 0, 0, 0)),
            Time::utc(2026, 3, 1, 0, 0, 0),
            None,
        )
        .unwrap()
        .sign(signer)
        .unwrap()
        .to_der()
        .to_vec()
    }

    #[test]
    fn mldsa_direct_ocsp_authority_belongs_to_the_certificate() {
        use crate::signature_registry::AlgorithmId;
        use crate::x509::KeyUsageBits as Ku;
        use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
        let key = PrivateKey::from_seed(ParameterSet::MlDsa44, &[5; 32]);
        let signer = CertSigner::MlDsa(&key);
        let name = DistinguishedName::common_name("authority");
        let authority = |usage| {
            Certificate::self_signed_with_extensions(
                &signer,
                &name,
                &validity(),
                1,
                &[
                    extension::basic_constraints(true, None).unwrap(),
                    extension::key_usage(usage).unwrap(),
                ],
            )
            .unwrap()
        };
        let restricted = authority(Ku::KEY_CERT_SIGN);
        let allowed = authority(Ku::KEY_CERT_SIGN | Ku::DIGITAL_SIGNATURE);
        let leaf = Certificate::issue_general(
            &signer,
            &name,
            &DistinguishedName::common_name("leaf"),
            &signer.public_key(),
            &validity(),
            2,
            false,
            &[],
        )
        .unwrap();
        let chain = [leaf.to_der().to_vec()];
        let response = OcspResponseBuilder::good(&leaf, &allowed, now(), None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let policy = SignaturePolicy::empty().permit(AlgorithmId::MlDsa44);
        let time = now();
        let options = OcspCheckOptions::new(&policy, &time);
        assert_eq!(
            response.check_for_cert_with_options(&leaf, &restricted, &options),
            Err(OcspCheckError::ResponderKeyUsage)
        );
        let roots = |certs: &[&Certificate]| {
            let mut store = RootCertStore::new();
            for cert in certs {
                store.add_der(cert.to_der().to_vec()).unwrap();
            }
            store
        };
        let judge = |certs: &[&Certificate]| {
            check_stapled_ocsp(&roots(certs), &chain, response.to_der(), &policy, &time)
        };
        assert!(judge(&[&restricted]).is_err());
        judge(&[&restricted, &allowed]).unwrap();
        judge(&[&allowed, &restricted]).unwrap();

        // A successful path stops the search. Exercise a later restricted
        // issuer explicitly against an already populated signature cache.
        use super::super::search::{IssuerKey, SignatureWork};
        let mut work = SignatureWork::new(crate::tls::pki::Judgement::begin());
        let issuer = IssuerKey::new(signer.public_key());
        let leaf = Certificate::decode_fields(leaf.to_der()).unwrap();
        let rules = Rules {
            roots: &roots(&[&allowed, &restricted]),
            crls: &CrlStore::new(),
            time: CheckTime::At(&time),
            policy: &policy,
        };
        let staple = Staple {
            entry: 0,
            response: Ok(response),
        };
        for cert in [&allowed, &restricted] {
            let view = IssuerView {
                name: cert.subject_der().unwrap(),
                spki: cert.spki_der().unwrap(),
                key: &issuer,
                usage: cert.key_usage().unwrap(),
                position: None,
            };
            let verdict = check_staple(&staple, &leaf, &view, &rules, &mut work);
            assert_eq!(verdict.is_ok(), cert.to_der() == allowed.to_der());
            assert_eq!(work.spent(), 1);
        }
    }

    #[test]
    fn mldsa_delegation_checks_both_certificates() {
        use crate::signature_registry::AlgorithmId;
        use crate::x509::{KeyUsageBits as Ku, oid};
        use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
        let ca = PrivateKey::from_seed(ParameterSet::MlDsa44, &[1; 32]);
        let delegate = PrivateKey::from_seed(ParameterSet::MlDsa65, &[2; 32]);
        let signer = CertSigner::MlDsa(&ca);
        let responder = CertSigner::MlDsa(&delegate);
        let name = DistinguishedName::common_name("authority");
        let policy = SignaturePolicy::empty()
            .permit(AlgorithmId::MlDsa44)
            .permit(AlgorithmId::MlDsa65);
        let time = now();
        let options = OcspCheckOptions::new(&policy, &time);
        let failure = Err(OcspCheckError::ResponderKeyUsage);
        for (ca_usage, usage, expected) in [
            (
                Ku::KEY_CERT_SIGN,
                Ku::DIGITAL_SIGNATURE,
                Ok(OcspCertStatus::Good),
            ),
            (
                Ku::DIGITAL_SIGNATURE,
                Ku::DIGITAL_SIGNATURE,
                failure.clone(),
            ),
            (
                Ku::KEY_CERT_SIGN,
                Ku::DIGITAL_SIGNATURE | Ku::KEY_AGREEMENT,
                failure,
            ),
        ] {
            let root = Certificate::self_signed_with_extensions(
                &signer,
                &name,
                &validity(),
                1,
                &[
                    extension::basic_constraints(true, None).unwrap(),
                    extension::key_usage(ca_usage).unwrap(),
                ],
            )
            .unwrap();
            let leaf = Certificate::issue_general(
                &signer,
                &name,
                &DistinguishedName::common_name("leaf"),
                &signer.public_key(),
                &validity(),
                2,
                false,
                &[],
            )
            .unwrap();
            let cert = Certificate::issue_with_extensions(
                &signer,
                &name,
                &DistinguishedName::common_name("delegate"),
                &responder.public_key(),
                &validity(),
                3,
                &[
                    extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                    extension::key_usage(usage).unwrap(),
                ],
            )
            .unwrap();
            let response = OcspResponseBuilder::good(&leaf, &root, now(), None)
                .unwrap()
                .delegated_responder_cert(cert.to_der().to_vec())
                .sign(&responder)
                .unwrap();
            assert_eq!(
                response.check_for_cert_with_options(&leaf, &root, &options),
                expected
            );
        }
    }

    struct Pki {
        store: RootCertStore,
        root: Certificate,
        root_key: BoxedRsaPrivateKey,
        /// Leaf issued DIRECTLY by `root`.
        leaf: Certificate,
        /// An unrelated self-signed CA that never signed anything in the
        /// trust path - the "bogus" certificate a malicious peer appends.
        bogus: Certificate,
        bogus_key: BoxedRsaPrivateKey,
    }

    fn pki() -> Pki {
        let root_key = rsa_test_key_a();
        let bogus_key = rsa_test_key_b();
        let root_name = DistinguishedName::common_name("Stapling Root");
        let bogus_name = DistinguishedName::common_name("Bogus CA");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let root =
            Certificate::self_signed(&rsa_test_key_a(), &root_name, &validity(), 1, true).unwrap();
        let bogus =
            Certificate::self_signed(&rsa_test_key_b(), &bogus_name, &validity(), 1, true).unwrap();
        // The leaf reuses key B (only the *issuer* identity matters here).
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&root_key),
            &root_name,
            &leaf_name,
            &AnyPublicKey::Rsa(bogus_key.public_key().clone()),
            &validity(),
            7,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::subject_alt_name(&[crate::x509::GeneralName::Dns(
                    "leaf.example".into(),
                )])
                .unwrap(),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        Pki {
            store,
            root,
            root_key,
            leaf,
            bogus,
            bogus_key,
        }
    }

    fn der(c: &Certificate) -> Vec<u8> {
        c.to_der().to_vec()
    }

    /// A leaf issued by a stored root is sent as `[leaf, bogus]` with
    /// a `good` staple signed by `bogus` and a `CertID` over `bogus`. The
    /// chain verifies (the leaf anchors directly; `bogus` is discarded), and
    /// the staple must be evaluated against the ROOT, which it does not name as
    /// its signer, not against `chain[1]`.
    #[test]
    fn staple_from_unvalidated_chain_1_is_rejected() {
        let p = pki();
        let chain = vec![der(&p.leaf), der(&p.bogus)];
        let policy = SignaturePolicy::modern();
        // The chain itself is fine: the leaf anchors directly.
        Verifier::new(
            &p.store,
            &CrlStore::new(),
            CheckTime::At(&now()),
            &policy,
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();

        let staple = good_staple(&p.leaf, &p.bogus, &CertSigner::Rsa(&p.bogus_key));
        let r = check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now());
        assert_eq!(
            why(r),
            why_err(stapled(
                Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::ResponderId)),
                0,
                0
            ))
        );

        // Same forged issuer, but a `revoked` row from the real CA is what
        // the attacker is hiding: the genuine staple is still honoured when
        // presented.
        let staple = revoked_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        let r = check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now());
        assert_eq!(why(r), why_err(stapled(Reason::Revoked, 0, 0)));
    }

    /// `[leaf, root]` with a root-signed staple → `Good`; and `[leaf]` alone
    /// (the root supplied only by the store) is validated the same way -
    /// previously the staple was silently skipped whenever the chain had a
    /// single certificate.
    #[test]
    fn staple_against_direct_anchor_is_accepted() {
        let p = pki();
        let policy = SignaturePolicy::modern();
        let staple = good_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        for chain in [vec![der(&p.leaf), der(&p.root)], vec![der(&p.leaf)]] {
            check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now()).unwrap();
        }
        // ...and a `revoked` root-signed staple is honoured on the
        // single-cert chain too.
        let staple = revoked_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        let r = check_stapled_ocsp(&p.store, &[der(&p.leaf)], &staple, &policy, &now());
        assert_eq!(why(r), why_err(stapled(Reason::Revoked, 0, 0)));
    }

    /// `[leaf, intermediate, ...]`: the in-chain intermediate is the issuer
    /// (unchanged behaviour). A staple over the root instead of the
    /// intermediate does not match the leaf and is rejected.
    #[test]
    fn staple_against_in_chain_intermediate() {
        let p = pki();
        let policy = SignaturePolicy::modern();
        let int_key = rsa_test_key_b();
        let root_name = DistinguishedName::common_name("Stapling Root");
        let int_name = DistinguishedName::common_name("Stapling Intermediate");
        let intermediate = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&p.root_key),
            &root_name,
            &int_name,
            &AnyPublicKey::Rsa(int_key.public_key().clone()),
            &validity(),
            2,
            &[extension::basic_constraints(true, None).unwrap()],
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&int_key),
            &int_name,
            &DistinguishedName::common_name("leaf.example"),
            &AnyPublicKey::Rsa(int_key.public_key().clone()),
            &validity(),
            9,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::subject_alt_name(&[crate::x509::GeneralName::Dns(
                    "leaf.example".into(),
                )])
                .unwrap(),
            ],
        )
        .unwrap();
        let chain = vec![der(&leaf), der(&intermediate), der(&p.root)];
        let staple = good_staple(&leaf, &intermediate, &CertSigner::Rsa(&int_key));
        check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now()).unwrap();

        let staple = good_staple(&leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        let r = check_stapled_ocsp(&p.store, &chain, &staple, &policy, &now());
        assert_eq!(
            why(r),
            why_err(stapled(
                Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::ResponderId)),
                0,
                0
            ))
        );
    }

    /// Regression: a delegated OCSP responder certificate never went through
    /// the store's distrust list, so a distrusted responder key could keep
    /// vouching for revoked leaves. It is now refused by fingerprint and by
    /// public key; a staple the issuer signed itself is unaffected by a
    /// distrusted certificate merely embedded in it.
    #[test]
    fn distrusted_delegated_responder_is_refused() {
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        let p = pki();
        let policy = SignaturePolicy::modern();
        let mut rng = crate::test_util::drbg(b"ocsp-responder", b"n");
        let responder_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let responder = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&p.root_key),
            &DistinguishedName::common_name("Stapling Root"),
            &DistinguishedName::common_name("OCSP Responder"),
            &AnyPublicKey::Ecdsa(responder_key.public_key()),
            &validity(),
            11,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ],
        )
        .unwrap();
        let staple = |by_responder: bool, signer: &CertSigner<'_>| {
            let builder = OcspResponseBuilder::good(
                &p.leaf,
                &p.root,
                Time::utc(2026, 4, 1, 0, 0, 0),
                Some(Time::utc(2026, 6, 1, 0, 0, 0)),
            )
            .unwrap();
            if by_responder {
                builder.delegated_responder_cert(der(&responder))
            } else {
                builder.embed(der(&responder))
            }
            .sign(signer)
            .unwrap()
            .to_der()
            .to_vec()
        };
        let delegated = staple(true, &CertSigner::Ecdsa(&responder_key));
        let direct = staple(false, &CertSigner::Rsa(&p.root_key));
        let chain = vec![der(&p.leaf)];
        let run = |store: &RootCertStore, ocsp: &[u8]| {
            check_stapled_ocsp(store, &chain, ocsp, &policy, &now())
        };
        run(&p.store, &delegated).unwrap();
        run(&p.store, &direct).unwrap();

        let mut by_cert = p.store.clone();
        by_cert.distrust_cert_sha256(crate::CertSha256(straumr_crypto::hash::sha256(
            responder.to_der(),
        )));
        assert_eq!(
            why(run(&by_cert, &delegated)),
            why_err(stapled(
                Reason::OcspResponse(OcspRefusal::Responder(Reason::Distrusted.into())),
                0,
                0
            ))
        );
        run(&by_cert, &direct).unwrap();

        let mut by_key = p.store.clone();
        by_key.distrust_spki_sha256(crate::SpkiSha256(straumr_crypto::hash::sha256(
            responder.spki_der().unwrap(),
        )));
        assert_eq!(
            why(run(&by_key, &delegated)),
            why_err(stapled(
                Reason::OcspResponse(OcspRefusal::Responder(Reason::Distrusted.into())),
                0,
                0
            ))
        );
        run(&by_key, &direct).unwrap();

        let mut compressed = p.store.clone();
        compressed.distrust_spki_sha256(crate::SpkiSha256(straumr_crypto::hash::sha256(
            &responder_key.public_key().compressed_spki_der(),
        )));
        assert_eq!(
            why(run(&compressed, &delegated)),
            why(run(&by_key, &delegated))
        );
        run(&compressed, &direct).unwrap();
    }

    /// The search and the responses it judges share one allowance: a direct
    /// response costs one signature and a delegated one two, on top of the
    /// leaf's own. The CRLs a responder is checked against are paid for already.
    /// Running out says nothing about the response.
    #[test]
    fn a_staple_spends_the_allowance_of_the_search() {
        use crate::x509::CrlBuilder;
        let p = pki();
        let policy = SignaturePolicy::modern();
        let root = CertSigner::Rsa(&p.root_key);
        let name = p.root.subject().unwrap();
        let responder = Certificate::issue_with_extensions(
            &root,
            &name,
            &DistinguishedName::common_name("OCSP Responder"),
            &AnyPublicKey::Rsa(p.bogus_key.public_key().clone()),
            &validity(),
            21,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ],
        )
        .unwrap();
        let delegated = OcspResponseBuilder::good(&p.leaf, &p.root, now(), None)
            .unwrap()
            .delegated_responder_cert(der(&responder))
            .sign(&CertSigner::Rsa(&p.bogus_key))
            .unwrap();
        let direct = OcspResponseBuilder::good(&p.leaf, &p.root, now(), None)
            .unwrap()
            .sign(&root)
            .unwrap();
        // Identical lists count once, so each needs a number of its own.
        let clean = |number: u64| {
            let mut list = CrlBuilder::new(&name, now(), Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
            list.crl_number(number.into());
            list.sign(&root).unwrap()
        };
        let limit = Err(refused(Reason::Limit(PathLimit::Signatures)));
        for (staple, cost) in [(&direct, 1), (&delegated, 2)] {
            let fits = VERIFY_LIMITS.signatures - 1 - cost;
            for (count, expected) in [
                (fits, Ok(())),
                (fits + 1, limit.clone()),
                // Nothing left for any of it.
                (fits + cost, limit.clone()),
            ] {
                let mut crls = CrlStore::new();
                for number in 0..count {
                    crls.add(clean(u64::try_from(number).unwrap()));
                }
                let chain = [der(&p.leaf)];
                let verdict =
                    check_with_crls(&p.store, &crls, &chain, staple.to_der(), &policy, &now());
                assert_eq!(verdict, expected, "{cost} {count}");
            }
        }
    }

    /// A response without a status has no signature to check, so it is told as what
    /// it is even with nothing left of the allowance.
    #[test]
    fn a_response_without_a_status_costs_nothing() {
        let p = pki();
        // Identical lists count once, so each needs a number of its own.
        let clean = |number: u64| {
            let mut list = crate::x509::CrlBuilder::new(
                &DistinguishedName::common_name("Stapling Root"),
                now(),
                Time::utc(2099, 1, 1, 0, 0, 0),
            )
            .unwrap();
            list.crl_number(number.into());
            list.sign(&CertSigner::Rsa(&p.root_key)).unwrap()
        };
        let try_later = [0x30, 3, 0x0a, 1, 3];
        let unsuccessful = OcspError::Unsuccessful(crate::x509::OcspErrorStatus::TryLater);
        let refusal = stapled(
            Reason::OcspResponse(OcspRefusal::Response(unsuccessful)),
            0,
            0,
        );
        // One is for the leaf.
        let fits = VERIFY_LIMITS.signatures - 1;
        for (count, expected) in [
            (fits, refusal),
            (fits + 1, refused(Reason::Limit(PathLimit::Signatures))),
        ] {
            let mut crls = CrlStore::new();
            for number in 0..count {
                crls.add(clean(u64::try_from(number).unwrap()));
            }
            let policy = SignaturePolicy::modern();
            let chain = [der(&p.leaf)];
            let said = check_with_crls(&p.store, &crls, &chain, &try_later, &policy, &now());
            assert_eq!(said, Err(expected), "{count}");
        }
    }

    /// RFC 6960 §4.2.2.2.1: a delegated responder without
    /// `id-pkix-ocsp-nocheck` is checked against the configured CRLs like
    /// the leaf it speaks for. Revoked, its staple is invalid; with no CRL for
    /// the issuer, or with the nocheck marker, it stands. A staple the issuer
    /// signed itself never consults them. Lists that decide nothing leave the
    /// leaf undetermined already, whatever is stapled.
    #[test]
    fn delegated_responder_revocation_follows_crls_unless_nocheck() {
        use crate::x509::{CrlBuilder, Extension};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        let p = pki();
        let policy = SignaturePolicy::modern();
        let mut rng = crate::test_util::drbg(b"ocsp-nocheck", b"n");
        let responder_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_name = DistinguishedName::common_name("Stapling Root");
        let responder_with = |serial: u64, more: &[Extension]| {
            let mut exts = vec![
                extension::basic_constraints(false, None).unwrap(),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ];
            exts.extend_from_slice(more);
            Certificate::issue_with_extensions(
                &CertSigner::Rsa(&p.root_key),
                &root_name,
                &DistinguishedName::common_name("OCSP Responder"),
                &AnyPublicKey::Ecdsa(responder_key.public_key()),
                &validity(),
                serial,
                &exts,
            )
            .unwrap()
        };
        let nocheck = Extension {
            oid: crate::x509::oid::ID_PKIX_OCSP_NOCHECK.into(),
            critical: false,
            value: vec![0x05, 0x00],
        };
        let staple = |responder: Option<&Certificate>| {
            let b = OcspResponseBuilder::good(
                &p.leaf,
                &p.root,
                Time::utc(2026, 4, 1, 0, 0, 0),
                Some(Time::utc(2026, 6, 1, 0, 0, 0)),
            )
            .unwrap();
            match responder {
                Some(r) => b
                    .delegated_responder_cert(der(r))
                    .sign(&CertSigner::Ecdsa(&responder_key)),
                None => b.sign(&CertSigner::Rsa(&p.root_key)),
            }
            .unwrap()
            .to_der()
            .to_vec()
        };
        let crl = |revoked: &[u8], signer: &CertSigner<'_>, next: Time| {
            let mut b = CrlBuilder::new(&root_name, Time::utc(2026, 1, 1, 0, 0, 0), next).unwrap();
            if !revoked.is_empty() {
                b.revoke(
                    crate::x509::SerialNumber::from_magnitude(revoked),
                    Time::utc(2026, 2, 1, 0, 0, 0),
                    None,
                );
            }
            let mut store = CrlStore::new();
            store
                .add_der(b.sign(signer).unwrap().to_der().to_vec())
                .unwrap();
            store
        };
        let root = CertSigner::Rsa(&p.root_key);
        let later = Time::utc(2027, 1, 1, 0, 0, 0);
        let revokes_21 = crl(&[21], &root, later);
        let clean = crl(&[], &root, later);
        let stale = crl(&[], &root, Time::utc(2026, 2, 1, 0, 0, 0));
        let forged = crl(&[], &CertSigner::Ecdsa(&responder_key), later);
        let run = |crls: &CrlStore, ocsp: &[u8]| {
            check_with_crls(&p.store, crls, &[der(&p.leaf)], ocsp, &policy, &now())
        };

        let checked = staple(Some(&responder_with(21, &[])));
        let exempt = staple(Some(&responder_with(21, &[nocheck])));
        let direct = staple(None);
        for ocsp in [&checked, &exempt, &direct] {
            run(&CrlStore::new(), ocsp).unwrap();
            run(&clean, ocsp).unwrap();
            for crls in [&stale, &forged] {
                assert_eq!(
                    why(run(crls, ocsp)),
                    Fault::at(Reason::RevocationUndetermined, 0)
                );
            }
        }
        assert_eq!(
            why(run(&revokes_21, &checked)),
            why_err(stapled(
                Reason::OcspResponse(OcspRefusal::Responder(Reason::Revoked.into())),
                0,
                0
            ))
        );
        run(&revokes_21, &exempt).unwrap();
        run(&revokes_21, &direct).unwrap();

        // A critical extension with something in it that nobody here can process refuses the
        // responder, whatever the CRLs say. One that is not critical is as good as none.
        use crate::x509::oid::{ID_PKIX_OCSP_NOCHECK, SUBJECT_ALT_NAME};
        let registered_id = straumr_crypto::der::encode_tlv(0x88, &[0x2b, 6, 1]);
        let registered_id = straumr_crypto::der::encode_sequence(&registered_id);
        for (id, value, understood) in [
            (ID_PKIX_OCSP_NOCHECK, vec![5, 0], true),
            (ID_PKIX_OCSP_NOCHECK, vec![0x30, 0], false),
            (ID_PKIX_OCSP_NOCHECK, vec![], false),
            (SUBJECT_ALT_NAME, registered_id, false),
        ] {
            for critical in [false, true] {
                let odd = Extension {
                    oid: id.into(),
                    critical,
                    value: value.clone(),
                };
                let ocsp = staple(Some(&responder_with(21, &[odd])));
                if critical && !understood {
                    let refusal = OcspCheckError::ResponderCriticalExtension(id.into());
                    let refusal = Reason::OcspResponse(OcspRefusal::Check(refusal));
                    for crls in [&CrlStore::new(), &clean, &revokes_21] {
                        let expected = why_err(stapled(refusal.clone(), 0, 0));
                        assert_eq!(why(run(crls, &ocsp)), expected);
                    }
                } else {
                    run(&clean, &ocsp).unwrap();
                    assert_eq!(run(&revokes_21, &ocsp).is_ok(), understood);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::pki::search::{ChainPurpose, Verifier};
    use crate::tls::pki::test_support::*;
    use crate::tls::refusal::expect::*;
    use crate::x509::oid;
    use crate::x509::{Certificate, DistinguishedName, Time};
    use straumr_crypto::algorithm_oid;
    /// A CRL signed by the CA that revokes the leaf serial → chain
    /// validation refuses the leaf; a sibling leaf with a different serial
    /// validates normally.
    #[test]
    fn crl_revokes_leaf_serial() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertSigner, CrlBuilder};
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("CRL Test CA");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf_revoked = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("revoked.example"),
            leaf_key.public_key(),
            &validity(),
            42,
            false,
        )
        .unwrap();
        let leaf_ok = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("ok.example"),
            leaf_key.public_key(),
            &validity(),
            43,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // Build a CRL that revokes serial 42.
        let signer_key = straumr_crypto::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../../straumr-crypto/testdata/rsa2048_test_a.pem"
        ))
        .unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        let mut b = CrlBuilder::new(
            &ca_name,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&[42]),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
        let crl = b.sign(&signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        // The OK leaf still validates.
        Verifier::new(
            &store,
            &crls,
            CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf_ok.to_der().to_vec()])
        .unwrap();
        // The revoked leaf is rejected.
        assert_eq!(
            why(Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf_revoked.to_der().to_vec()])),
            Fault::at(Reason::Revoked, 0)
        );
        // With an empty CRL store the revoked leaf would have passed (sanity
        // check that we're testing the CRL path, not a different bug).
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf_revoked.to_der().to_vec()])
        .unwrap();
    }

    /// A list without a number that can be read vouches for nothing, and says so. One with a
    /// number wider than anybody may issue counts in full.
    #[test]
    fn a_crl_counts_by_its_number() {
        use crate::observed::observed;
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertSigner, CertificateRevocationList, CrlNumber, Error, Extension};
        use alloc::vec::Vec;
        use straumr_crypto::der::{
            self, encode_bit_string, encode_context, encode_integer, encode_sequence, encode_tlv,
            tag,
        };
        use straumr_diagnostics::{CrlRejection, Event};
        let ca_key = rsa_test_key_a();
        let signer = CertSigner::Rsa(&ca_key);
        let ca_name = DistinguishedName::common_name("CRL Test CA");
        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = |serial: u64| {
            let name = DistinguishedName::common_name("leaf.example");
            let key = rsa_test_key_b();
            Certificate::issue(
                &ca_key,
                &ca_name,
                &name,
                key.public_key(),
                &validity(),
                serial,
                false,
            )
            .unwrap()
            .to_der()
            .to_vec()
        };
        let (listed, unlisted) = ([leaf(42)], [leaf(43)]);
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        // It lists 42, and is signed as it is, whatever its number.
        let list = |number: Option<&[u8]>, spoiled: bool| {
            let algorithm = signer.algorithm_identifier();
            let date = |year| {
                Time::utc(year, 1, 1, 0, 0, 0)
                    .to_der_choice(crate::x509::fault::TimeField::Time)
                    .unwrap()
            };
            let entry = encode_sequence(&[encode_integer(&[42]), date(2026)].concat());
            let mut tbs = [
                encode_integer(&[1]),
                algorithm.clone(),
                ca_name.to_der(),
                date(2026),
                date(2030),
                encode_sequence(&entry),
            ]
            .concat();
            if let Some(number) = number {
                let extension = Extension {
                    oid: oid::CRL_NUMBER.into(),
                    critical: false,
                    value: number.to_vec(),
                };
                tbs.extend(encode_context(0, &encode_sequence(&extension.to_der())));
            }
            let tbs = encode_sequence(&tbs);
            let mut signature = signer.sign(&tbs).unwrap();
            signature[9] ^= u8::from(spoiled);
            let der = encode_sequence(&[tbs, algorithm, encode_bit_string(&signature)].concat());
            CertificateRevocationList::from_der(der).unwrap()
        };
        let verify = |crl: &CertificateRevocationList, chain: &[Vec<u8>]| {
            let mut crls = CrlStore::new();
            crls.add(crl.clone());
            let (policy, time) = (policy(), CheckTime::At(&now));
            let search = Verifier::new(&store, &crls, time, &policy, ChainPurpose::Server);
            let (verdict, events) = observed(|| search.verify(chain).err().map(why_err));
            let skipped = events.into_iter().filter_map(|event| match event {
                Event::TlsCrlSkipped { cause, .. } => Some(cause),
                _ => None,
            });
            (verdict, skipped.collect::<Vec<_>>())
        };
        let unknown = || Some(Fault::at(Reason::RevocationUndetermined, 0));

        // 21 octets of magnitude, and 22 with the sign pad.
        let mut wide = [0xab; 21];
        wide[20] = 1;
        let number = encode_integer(&wide);
        let good = list(Some(&number), false);
        assert_eq!(
            good.crl_number(),
            Ok(Some(&CrlNumber::from_magnitude(&wide)))
        );
        assert_eq!(good.crl_number().unwrap().unwrap().magnitude(), wide);
        assert_eq!(verify(&good, &unlisted), (None, vec![]));
        let revoked = Some(Fault::at(Reason::Revoked, 0));
        assert_eq!(verify(&good, &listed), (revoked, vec![]));
        let forged = list(Some(&number), true);
        let skipped = vec![CrlRejection::InvalidSignature];
        assert_eq!(verify(&forged, &unlisted), (unknown(), skipped));

        let integer = |body: &[u8]| encode_tlv(tag::INTEGER, body);
        let octets = encode_tlv(tag::OCTET_STRING, &[1]);
        let malformed = der::Error::Malformed;
        for (number, error) in [
            (None, None),
            (Some(integer(&[0x80])), Some(malformed)),
            (Some(integer(&[0, 0x7f])), Some(malformed)),
            (Some(integer(&[])), Some(malformed)),
            (
                Some([integer(&[1]), vec![5, 0]].concat()),
                Some(der::Error::TrailingData),
            ),
            (
                Some(octets),
                Some(der::Error::UnexpectedTag {
                    expected: tag::INTEGER,
                    found: tag::OCTET_STRING,
                }),
            ),
        ] {
            let crl = list(number.as_deref(), false);
            let expected = error.map_or(Ok(None), |error| Err(Error::Der(error)));
            assert_eq!(crl.crl_number(), expected);
            // Not even what it does list is taken from it.
            for chain in [&unlisted, &listed] {
                let skipped = vec![CrlRejection::MissingOrInvalidNumber];
                assert_eq!(verify(&crl, chain), (unknown(), skipped), "{number:02x?}");
            }
        }
    }

    /// A CRL counts for the certificates of its issuer however it spells that
    /// name (RFC 5280 §7.1), and has to be signed by it all the same.
    #[test]
    fn a_crl_counts_however_it_spells_its_issuer() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertSigner, CrlBuilder};
        let (ca_key, other_key) = (rsa_test_key_a(), rsa_test_key_b());
        let ca_name = DistinguishedName::common_name("CRL Test CA");
        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("leaf.example"),
            other_key.public_key(),
            &validity(),
            42,
            false,
        )
        .unwrap();
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = [leaf.to_der().to_vec()];
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let policy = policy();
        let (ca, other) = (CertSigner::Rsa(&ca_key), CertSigner::Rsa(&other_key));
        let at_leaf = |reason| Some(Fault::at(reason, 0));
        for (issuer, signer, serial, expected) in [
            ("CRL Test CA", &ca, 42, at_leaf(Reason::Revoked)),
            ("crl  test ca", &ca, 42, at_leaf(Reason::Revoked)),
            ("crl  test ca", &ca, 43, None),
            (
                "crl  test ca",
                &other,
                43,
                at_leaf(Reason::RevocationUndetermined),
            ),
            // Another name asks for nothing.
            ("CRL Test CB", &ca, 42, None),
        ] {
            let issuer_name = DistinguishedName::common_name(issuer);
            let mut list =
                CrlBuilder::new(&issuer_name, now, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
            list.revoke(
                crate::x509::SerialNumber::from_magnitude(&[serial]),
                now,
                None,
            );
            let mut crls = CrlStore::new();
            crls.add(list.sign(signer).unwrap());
            let verdict = Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy,
                ChainPurpose::Server,
            )
            .verify(&chain);
            let refusal = verdict.err().map(why_err);
            assert_eq!(refusal, expected, "{issuer} {serial}");
        }
    }

    /// A list without a nextUpdate revokes what it names, whatever the others
    /// say, and vouches for nothing: alone it leaves the status undetermined.
    #[test]
    fn an_undated_crl_revokes_and_never_vouches() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertSigner, CrlBuilder};
        let (ca_key, other_key) = (rsa_test_key_a(), rsa_test_key_b());
        let ca_name = DistinguishedName::common_name("CRL Test CA");
        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("leaf.example"),
            other_key.public_key(),
            &validity(),
            42,
            false,
        )
        .unwrap();
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = [leaf.to_der().to_vec()];
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let later = Time::utc(2027, 1, 1, 0, 0, 0);
        let (ca, other) = (CertSigner::Rsa(&ca_key), CertSigner::Rsa(&other_key));
        let build = |serial: u8, from: &Time| {
            let mut list =
                CrlBuilder::new(&ca_name, *from, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
            list.revoke(
                crate::x509::SerialNumber::from_magnitude(&[serial]),
                now,
                None,
            );
            list
        };
        let clean = || build(43, &now).sign(&ca).unwrap();
        let undated = |serial| build(serial, &now).undated().sign(&ca).unwrap();
        let revoked = || Some(Fault::at(Reason::Revoked, 0));
        let unknown = || Some(Fault::at(Reason::RevocationUndetermined, 0));
        for (case, lists, expected) in [
            ("names it", vec![undated(42)], revoked()),
            ("does not", vec![undated(43)], unknown()),
            ("beside a dated one", vec![undated(43), clean()], None),
            ("the other way round", vec![clean(), undated(43)], None),
            ("against a dated one", vec![undated(42), clean()], revoked()),
            ("and behind it", vec![clean(), undated(42)], revoked()),
            ("two of them", vec![undated(43), undated(44)], unknown()),
            (
                "not issued yet",
                vec![build(42, &later).undated().sign(&ca).unwrap()],
                unknown(),
            ),
            (
                "of somebody else",
                vec![build(42, &now).undated().sign(&other).unwrap(), clean()],
                None,
            ),
        ] {
            let mut crls = CrlStore::new();
            for list in lists {
                crls.add(list);
            }
            let verdict = Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&chain);
            assert_eq!(verdict.err().map(why_err), expected, "{case}");
        }
    }

    /// A CRL outside its `thisUpdate..=nextUpdate` window cannot say whether
    /// the leaf is revoked now, and it is the only CRL for the issuer: the
    /// status is undetermined and the chain fails closed.
    #[test]
    fn expired_crl_fails_closed() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertSigner, CrlBuilder};
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("CRL Test CA");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("leaf.example"),
            leaf_key.public_key(),
            &validity(),
            7,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        let signer_key = straumr_crypto::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../../straumr-crypto/testdata/rsa2048_test_a.pem"
        ))
        .unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        // CRL window: 2024-01-01 .. 2024-12-31. We verify at `now =
        // 2026-01-01`, which is past nextUpdate ⇒ the CRL is treated as
        // not covering this point in time.
        let mut b = CrlBuilder::new(
            &ca_name,
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2024, 12, 31, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&[7]),
            Time::utc(2024, 6, 1, 0, 0, 0),
            None,
        );
        let crl = b.sign(&signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why_err(
                Verifier::new(
                    &store,
                    &crls,
                    CheckTime::At(&now),
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&[leaf.to_der().to_vec()])
                .err()
                .unwrap()
            ),
            Fault::at(Reason::RevocationUndetermined, 0)
        );
        // Inside its window the same CRL revokes.
        assert_eq!(
            why_err(
                Verifier::new(
                    &store,
                    &crls,
                    CheckTime::At(&Time::utc(2024, 7, 1, 0, 0, 0)),
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&[leaf.to_der().to_vec()])
                .err()
                .unwrap()
            ),
            Fault::at(Reason::Revoked, 0)
        );
    }

    /// A CRL whose signature does not verify under the issuer key cannot
    /// revoke anything, but it cannot vouch for the leaf either: with no
    /// authentic CRL for the issuer the chain fails closed rather than
    /// passing as unrevoked.
    #[test]
    fn crl_signed_by_wrong_key_fails_closed() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertSigner, CrlBuilder};
        let ca_key = rsa_test_key_a();
        let other_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("CRL Test CA");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("leaf.example"),
            other_key.public_key(),
            &validity(),
            55,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // CRL signed by the OTHER key, not the CA. contains_serial would say
        // true, but the signature won't verify under the CA.
        let bogus_signer_key = straumr_crypto::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(
            include_str!("../../../../straumr-crypto/testdata/rsa2048_test_b.pem"),
        )
        .unwrap();
        let bogus_signer = CertSigner::Rsa(&bogus_signer_key);
        let mut b = CrlBuilder::new(
            &ca_name,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&[55]),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
        let crl = b.sign(&bogus_signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        assert_eq!(
            why_err(
                Verifier::new(
                    &store,
                    &crls,
                    CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&[leaf.to_der().to_vec()])
                .err()
                .unwrap()
            ),
            Fault::at(Reason::RevocationUndetermined, 0)
        );
    }

    /// RFC 5280 §6.3.3: a key used to sign a CRL must assert `cRLSign` in its
    /// keyUsage extension when one is present. An intermediate CA that carries
    /// keyUsage with `keyCertSign` but WITHOUT `cRLSign` cannot validly sign a
    /// CRL, so the CRL it signs is not authoritative and the leaf's status is
    /// undetermined: the chain fails closed. The companion
    /// `crl_with_crlsign_issuer_revokes` test confirms an issuer that *does*
    /// assert `cRLSign` revokes as expected.
    #[test]
    fn crl_issuer_without_crlsign_fails_closed() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{
            CertSigner, CrlBuilder, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"crlsign-ku", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);

        let root_name = DistinguishedName::common_name("crlku-root");
        let int_name = DistinguishedName::common_name("crlku-int");
        let leaf_name = DistinguishedName::common_name("crlku-leaf");

        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();

        // Intermediate CA: keyCertSign is set (so it may sign the leaf) but
        // cRLSign is deliberately omitted.
        let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
            ],
        )
        .unwrap();

        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            77,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // The intermediate signs a CRL that does not even list the leaf.
        // Because the intermediate lacks cRLSign, it is not a valid CRL
        // signer, and the empty list proves nothing either way.
        let b = CrlBuilder::new(
            &int_name,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        let crl = b.sign(&int_signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        assert_eq!(
            why_err(
                Verifier::new(
                    &store,
                    &crls,
                    CheckTime::At(&now),
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&chain)
                .err()
                .unwrap()
            ),
            Fault::at(
                Reason::MissingKeyUsage(crate::x509::KeyUsageBit::CrlSign),
                1
            )
        );
        // Without the CRL nothing asked for revocation checking.
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
    }

    /// Sanity counterpart to `crl_issuer_without_crlsign_is_ignored`: the same
    /// chain shape, but the intermediate asserts `cRLSign`, so its CRL is
    /// honored and the leaf is revoked.
    #[test]
    fn crl_with_crlsign_issuer_revokes() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{
            CertSigner, CrlBuilder, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"crlsign-ok", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);

        let root_name = DistinguishedName::common_name("crlok-root");
        let int_name = DistinguishedName::common_name("crlok-int");
        let leaf_name = DistinguishedName::common_name("crlok-leaf");

        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();

        let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();

        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            77,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        let mut b = CrlBuilder::new(
            &int_name,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&[77]),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
        let crl = b.sign(&int_signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        assert_eq!(
            why(Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::Revoked, 0)
        );
    }

    /// A revoking CRL after several bad signatures must still be checked.
    /// Exhaustion of the shared signature budget must fail the path.
    #[test]
    fn crl_verification_budget_is_bounded_but_not_tight() {
        use crate::tls::pki::CrlStore;
        use crate::x509::{
            CertSigner, CrlBuilder, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"crl-budget", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let junk_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let junk_signer = CertSigner::Ecdsa(&junk_key);

        let root_name = DistinguishedName::common_name("budget-root");
        let leaf_name = DistinguishedName::common_name("budget-leaf");
        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            77,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![leaf.to_der().to_vec()];

        // Well-formed, fresh, correctly-issuer-named CRLs signed by the WRONG
        // key: each survives every cheap filter and burns one verification.
        let junk = |serial: u8| {
            let mut b = CrlBuilder::new(
                &root_name,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(2099, 1, 1, 0, 0, 0),
            )
            .unwrap();
            b.revoke(
                crate::x509::SerialNumber::from_magnitude(&[serial]),
                Time::utc(2026, 1, 2, 0, 0, 0),
                None,
            );
            b.sign(&junk_signer).unwrap().to_der().to_vec()
        };
        // The genuine one, revoking the leaf.
        let mut real = CrlBuilder::new(
            &root_name,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        real.revoke(
            crate::x509::SerialNumber::from_magnitude(&[77]),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
        let real = real.sign(&root_signer).unwrap().to_der().to_vec();

        // Filler up to one below the former per-issuer cap, genuine CRL last: still revoked.
        let mut crls = CrlStore::new();
        for i in 0..7 {
            crls.add_der(junk(u8::try_from(i).unwrap())).unwrap();
        }
        crls.add_der(real.clone()).unwrap();
        assert_eq!(
            why(Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::Revoked, 0)
        );

        // Sanity: the genuine CRL alone revokes (the filler above is inert).
        let mut only_real = CrlStore::new();
        only_real.add_der(real).unwrap();
        assert_eq!(
            why(Verifier::new(
                &store,
                &only_real,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::Revoked, 0)
        );

        // A pure flood holds no authentic CRL for the issuer, so the status
        // is undetermined; past the budget the work bound decides first.
        let mut flood = CrlStore::new();
        for i in 0..32 {
            flood.add_der(junk(u8::try_from(i).unwrap())).unwrap();
        }
        assert_eq!(
            why(Verifier::new(
                &store,
                &flood,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::RevocationUndetermined, 0)
        );
        for i in 32..64 {
            flood.add_der(junk(i)).unwrap();
        }
        assert_eq!(
            why(Verifier::new(
                &store,
                &flood,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::from(Reason::Limit(PathLimit::Signatures))
        );
    }

    /// The issuer of a certificate is refused for its key before its CRLs are looked at,
    /// so what a list may be signed with is asked of the check alone. The very same lists,
    /// good in every other respect, count or do not.
    #[test]
    fn a_crl_is_signed_with_what_the_policy_permits() {
        use super::super::search::{IssuerKey, SignatureWork};
        use crate::x509::{CertSigner, CrlBuilder};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        let mut rng = crate::test_util::drbg(b"crl-policy", b"n");
        let mut on = |curve| BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let (p256, p384, p521) = (on(CurveId::P256), on(CurveId::P384), on(CurveId::P521));
        let rsa = rsa_test_key_a();
        let name = DistinguishedName::common_name("CRL policy CA");
        let since = Time::utc(2026, 1, 1, 0, 0, 0);
        let now = Time::utc(2026, 6, 1, 0, 0, 0);
        let public = SignaturePolicy::modern;
        let without = || public().without_curve(CurveId::P256);
        use crate::tls::PrivateAuthentication;
        use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
        let keys = [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ]
        .map(|set| PrivateKey::from_seed(set, &[7; 32]));
        for (signer, by_public, by_the_ban, by_private) in [
            (CertSigner::MlDsa(&keys[0]), false, false, false),
            (CertSigner::MlDsa(&keys[1]), false, false, false),
            (CertSigner::MlDsa(&keys[2]), false, false, false),
            (CertSigner::Ecdsa(&p256), true, false, false),
            (CertSigner::Ecdsa(&p384), true, true, true),
            (CertSigner::Ecdsa(&p521), true, true, false),
            (CertSigner::Rsa(&rsa), true, true, false),
        ] {
            let issuer =
                Certificate::self_signed_general(&signer, &name, &validity(), 1, true, &[]);
            let issuer = issuer.unwrap();
            let issuer = Certificate::decode_checked(issuer.to_der()).unwrap();
            let leaf = Certificate::issue_general(
                &signer,
                &name,
                &DistinguishedName::common_name("crl.example"),
                &signer.public_key(),
                &validity(),
                7,
                false,
                &[],
            );
            let leaf = leaf.unwrap();
            let leaf = Certificate::decode_checked(leaf.to_der()).unwrap().fields;
            let key = IssuerKey::new(issuer.key);
            let view = IssuerView {
                position: None,
                name: issuer.fields.subject,
                spki: issuer.fields.spki,
                key: &key,
                usage: issuer.fields.usage,
            };
            for revoked in [false, true] {
                let mut list =
                    CrlBuilder::new(&name, since, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
                list.revoke(
                    crate::x509::SerialNumber::from_magnitude(&[if revoked { 7 } else { 8 }]),
                    since,
                    None,
                );
                let mut crls = CrlStore::new();
                crls.add(list.sign(&signer).unwrap());
                for (policy, counts) in [
                    (public(), by_public),
                    (without(), by_the_ban),
                    (SignaturePolicy::private(), by_private),
                    (
                        PrivateAuthentication::MlDsa.signatures(),
                        matches!(signer, CertSigner::MlDsa(_)),
                    ),
                    (
                        PrivateAuthentication::P384OrMlDsa.signatures(),
                        by_private || matches!(signer, CertSigner::MlDsa(_)),
                    ),
                ] {
                    let rules = Rules {
                        roots: &RootCertStore::new(),
                        crls: &crls,
                        time: CheckTime::At(&now),
                        policy: &policy,
                    };
                    let mut work = SignatureWork::new(crate::tls::pki::Judgement::begin());
                    let said = check_revocation(&leaf, Some(0), &view, &rules, &mut work);
                    let expected = match (counts, revoked) {
                        (true, false) => Ok(()),
                        (true, true) => Err(Fault::at(Reason::Revoked, 0)),
                        (false, _) => Err(Fault::at(Reason::RevocationUndetermined, 0)),
                    };
                    assert_eq!(said, expected);
                    // Nor is the signature of one that cannot count checked.
                    assert_eq!(work.spent(), usize::from(counts));
                }
            }
        }
    }

    /// RFC 5280 §5.1.1.2: weak CRL signature algorithms must be
    /// gated by the same `SignaturePolicy` that gates the certificate
    /// path. A CRL signed with SHA-1-RSA under `SignaturePolicy::modern()`
    /// is not usable, so it neither revokes nor vouches. Under an explicit
    /// `permit("rsa-pkcs1-sha1")` opt-in, the same CRL is consulted and
    /// revokes the leaf.
    #[test]
    fn crl_signed_with_sha1_rejected_under_modern_policy() {
        use crate::tls::pki::CrlStore;
        use crate::x509::CertificateRevocationList;
        use straumr_crypto::der::algorithm_identifier;
        use straumr_crypto::der::{encode_bit_string, encode_sequence};
        use straumr_crypto::hash::Sha1;

        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("CRL SHA-1 Test CA");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("sha1crl.example"),
            leaf_key.public_key(),
            &validity(),
            99,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // Hand-build a SHA-1-RSA-signed CRL that revokes serial 99. The
        // inner and outer AlgorithmIdentifiers both carry
        // sha1WithRSAEncryption; the signature is computed under SHA-1
        // so it would verify under the issuer key - except `policy()`
        // refuses SHA-1, so the CRL is silently dropped.
        let algid_sha1 = algorithm_identifier(algorithm_oid::SHA1_WITH_RSA, true);
        // Revoked-certificates SEQUENCE: one entry { serial=99, revoked_at }.
        let serial = straumr_crypto::der::encode_integer(&[99]);
        let revoked_at = Time::utc(2026, 1, 2, 0, 0, 0)
            .to_der_choice(crate::x509::fault::TimeField::Time)
            .unwrap();
        let entry = encode_sequence(&[serial, revoked_at].concat());
        // Build the TBS body manually so we can splice in a revoked entry
        // (the in-tree `CrlBuilder` always uses the signer's chosen algid,
        // which for `BoxedRsaPrivateKey` is SHA-256-RSA - we need SHA-1
        // here).
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&straumr_crypto::der::encode_integer(&[1])); // version v2
        body.extend_from_slice(&algid_sha1);
        body.extend_from_slice(&ca_name.to_der());
        body.extend_from_slice(
            &Time::utc(2026, 1, 1, 0, 0, 0)
                .to_der_choice(crate::x509::fault::TimeField::Time)
                .unwrap(),
        );
        body.extend_from_slice(&encode_sequence(&entry));
        // crlExtensions [0] { cRLNumber 1 }.
        body.extend_from_slice(&[
            0xa0, 0x0e, 0x30, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02,
            0x01, 0x01,
        ]);
        let tbs = encode_sequence(&body);
        let sig = ca_key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
        let crl_der = encode_sequence(&[tbs, algid_sha1, encode_bit_string(&sig)].concat());
        let crl = CertificateRevocationList::from_der(crl_der).unwrap();

        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        // Under modern policy the CRL cannot be used, and it is the only one
        // for the issuer: the status is undetermined and the chain refused.
        assert_eq!(
            why_err(
                Verifier::new(
                    &store,
                    &crls,
                    CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&[leaf.to_der().to_vec()])
                .err()
                .unwrap()
            ),
            Fault::at(Reason::RevocationUndetermined, 0)
        );

        // Sanity: under an explicit SHA-1 opt-in, the same CRL revokes the leaf.
        let with_sha1 =
            SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
        assert_eq!(
            why(Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                &with_sha1,
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec()])),
            Fault::at(Reason::Revoked, 0)
        );
    }
}
