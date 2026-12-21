//! CRL and stapled OCSP evaluation for certificate paths (RFC 6066 §8 /
//! RFC 8446 §4.4.2.1 / RFC 6960).
//!
//! A stapled `OCSPResponse` speaks about the end-entity certificate and is
//! signed by (or delegated from) the certificate that *issued* it. The
//! chain verifier ([`super::search`]) closes the path at the first
//! certificate anchored by the store and discards whatever the peer sent
//! above it, so the leaf's issuer is NOT simply `chain[1]`: when the leaf
//! anchors directly on a stored root, `chain[1]` - if present - is an
//! arbitrary peer-chosen certificate nobody validated. Evaluating the staple
//! against it would let a peer holding a revoked leaf append a self-signed
//! "issuer" and staple a self-signed `good` for it (and, less dramatically,
//! break stapling whenever `chain[1]` is a cross-certificate rather than the
//! anchor). The verified path supplies the issuer to
//! `check_stapled_ocsp_for_issuer` - the matched trust anchor or the CA that
//! signed the leaf.

use super::crls::{Coverage, CrlStore};
use super::error::PathError;
use super::store::RootCertStore;
use crate::x509::{
    AnyPublicKey, ExtendedKeyUsageRole, KeyUsage, VerifiedStaple, ocsp::OcspCheckError, oid,
};

#[cfg(test)]
use super::verify::leaf_issuer;
use crate::signature_registry::SignaturePolicy;
use crate::tls::Error;
use crate::x509::{Certificate, OcspCertStatus, OcspCheckOptions, OcspResponse, OcspSigner, Time};
#[cfg(test)]
use alloc::vec::Vec;

impl OcspResponse {
    /// Checks the response using [`SignaturePolicy::modern()`] for every signature.
    /// Prefer the options form when you need to supply your own policy (e.g.
    /// the TLS layer threads its configured `signature_policy`) or a request
    /// nonce.
    pub fn check_for_cert(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        now: Option<&Time>,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(
            leaf,
            issuer,
            &OcspCheckOptions::new(&policy).with_time(now),
        )
    }

    /// End-to-end validation of a stapled OCSP response. Combines the
    /// signature verification, freshness check, and `(leaf, issuer)`
    /// match into a single call returning the asserted `CertStatus`.
    ///
    /// - Signature verification: tries the issuer key directly first; if
    ///   that fails and a delegated responder certificate is embedded in
    ///   `BasicOCSPResponse.certs[0]`, verifies that responder cert against
    ///   the issuer, checks it carries the `id-kp-OCSPSigning` EKU
    ///   (RFC 6960 §4.2.2.2) and - when `now` is `Some` - that the responder
    ///   cert is still inside its own validity period, then uses the responder
    ///   key to verify the OCSP signature.
    /// - Freshness: requires the matching `SingleResponse` to have
    ///   `thisUpdate <= now` and (when present) `now < nextUpdate`. When
    ///   `now` is `None` the freshness check is skipped - the TLS layer
    ///   passes `None` only under `verify_certificates = false`, where the
    ///   peer's certificates are not validated either.
    /// - Match: see [`find_response_for`](Self::find_response_for).
    ///
    /// [`OcspCheckError`] distinguishes signature and authorization
    /// failures from stale status, a missing row or a nonce mismatch.
    /// Policy gates both the response signature and any delegation.
    pub fn check_for_cert_with_options(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        self.check_for_cert_with_issuer_info(leaf, issuer.subject_der()?, issuer.spki_der()?, opts)
            .map(|verified| verified.status)
    }

    /// [`check_for_cert_with_options`](Self::check_for_cert_with_options)
    /// for an issuer known only by its identity rather than a full
    /// certificate: `issuer_name_der` is the issuer's subject `Name` (full
    /// DER TLV) and `issuer_spki_der` its `SubjectPublicKeyInfo` (full DER
    /// TLV), both byte-exact as encoded in the issuing certificate.
    ///
    /// That is everything an OCSP check needs - the `CertID` hashes are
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
        let policy = opts.policy;
        let now = opts.now;
        // 1. Signature. Try the issuer key first; fall back to a delegated
        //    responder cert if present. Both the BasicOCSPResponse signature
        //    and the responder cert's signature are gated by `policy`.
        // Read and admitted by the same policy that judges the chain, so a
        // lowered RSA floor that verifies the chain also reads its issuer
        // here.
        let issuer_key = policy.key_from_spki(issuer_spki_der)?;
        let signer = if let Err(direct) = self.verify_signature_with_policy(&issuer_key, policy) {
            let der = self.responder_der()?.ok_or(direct)?;
            let (responder, responder_key) = Certificate::decode_checked(der.to_vec())?;
            // RFC 5280 §4.2.1.12 allows digitalSignature or nonRepudiation.
            use crate::x509::KeyUsageBit as Ku;
            if responder.issuer_der()? != issuer_name_der {
                return Err(OcspCheckError::ResponderIssuer);
            }
            let usage = responder.key_usage()?;
            if !(usage.permits(Ku::DigitalSignature) || usage.permits(Ku::NonRepudiation)) {
                return Err(OcspCheckError::ResponderKeyUsage);
            }
            // A delegated responder may sign status responses. Its
            // basicConstraints and keyUsage must permit the responder role.
            if !responder
                .ca_status()?
                .permits(usage, crate::x509::cert::CaRole::OcspResponder)
            {
                return Err(OcspCheckError::ResponderCa);
            }
            // The responder cert chains back to the issuer (single hop -
            // RFC 6960 §4.2.2.2 requires the delegation come from the same
            // CA that issued the certificate the response covers). Gate the
            // responder cert's own signatureAlgorithm through `policy` before
            // verifying it, mirroring `verify_cert_against_issuer`.
            super::verify::verify_cert_against_issuer(&responder, &issuer_key, policy).map_err(
                |err| match err {
                    PathError::Signature(_) => OcspCheckError::SignaturePolicy,
                    _ => OcspCheckError::ResponderSignature,
                },
            )?;
            // ...with id-kp-OCSPSigning in its EKU.
            let ekus = responder.extended_key_usages()?;
            if !ekus.permits(oid::ID_KP_OCSP_SIGNING, ExtendedKeyUsageRole::OcspResponder) {
                return Err(OcspCheckError::ResponderPurpose);
            }
            // Responders are end entities. Their role has no processing
            // for name constraints or certificate policy extensions.
            crate::x509::CertProfile::OcspResponder
                .check_critical_extensions(&responder)
                .map_err(|_| OcspCheckError::ResponderCriticalExtension)?;
            // ...and (when a clock is supplied) still inside its own
            // notBefore/notAfter window. Without this, the private key of an
            // expired-but-once-valid OCSPSigning cert could forge a "good"
            // status indefinitely: expiry is precisely what should retire that
            // key. The `now` is None only under `verify_certificates = false`,
            // where the peer chain isn't validated either - so mirror the
            // freshness gate below and skip the check in that mode.
            if let Some(now) = now
                && !responder.validity()?.accepts(now)
            {
                return Err(OcspCheckError::ResponderValidity);
            }
            self.verify_signature_with_policy(&responder_key, policy)?;
            OcspSigner::Delegated(responder)
        } else {
            OcspSigner::Issuer
        };

        let status = self.checked_status(leaf, issuer_name_der, issuer_spki_der, opts)?;
        Ok(VerifiedStaple {
            status,
            signer,
            issuer_key,
        })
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
        now: Option<&Time>,
        expected_nonce: &[u8],
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(
            leaf,
            issuer,
            &OcspCheckOptions::new(&policy)
                .with_time(now)
                .with_nonce(expected_nonce),
        )
    }
}

/// Verify a test path and check the staple against its authenticated issuer.
#[cfg(test)]
fn check_stapled_ocsp(
    store: &RootCertStore,
    chain: &[Vec<u8>],
    leaf: &Certificate,
    ocsp_der: &[u8],
    policy: &SignaturePolicy,
    now: Option<&Time>,
) -> Result<(), Error> {
    use super::{
        search::{CheckTime, Verifier},
        verify::ChainPurpose,
    };
    let crls = CrlStore::new();
    let issuer = Verifier::new(
        store,
        &crls,
        CheckTime::At(now.ok_or(Error::NoVerificationTime)?),
        policy,
        ChainPurpose::Server,
    )
    .verify(chain)?
    .leaf_issuer;
    check_stapled_ocsp_for_issuer(store, &crls, &issuer, leaf, ocsp_der, policy, now)
}

/// Bind the staple to the path selected with the caller's CRLs.
///
/// A response the issuer signed itself needs nothing more. One signed by a
/// delegated responder (RFC 6960 §4.2.2.2) rests on a CA-issued end-entity
/// certificate that never passed through the chain validator, so it is
/// held to what the path would have asked of it:
///
/// * the store's distrust list, by fingerprint and by public key;
/// * revocation, per RFC 6960 §4.2.2.2.1. A responder certificate carrying
///   `id-pkix-ocsp-nocheck` is exempt, as the CA asked. Otherwise it is
///   checked against `crls` exactly as the leaf it speaks for: no CRL
///   naming the issuer means none was asked for, a usable CRL decides, and
///   CRLs that name the issuer without one being usable leave its status
///   undetermined and the staple refused. A revoked or undetermined
///   responder makes the staple invalid, not the leaf revoked.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_stapled_ocsp_for_issuer(
    store: &RootCertStore,
    crls: &super::CrlStore,
    issuer: &super::verify::LeafIssuer,
    leaf: &Certificate,
    ocsp_der: &[u8],
    policy: &SignaturePolicy,
    now: Option<&Time>,
) -> Result<(), Error> {
    let invalid = |_| Error::OcspResponseInvalid;
    let resp = OcspResponse::from_der(ocsp_der.to_vec()).map_err(invalid)?;
    let verified = resp
        .check_for_cert_with_issuer_info(
            leaf,
            &issuer.identity.name_der,
            &issuer.identity.spki_der,
            &OcspCheckOptions::new(policy).with_time(now),
        )
        .map_err(|_| Error::OcspResponseInvalid)?;
    if let OcspSigner::Delegated(responder) = verified.signer {
        store
            .check_distrust(&responder)
            .map_err(|_| Error::OcspResponseInvalid)?;
        if !has_ocsp_nocheck(&responder).map_err(invalid)? {
            // Each client evaluates a single leaf staple. Continue from
            // the selected path's remaining allowance and CRL memo.
            check_revocation(
                &responder,
                &verified.issuer_key,
                issuer.identity.key_usage,
                crls,
                now,
                policy,
                &mut issuer.signatures.clone(),
            )
            .map_err(|_| Error::OcspResponseInvalid)?;
        }
    }
    match verified.status {
        OcspCertStatus::Good => Ok(()),
        OcspCertStatus::Revoked { .. } => Err(Error::CertificateRevoked),
        OcspCertStatus::Unknown => Err(Error::OcspResponseInvalid),
    }
}

/// Whether `cert` carries `id-pkix-ocsp-nocheck` (RFC 6960 §4.2.2.2.1),
/// whose value is NULL. Any other value is not the extension the CA
/// meant, so the responder stays subject to revocation checking.
fn has_ocsp_nocheck(cert: &Certificate) -> Result<bool, crate::x509::Error> {
    Ok(cert
        .extensions()?
        .iter()
        .any(|e| e.oid == crate::x509::oid::ID_PKIX_OCSP_NOCHECK && e.value == [0x05, 0x00]))
}

/// Decides the revocation status of `cert` from the CRLs in `crls` that
/// name its issuer (RFC 5280 §6.3).
///
/// The store decides whether coverage applies. Once requested, at
/// least one list must be current, numbered and signed under the issuer
/// key and policy. Any usable list can establish revocation.
pub(super) fn check_revocation(
    cert: &Certificate,
    issuer_key: &AnyPublicKey,
    issuer_key_usage: KeyUsage,
    crls: &CrlStore,
    now: Option<&Time>,
    policy: &SignaturePolicy,
    work: &mut super::search::SignatureWork,
) -> Result<(), PathError> {
    let cert_issuer = cert.issuer_der()?;
    let serial = cert.serial_number()?;
    let Coverage::Lists(candidates) = crls.coverage(cert_issuer, issuer_key_usage)? else {
        return Ok(());
    };
    let issuer_digest = crate::hash::sha256(&issuer_key.to_spki_der());
    let mut usable = false;
    use straumr_diagnostics::{CrlRejection, Event, report};
    for (id, crl) in candidates {
        // RFC 5280 §5.1.1.2: the CRL's `signatureAlgorithm` must be one we
        // accept under `policy` - the same whitelist that gates cert-chain
        // signatures.
        let Ok(crl_sig_alg) = crl.signature_algorithm() else {
            report!(Event::TlsCrlSkipped(CrlRejection::InvalidAlgorithm));
            continue;
        };
        if let Err(reason) = policy.check_chain_signature(issuer_key, &crl_sig_alg) {
            report!(Event::TlsCrlSkipped(reason.into()));
            continue;
        }
        if !matches!(crl.crl_number(), Ok(Some(_))) {
            report!(Event::TlsCrlSkipped(CrlRejection::MissingOrInvalidNumber));
            continue;
        }
        if let Some(n) = now {
            let this_update = crl
                .this_update()
                .map_err(|_| PathError::RevocationUndetermined)?;
            let next_update = crl
                .next_update()
                .map_err(|_| PathError::RevocationUndetermined)?;
            if !this_update.current_through(next_update.as_ref(), n) {
                report!(Event::TlsCrlSkipped(CrlRejection::OutsideValidity));
                continue;
            }
        }
        if !work.check_crl(id, crl, issuer_key, issuer_digest)? {
            report!(Event::TlsCrlSkipped(CrlRejection::InvalidSignature));
            continue;
        }
        usable = true;
        if crl
            .contains_serial(&serial)
            .map_err(|_| PathError::RevocationUndetermined)?
        {
            return Err(PathError::Revoked);
        }
    }
    if usable {
        Ok(())
    } else {
        Err(PathError::RevocationUndetermined)
    }
}

#[cfg(test)]
mod ocsp_tests {
    use super::*;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::pki::CrlStore;
    use crate::tls::pki::{
        search::{CheckTime, Verifier},
        test_support::{boxed, validity},
        verify::{ChainPurpose, IssuerIdentity},
    };
    use crate::x509::{
        AnyPublicKey, CertSigner, DistinguishedName, OcspResponseBuilder, extension,
    };
    use alloc::vec;

    fn now() -> Time {
        Time::utc(2026, 5, 1, 0, 0, 0)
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
        let root_key = boxed(&rsa_test_key_a());
        let bogus_key = boxed(&rsa_test_key_b());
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
            &AnyPublicKey::Rsa(bogus_key.public_key()),
            &validity(),
            7,
            &[
                extension::basic_constraints(false, None),
                extension::subject_alt_name(&[crate::x509::GeneralName::Dns(
                    "leaf.example".into(),
                )]),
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

    /// PKI-1: a leaf issued by a stored root is sent as `[leaf, bogus]` with
    /// a `good` staple signed by `bogus` and a `CertID` over `bogus`. The
    /// chain verifies (the leaf anchors directly; `bogus` is discarded), and
    /// the staple must be evaluated against the ROOT - under which `bogus`'s
    /// signature does not verify - not against `chain[1]`.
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
        let r = check_stapled_ocsp(&p.store, &chain, &p.leaf, &staple, &policy, Some(&now()));
        assert_eq!(r, Err(Error::OcspResponseInvalid));

        // Same forged issuer, but a `revoked` row from the real CA is what
        // the attacker is hiding: the genuine staple is still honoured when
        // presented.
        let staple = revoked_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        let r = check_stapled_ocsp(&p.store, &chain, &p.leaf, &staple, &policy, Some(&now()));
        assert_eq!(r, Err(Error::CertificateRevoked));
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
            check_stapled_ocsp(&p.store, &chain, &p.leaf, &staple, &policy, Some(&now())).unwrap();
        }
        // ...and a `revoked` root-signed staple is honoured on the
        // single-cert chain too.
        let staple = revoked_staple(&p.leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        let r = check_stapled_ocsp(
            &p.store,
            &[der(&p.leaf)],
            &p.leaf,
            &staple,
            &policy,
            Some(&now()),
        );
        assert_eq!(r, Err(Error::CertificateRevoked));
    }

    /// `[leaf, intermediate, ...]`: the in-chain intermediate is the issuer
    /// (unchanged behaviour). A staple over the root instead of the
    /// intermediate does not match the leaf and is rejected.
    #[test]
    fn staple_against_in_chain_intermediate() {
        let p = pki();
        let policy = SignaturePolicy::modern();
        let int_key = boxed(&rsa_test_key_b());
        let root_name = DistinguishedName::common_name("Stapling Root");
        let int_name = DistinguishedName::common_name("Stapling Intermediate");
        let intermediate = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&p.root_key),
            &root_name,
            &int_name,
            &AnyPublicKey::Rsa(int_key.public_key()),
            &validity(),
            2,
            &[extension::basic_constraints(true, None)],
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&int_key),
            &int_name,
            &DistinguishedName::common_name("leaf.example"),
            &AnyPublicKey::Rsa(int_key.public_key()),
            &validity(),
            9,
            &[
                extension::basic_constraints(false, None),
                extension::subject_alt_name(&[crate::x509::GeneralName::Dns(
                    "leaf.example".into(),
                )]),
            ],
        )
        .unwrap();
        let chain = vec![der(&leaf), der(&intermediate), der(&p.root)];
        let verified = Verifier::new(
            &p.store,
            &CrlStore::new(),
            CheckTime::At(&now()),
            &policy,
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
        assert_eq!(
            verified.leaf_issuer.identity,
            IssuerIdentity {
                name_der: intermediate.subject_der().unwrap().to_vec(),
                spki_der: intermediate.spki_der().unwrap().to_vec(),
                key_usage: crate::x509::KeyUsage::Absent,
            }
        );

        let staple = good_staple(&leaf, &intermediate, &CertSigner::Rsa(&int_key));
        check_stapled_ocsp(&p.store, &chain, &leaf, &staple, &policy, Some(&now())).unwrap();

        let staple = good_staple(&leaf, &p.root, &CertSigner::Rsa(&p.root_key));
        let r = check_stapled_ocsp(&p.store, &chain, &leaf, &staple, &policy, Some(&now()));
        assert_eq!(r, Err(Error::OcspResponseInvalid));
    }

    /// Regression: a delegated OCSP responder certificate never went through
    /// the store's distrust list, so a distrusted responder key could keep
    /// vouching for revoked leaves. It is now refused by fingerprint and by
    /// public key; a staple the issuer signed itself is unaffected by a
    /// distrusted certificate merely embedded in it.
    #[test]
    fn distrusted_delegated_responder_is_refused() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        let p = pki();
        let policy = SignaturePolicy::modern();
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ocsp-responder", b"n", &[]);
        let responder_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let responder = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&p.root_key),
            &DistinguishedName::common_name("Stapling Root"),
            &DistinguishedName::common_name("OCSP Responder"),
            &AnyPublicKey::Ecdsa(responder_key.public_key()),
            &validity(),
            11,
            &[
                extension::basic_constraints(false, None),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]),
            ],
        )
        .unwrap();
        let staple = |signer: &CertSigner<'_>| {
            OcspResponseBuilder::good(
                &p.leaf,
                &p.root,
                Time::utc(2026, 4, 1, 0, 0, 0),
                Some(Time::utc(2026, 6, 1, 0, 0, 0)),
            )
            .unwrap()
            .delegated_responder_cert(der(&responder))
            .sign(signer)
            .unwrap()
            .to_der()
            .to_vec()
        };
        let delegated = staple(&CertSigner::Ecdsa(&responder_key));
        let direct = staple(&CertSigner::Rsa(&p.root_key));
        let chain = vec![der(&p.leaf)];
        let run = |store: &RootCertStore, ocsp: &[u8]| {
            check_stapled_ocsp(store, &chain, &p.leaf, ocsp, &policy, Some(&now()))
        };
        run(&p.store, &delegated).unwrap();
        run(&p.store, &direct).unwrap();

        let mut by_cert = p.store.clone();
        by_cert.distrust_cert_sha256(crate::hash::sha256(responder.to_der()));
        assert_eq!(run(&by_cert, &delegated), Err(Error::OcspResponseInvalid));
        run(&by_cert, &direct).unwrap();

        let mut by_key = p.store.clone();
        by_key.distrust_spki_sha256(crate::hash::sha256(responder.spki_der().unwrap()));
        assert_eq!(run(&by_key, &delegated), Err(Error::OcspResponseInvalid));
        run(&by_key, &direct).unwrap();
    }

    #[test]
    fn responder_reuses_path_crls_but_cannot_restart_the_signature_budget() {
        use crate::x509::{CrlBuilder, limits::VERIFY_LIMITS};
        let p = pki();
        let policy = SignaturePolicy::modern();
        let root = CertSigner::Rsa(&p.root_key);
        let name = p.root.subject().unwrap();
        let responder = Certificate::issue_with_extensions(
            &root,
            &name,
            &DistinguishedName::common_name("OCSP Responder"),
            &AnyPublicKey::Rsa(p.bogus_key.public_key()),
            &validity(),
            21,
            &[
                extension::basic_constraints(false, None),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]),
            ],
        )
        .unwrap();
        let staple = OcspResponseBuilder::good(&p.leaf, &p.root, now(), None)
            .unwrap()
            .delegated_responder_cert(der(&responder))
            .sign(&CertSigner::Rsa(&p.bogus_key))
            .unwrap();

        // One leaf edge and all remaining slots spent on CRL entries.
        let clean = CrlBuilder::new(&name, now(), None).sign(&root).unwrap();
        let mut store = CrlStore::new();
        for _ in 1..VERIFY_LIMITS.signatures {
            store.add_der(clean.to_der().to_vec()).unwrap();
        }
        let verified = Verifier::new(
            &p.store,
            &store,
            CheckTime::At(&now()),
            &policy,
            ChainPurpose::Server,
        )
        .verify(&[der(&p.leaf)])
        .unwrap();
        let check = |crls| {
            check_stapled_ocsp_for_issuer(
                &p.store,
                crls,
                &verified.leaf_issuer,
                &p.leaf,
                staple.to_der(),
                &policy,
                Some(&now()),
            )
        };
        check(&store).unwrap();
        // A different, equally valid CRL in slot zero cannot reuse the
        // previous result or pay for another signature.
        let mut other = CrlStore::new();
        let different = CrlBuilder::new(&name, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .sign(&root)
            .unwrap();
        other.add_der(different.to_der().to_vec()).unwrap();
        assert_eq!(check(&other), Err(Error::OcspResponseInvalid));
    }

    /// RFC 6960 §4.2.2.2.1: a delegated responder without
    /// `id-pkix-ocsp-nocheck` is checked against the configured CRLs like
    /// the leaf it speaks for. Revoked or undetermined, its staple is
    /// invalid; with no CRL for the issuer, or with the nocheck marker, it
    /// stands. A staple the issuer signed itself never consults them.
    #[test]
    fn delegated_responder_revocation_follows_crls_unless_nocheck() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::{CrlBuilder, Extension};
        let p = pki();
        let policy = SignaturePolicy::modern();
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"ocsp-nocheck", b"n", &[]);
        let responder_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_name = DistinguishedName::common_name("Stapling Root");
        let responder = |serial: u64, nocheck: bool| {
            let mut exts = vec![
                extension::basic_constraints(false, None),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]),
            ];
            if nocheck {
                exts.push(Extension {
                    oid: crate::x509::oid::ID_PKIX_OCSP_NOCHECK.to_vec(),
                    critical: false,
                    value: vec![0x05, 0x00],
                });
            }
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
            let mut b = CrlBuilder::new(&root_name, Time::utc(2026, 1, 1, 0, 0, 0), Some(next));
            if !revoked.is_empty() {
                b.revoke(revoked, Time::utc(2026, 2, 1, 0, 0, 0), None);
            }
            let mut store = CrlStore::new();
            store
                .add_der(b.sign(signer).unwrap().to_der().to_vec())
                .unwrap();
            store
        };
        let root = CertSigner::Rsa(&p.root_key);
        let later = Time::utc(2027, 1, 1, 0, 0, 0);
        let revokes_21 = crl(&[21], &root, later.clone());
        let clean = crl(&[], &root, later.clone());
        let stale = crl(&[], &root, Time::utc(2026, 2, 1, 0, 0, 0));
        let forged = crl(&[], &CertSigner::Ecdsa(&responder_key), later);
        let issuer = leaf_issuer(&p.store, &[der(&p.leaf)], &policy).unwrap();
        let run = |crls: &CrlStore, ocsp: &[u8]| {
            check_stapled_ocsp_for_issuer(
                &p.store,
                crls,
                &issuer,
                &p.leaf,
                ocsp,
                &policy,
                Some(&now()),
            )
        };

        let checked = staple(Some(&responder(21, false)));
        run(&CrlStore::new(), &checked).unwrap();
        run(&clean, &checked).unwrap();
        for crls in [&revokes_21, &stale, &forged] {
            assert_eq!(run(crls, &checked), Err(Error::OcspResponseInvalid));
        }

        let exempt = staple(Some(&responder(21, true)));
        for crls in [&CrlStore::new(), &clean, &revokes_21, &stale, &forged] {
            run(crls, &exempt).unwrap();
        }

        let direct = staple(None);
        for crls in [&CrlStore::new(), &revokes_21, &stale, &forged] {
            run(crls, &direct).unwrap();
        }
    }

    /// The standalone resolver agrees with what the verifier recorded, for
    /// every chain shape, and the anchor identity is byte-exact with the
    /// root certificate's own Name / SPKI.
    #[test]
    fn leaf_issuer_matches_verifier() {
        let p = pki();
        let policy = SignaturePolicy::modern();
        let expected = IssuerIdentity {
            name_der: p.root.subject_der().unwrap().to_vec(),
            spki_der: p.root.spki_der().unwrap().to_vec(),
            key_usage: p.root.key_usage().unwrap(),
        };
        for chain in [
            vec![der(&p.leaf)],
            vec![der(&p.leaf), der(&p.root)],
            vec![der(&p.leaf), der(&p.bogus)],
        ] {
            let verified = Verifier::new(
                &p.store,
                &CrlStore::new(),
                CheckTime::At(&now()),
                &policy,
                ChainPurpose::Server,
            )
            .verify(&chain)
            .unwrap();
            assert_eq!(verified.leaf_issuer.identity, expected);
            assert_eq!(
                leaf_issuer(&p.store, &chain, &policy).unwrap().identity,
                expected
            );
        }
        // A leaf that is neither anchored nor signed by chain[1] has no
        // issuer.
        let empty = RootCertStore::new();
        for chain in [vec![der(&p.leaf), der(&p.bogus)], vec![der(&p.leaf)]] {
            assert_eq!(
                leaf_issuer(&empty, &chain, &policy).unwrap_err(),
                Error::UnknownIssuer
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::pki::test_support::*;
    use crate::tls::pki::{
        search::{CheckTime, Verifier},
        verify::ChainPurpose,
    };
    use crate::x509::oid;
    use crate::x509::{Certificate, DistinguishedName, Time};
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
            &leaf_key.public_key(),
            &validity(),
            42,
            false,
        )
        .unwrap();
        let leaf_ok = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("ok.example"),
            &leaf_key.public_key(),
            &validity(),
            43,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // Build a CRL that revokes serial 42.
        let signer_key = crate::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../testdata/rsa2048_test_a.pem"
        ))
        .unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        let mut b = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[42], Time::utc(2026, 1, 2, 0, 0, 0), None);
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
        assert!(matches!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf_revoked.to_der().to_vec()]),
            Err(Error::CertificateRevoked)
        ));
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
            &leaf_key.public_key(),
            &validity(),
            7,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        let signer_key = crate::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../testdata/rsa2048_test_a.pem"
        ))
        .unwrap();
        let signer = CertSigner::Rsa(&signer_key);
        // CRL window: 2024-01-01 .. 2024-12-31. We verify at `now =
        // 2026-01-01`, which is past nextUpdate ⇒ the CRL is treated as
        // not covering this point in time.
        let mut b = CrlBuilder::new(
            &ca_name,
            Time::utc(2024, 1, 1, 0, 0, 0),
            Some(Time::utc(2024, 12, 31, 0, 0, 0)),
        );
        b.revoke(&[7], Time::utc(2024, 6, 1, 0, 0, 0), None);
        let crl = b.sign(&signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec()])
            .err(),
            Some(Error::BadCertificate)
        );
        // Inside its window the same CRL revokes.
        assert_eq!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2024, 7, 1, 0, 0, 0)),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec()])
            .err(),
            Some(Error::CertificateRevoked)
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
            &other_key.public_key(),
            &validity(),
            55,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // CRL signed by the OTHER key, not the CA. is_revoked would say
        // true, but the signature won't verify under the CA.
        let bogus_signer_key = crate::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../testdata/rsa2048_test_b.pem"
        ))
        .unwrap();
        let bogus_signer = CertSigner::Rsa(&bogus_signer_key);
        let mut b = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[55], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&bogus_signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        assert_eq!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec()])
            .err(),
            Some(Error::BadCertificate)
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
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::tls::pki::CrlStore;
        use crate::x509::{
            CertSigner, CrlBuilder, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"crlsign-ku", b"n", &[]);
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
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            ],
        )
        .unwrap();

        // Intermediate CA: keyCertSign is set (so it may sign the leaf) but
        // cRLSign is deliberately omitted.
        let int_pub = crate::x509::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN),
            ],
        )
        .unwrap();

        let leaf_pub = crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            77,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // The intermediate signs a CRL that does not even list the leaf.
        // Because the intermediate lacks cRLSign, it is not a valid CRL
        // signer, and the empty list proves nothing either way.
        let b = CrlBuilder::new(&int_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        let crl = b.sign(&int_signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        assert_eq!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)
            .err(),
            Some(Error::BadCertificate)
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
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::tls::pki::CrlStore;
        use crate::x509::{
            CertSigner, CrlBuilder, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"crlsign-ok", b"n", &[]);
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
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            ],
        )
        .unwrap();

        let int_pub = crate::x509::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            ],
        )
        .unwrap();

        let leaf_pub = crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            77,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        let mut b = CrlBuilder::new(&int_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[77], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&int_signer).unwrap();
        let mut crls = CrlStore::new();
        crls.add_der(crl.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        assert!(matches!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::CertificateRevoked)
        ));
    }

    /// A revoking CRL after several bad signatures must still be checked.
    /// Exhaustion of the shared signature budget must fail the path.
    #[test]
    fn crl_verification_budget_is_bounded_but_not_tight() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::tls::pki::CrlStore;
        use crate::x509::{
            CertSigner, CrlBuilder, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"crl-budget", b"n", &[]);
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
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            ],
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &leaf_name,
            &crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            77,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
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
            let mut b = CrlBuilder::new(&root_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
            b.revoke(&[serial], Time::utc(2026, 1, 2, 0, 0, 0), None);
            b.sign(&junk_signer).unwrap().to_der().to_vec()
        };
        // The genuine one, revoking the leaf.
        let mut real = CrlBuilder::new(&root_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
        real.revoke(&[77], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let real = real.sign(&root_signer).unwrap().to_der().to_vec();

        // Filler up to one below the former per-issuer cap, genuine CRL last: still revoked.
        let mut crls = CrlStore::new();
        for i in 0..7 {
            crls.add_der(junk(u8::try_from(i).unwrap())).unwrap();
        }
        crls.add_der(real.clone()).unwrap();
        assert!(matches!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::CertificateRevoked)
        ));

        // Sanity: the genuine CRL alone revokes (the filler above is inert).
        let mut only_real = CrlStore::new();
        only_real.add_der(real).unwrap();
        assert!(matches!(
            Verifier::new(
                &store,
                &only_real,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::CertificateRevoked)
        ));

        // A pure flood holds no authentic CRL for the issuer, so the status
        // is undetermined; past the budget the work bound decides first.
        let mut flood = CrlStore::new();
        for i in 0..32 {
            flood.add_der(junk(u8::try_from(i).unwrap())).unwrap();
        }
        assert!(matches!(
            Verifier::new(
                &store,
                &flood,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::BadCertificate)
        ));
        for i in 32..64 {
            flood.add_der(junk(i)).unwrap();
        }
        assert!(matches!(
            Verifier::new(
                &store,
                &flood,
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::PathLimit)
        ));
    }

    /// H-4 - RFC 5280 §5.1.1.2: weak CRL signature algorithms must be
    /// gated by the same `SignaturePolicy` that gates the certificate
    /// path. A CRL signed with SHA-1-RSA under `SignaturePolicy::modern()`
    /// is not usable, so it neither revokes nor vouches. Under an explicit
    /// `permit("rsa-pkcs1-sha1")` opt-in, the same CRL is consulted and
    /// revokes the leaf.
    #[test]
    fn crl_signed_with_sha1_rejected_under_modern_policy() {
        use crate::der::{encode_bit_string, encode_sequence};
        use crate::hash::Sha1;
        use crate::tls::pki::CrlStore;
        use crate::x509::{CertificateRevocationList, algorithm_identifier};

        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("CRL SHA-1 Test CA");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("sha1crl.example"),
            &leaf_key.public_key(),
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
        let algid_sha1 = algorithm_identifier(oid::SHA1_WITH_RSA, true);
        // Revoked-certificates SEQUENCE: one entry { serial=99, revoked_at }.
        let serial = crate::der::encode_integer(&[99]);
        let revoked_at = Time::utc(2026, 1, 2, 0, 0, 0).to_der_choice();
        let entry = encode_sequence(&[serial, revoked_at].concat());
        // Build the TBS body manually so we can splice in a revoked entry
        // (the in-tree `CrlBuilder` always uses the signer's chosen algid,
        // which for `BoxedRsaPrivateKey` is SHA-256-RSA - we need SHA-1
        // here).
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&crate::der::encode_integer(&[1])); // version v2
        body.extend_from_slice(&algid_sha1);
        body.extend_from_slice(&ca_name.to_der());
        body.extend_from_slice(&Time::utc(2026, 1, 1, 0, 0, 0).to_der_choice());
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
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec()])
            .err(),
            Some(Error::BadCertificate)
        );

        // Sanity: under an explicit SHA-1 opt-in, the same CRL revokes the leaf.
        let with_sha1 = SignaturePolicy::modern().permit("rsa-pkcs1-sha1");
        assert!(matches!(
            Verifier::new(
                &store,
                &crls,
                CheckTime::At(&Time::utc(2026, 1, 1, 0, 0, 0)),
                &with_sha1,
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec()]),
            Err(Error::CertificateRevoked)
        ));
    }
}
