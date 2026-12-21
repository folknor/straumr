//! Stapled-OCSP validation against a *verified* chain (RFC 6066 §8 /
//! RFC 8446 §4.4.2.1 / RFC 6960).
//!
//! A stapled `OCSPResponse` speaks about the end-entity certificate and is
//! signed by (or delegated from) the certificate that *issued* it. The
//! chain verifier ([`super::verify`]) closes the path at the first
//! certificate anchored by the store and discards whatever the peer sent
//! above it, so the leaf's issuer is NOT simply `chain[1]`: when the leaf
//! anchors directly on a stored root, `chain[1]` - if present - is an
//! arbitrary peer-chosen certificate nobody validated. Evaluating the staple
//! against it would let a peer holding a revoked leaf append a self-signed
//! "issuer" and staple a self-signed `good` for it (and, less dramatically,
//! break stapling whenever `chain[1]` is a cross-certificate rather than the
//! anchor). [`check_stapled_ocsp`] resolves the issuer the way the verifier
//! does - the matched trust anchor, or the in-chain certificate that actually
//! signed the leaf - and evaluates the response against that.

use super::store::RootCertStore;
#[cfg(test)]
use super::verify::leaf_issuer;
use crate::signature_registry::SignaturePolicy;
use crate::tls::Error;
use crate::x509::{Certificate, OcspCertStatus, OcspCheckOptions, OcspResponse, OcspSigner, Time};
#[cfg(test)]
use alloc::vec::Vec;

/// Validates the stapled OCSP response `ocsp_der` for `leaf` (= `chain[0]`,
/// already parsed by the caller) against the leaf's actual issuer within
/// `chain` as anchored by `store`.
///
/// Callers MUST have verified `chain` against `store` first, including configured
/// CRLs. Repeat bounded path construction here to identify the issuer without
/// depending on the order of the certificates in the peer message.
///
/// Outcome mapping, unchanged from the previous inline checks in the TLS
/// clients: a `good` status returns `Ok(())`; `revoked` returns
/// [`Error::CertificateRevoked`]; `unknown`, a response that fails to parse,
/// whose signature does not verify under the issuer (or a properly delegated
/// responder), that carries no row for the leaf, or that is stale, or whose
/// delegated responder certificate is distrusted by `store`
/// ([`RootCertStore::distrust_spki_sha256`] /
/// [`RootCertStore::distrust_cert_sha256`]), all return
/// [`Error::OcspResponseInvalid`]. A chain whose leaf cannot be linked to an
/// issuer returns [`Error::BadCertificate`].
#[cfg(test)]
fn check_stapled_ocsp(
    store: &RootCertStore,
    chain: &[Vec<u8>],
    leaf: &Certificate,
    ocsp_der: &[u8],
    policy: &SignaturePolicy,
    now: Option<&Time>,
) -> Result<(), Error> {
    let issuer = super::verify::verify_chain_with_crls_verified(
        store,
        &super::CrlStore::new(),
        chain,
        now,
        policy,
    )?
    .leaf_issuer;
    check_stapled_ocsp_for_issuer(
        store,
        &super::CrlStore::new(),
        &issuer,
        leaf,
        ocsp_der,
        policy,
        now,
    )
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
        .map_err(invalid)?;
    if let OcspSigner::Delegated(responder) = verified.signer {
        store
            .check_distrust(&responder)
            .map_err(|_| Error::OcspResponseInvalid)?;
        if !has_ocsp_nocheck(&responder).map_err(invalid)? {
            // Each client evaluates a single leaf staple. Continue from
            // the selected path's remaining allowance and CRL memo.
            super::verify::check_revocation(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::pki::CrlStore;
    use crate::tls::pki::verify::{IssuerIdentity, verify_chain_with_crls_verified};
    use crate::x509::{
        AnyPublicKey, CertSigner, DistinguishedName, OcspResponseBuilder, Validity, extension,
    };
    use alloc::vec;

    fn validity() -> Validity {
        Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        )
    }

    fn boxed(k: &crate::rsa::RsaPrivateKey<32>) -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_pkcs1_der(&k.to_pkcs1_der()).unwrap()
    }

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
        verify_chain_with_crls_verified(&p.store, &CrlStore::new(), &chain, Some(&now()), &policy)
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
        let verified = verify_chain_with_crls_verified(
            &p.store,
            &CrlStore::new(),
            &chain,
            Some(&now()),
            &policy,
        )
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
        let verified = verify_chain_with_crls_verified(
            &p.store,
            &store,
            &[der(&p.leaf)],
            Some(&now()),
            &policy,
        )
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
            let verified = verify_chain_with_crls_verified(
                &p.store,
                &CrlStore::new(),
                &chain,
                Some(&now()),
                &policy,
            )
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
