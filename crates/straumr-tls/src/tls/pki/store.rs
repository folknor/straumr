//! A store of trusted root certificates (trust anchors).

use super::error::{CertificateReason, StoreError};
use super::search::IssuerKey;
use crate::x509::cert::{CaConstraints, ParsedCert, PolicyLimits};
use crate::x509::{Certificate, KeyUsage, NameConstraints, cert::CaRole};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

/// A trust anchor: a root certificate's subject name (raw DER), its public
/// key, and any `nameConstraints` the root declared. The name + key are the
/// minimum needed to terminate a chain. We store the raw DER of the subject
/// `Name` so chain-building uses RFC 5280 §7.1 byte-exact equality, immune
/// to encoding differences (PrintableString vs UTF8String, extra attributes,
/// multi-valued RDNs). The anchor's `nameConstraints` (parsed once, at
/// [`RootCertStore::add_der`] time) are seeded into the RFC 5280 §6.1.4
/// constraint state so a deliberately constrained root (e.g. a corporate
/// root limited to `.corp.example`) governs every certificate in the
/// validated path, exactly as an in-chain CA's constraints would.
#[derive(Clone)]
pub(crate) struct TrustAnchor {
    pub(crate) subject_der: Vec<u8>,
    /// The key, and its memo digest, taken once here rather than per use.
    pub(crate) key: IssuerKey,
    /// The anchor's `SubjectPublicKeyInfo` exactly as encoded in the root
    /// certificate (full TLV). Retained so a leaf that anchors *directly* on
    /// this root can be checked against an OCSP `CertID` - whose
    /// `issuerKeyHash` is computed over the on-the-wire `subjectPublicKey`
    /// BIT STRING (RFC 6960 §4.1.1), not over a re-encoding of `key`.
    pub(crate) spki_der: Vec<u8>,
    /// SHA-256 of the root certificate's DER (its fingerprint), so a
    /// certificate-fingerprint distrust entry
    /// ([`RootCertStore::distrust_cert_sha256`]) applies to a root that is in
    /// the store: the root certificate itself is not part of the validated
    /// path and is otherwise never hashed.
    pub(crate) cert_sha256: [u8; 32],
    /// Private, so that [`TrustAnchor::new`] is the only way to an anchor.
    key_usage: KeyUsage,
    pub(super) constraints: CaConstraints,
    pub(super) policy_limits: PolicyLimits,
    /// What whoever published the root allows it, which the certificate does not say.
    /// It holds beside the constraints of the certificate, not in their place: a
    /// name has to be within both.
    imposed: Option<NameConstraints>,
}

impl TrustAnchor {
    /// The one check of whether a certificate can be a trust anchor, whoever
    /// builds the paths that end at it. The anchors handed to a platform's verifier
    /// pass it too.
    ///
    /// An anchor may carry a smaller key than the default policy permits.
    /// Verification applies the active signature policy before using it.
    pub(crate) fn new(parsed: ParsedCert<'_>) -> Result<Self, StoreError> {
        let ParsedCert { fields: cert, key } = parsed;
        if let Some(bit) = cert.usage.forbidden_for(&key) {
            return Err(StoreError::ForbiddenKeyUsage(bit));
        }
        CaRole::Anchor
            .check_critical_extensions(&cert)
            .map_err(StoreError::UnsupportedCritical)?;
        Ok(Self {
            subject_der: cert.subject.to_vec(),
            key: IssuerKey::new(key),
            spki_der: cert.spki.to_vec(),
            cert_sha256: straumr_crypto::hash::sha256(cert.der),
            key_usage: cert.usage,
            constraints: cert.constraints,
            policy_limits: cert.policies.limits,
            imposed: None,
        })
    }

    pub(super) fn usage(&self) -> KeyUsage {
        self.key_usage
    }

    /// The name constraints for everything below it, each to be met by itself.
    pub(crate) fn names(&self) -> impl Iterator<Item = &NameConstraints> {
        self.constraints.names.iter().chain(&self.imposed)
    }

    /// Whether it may issue certificates. If not, it is trusted as itself alone. If so, it is
    /// trusted as itself too where it is self-issued.
    pub(crate) fn issues(&self) -> bool {
        self.constraints
            .status
            .permits(self.key_usage, CaRole::Anchor)
    }
}

/// A set of trusted root certificates against which peer chains are verified.
/// Adding the same certificate again succeeds and leaves the set unchanged.
///
/// Roots that declare a `nameConstraints` extension keep it: the constraints
/// are enforced over every chain that anchors at that root (RFC 5280 §6.1.4),
/// the same way constraints declared by in-chain intermediate CAs are. See
/// [`RootCertStore::add_der`] for the handling of constraint forms the
/// validator cannot evaluate.
///
/// A store can also carry a *distrust list*: public keys and certificates
/// that must never be accepted, wherever they appear in a chain (a
/// compromised intermediate, a disabled root reached through a cross-sign).
/// See [`RootCertStore::distrust_spki_sha256`].
///
/// Cloning a store is cheap: the anchors are shared behind a reference
/// count (every connection built from a [`crate::tls::ClientConfig`] takes its own
/// copy of the store, and a full embedded root bundle is hundreds of parsed
/// keys and names), and are copied only when a shared store is added to.
///
/// Lookups are indexed (anchors by subject, distrust entries by hash), so a
/// large store costs a handshake nothing per entry. The store is not capped:
/// everything in it comes from the application, never from a peer, and how
/// much it trusts is its own choice.
#[derive(Clone, Default)]
pub struct RootCertStore {
    anchors: Arc<Vec<TrustAnchor>>,
    /// Indices into `anchors` by subject `Name` DER, in insertion order.
    by_subject: Arc<BTreeMap<Vec<u8>, Vec<usize>>>,
    distrusted: Arc<Distrust>,
}

/// The distrust list of a [`RootCertStore`]: SHA-256 hashes of refused
/// `SubjectPublicKeyInfo`s and of refused whole certificates (DER).
#[derive(Clone, Default)]
struct Distrust {
    spki_sha256: BTreeSet<[u8; 32]>,
    cert_sha256: BTreeSet<[u8; 32]>,
}

impl Distrust {
    fn is_empty(&self) -> bool {
        self.spki_sha256.is_empty() && self.cert_sha256.is_empty()
    }
}

impl RootCertStore {
    /// An empty store.
    pub fn new() -> Self {
        RootCertStore::default()
    }

    /// Adds a trust anchor from a DER-encoded root certificate, recording its
    /// subject name, public key, and issuing constraints. Path length,
    /// EKU and name constraints apply to the path below the anchor.
    /// Per RFC 5937 §2, each field of `policyConstraints` and the
    /// `inhibitAnyPolicy` extension take effect immediately when present,
    /// independently of criticality and the encoded skip count.
    ///
    /// What the certificate is trusted for depends on whether it may issue others. A v3
    /// certificate may if it is a CA and its key usage, if there is one, has `keyCertSign`. One of
    /// version 1 or 2, which cannot say, may too.
    ///
    /// - If it may not, it is a pin: it is trusted as itself, for a peer that presents exactly
    ///   this certificate, and for nothing it signed.
    /// - If it may and is self-issued (its subject is its issuer), it is an issuer and a pin.
    /// - If it may and has another issuer, as intermediates commonly have, it is an issuer only. It gives
    ///   no trust to a peer that presents it as its own certificate.
    ///
    /// A `nameConstraints` extension on the root is retained and enforced
    /// over every chain that anchors at it (RFC 5280 §6.1.4), exactly as an
    /// in-chain CA's constraints would be - every subtree form the
    /// validator evaluates (dNSName, iPAddress, rfc822Name, URI,
    /// directoryName) and, for the forms it cannot (otherName, x400Address,
    /// ediPartyName, registeredID), the same fail-closed rule as for an
    /// in-chain CA: a subordinate certificate presenting a name of such a
    /// form is refused. A subtree of a form it does evaluate that is no domain,
    /// host or mailbox (`*.example.com`, `@example.com`) permits no name of that
    /// form, or excludes them all. Because an admin installing a constrained root does
    /// so deliberately, a root whose `nameConstraints` extension does not
    /// parse is rejected rather than added with its constraints silently
    /// ignored.
    ///
    /// Mozilla trusts a few roots only for some names, without a word of it in the
    /// certificate. What is loaded from a bundle keeps to that. A root added here is trusted as
    /// the certificate says, also if a bundle has it too.
    ///
    /// [`StoreError`] distinguishes invalid certificates, unsupported critical
    /// extensions and key usages that the kind of key rules out.
    pub fn add_der(&mut self, der: Vec<u8>) -> Result<(), StoreError> {
        let cert = Certificate::from_der(der).map_err(StoreError::Certificate)?;
        self.add_certificate(&cert)
    }

    /// Adds a trust anchor from a PEM-encoded root certificate.
    pub fn add_pem(&mut self, pem: &str) -> Result<(), StoreError> {
        let cert = Certificate::from_pem(pem).map_err(StoreError::Certificate)?;
        self.add_certificate(&cert)
    }

    fn add_certificate(&mut self, cert: &Certificate) -> Result<(), StoreError> {
        let parsed = Certificate::decode_checked(cert.to_der()).map_err(StoreError::Certificate)?;
        self.add_anchor(TrustAnchor::new(parsed)?);
        Ok(())
    }

    pub(crate) fn add_anchor(&mut self, anchor: TrustAnchor) {
        // Bundled, installed and caller-supplied roots can overlap. A renewal
        // can share both name and key, so compare the whole certificate.
        let mut same_name = self
            .by_subject
            .get(&anchor.subject_der)
            .into_iter()
            .flatten();
        if let Some(&known) =
            same_name.find(|&&i| self.anchors[i].cert_sha256 == anchor.cert_sha256)
        {
            // The store trusts what any source grants. So a root that is also there
            // without a limit has none, in whichever order the two came.
            if anchor.imposed.is_none() && self.anchors[known].imposed.is_some() {
                Arc::make_mut(&mut self.anchors)[known].imposed = None;
            }
            return;
        }
        Arc::make_mut(&mut self.by_subject)
            .entry(anchor.subject_der.clone())
            .or_default()
            .push(self.anchors.len());
        Arc::make_mut(&mut self.anchors).push(anchor);
    }

    /// Whether anybody here may issue certificates and is not distrusted. All
    /// others are trusted as themselves or not at all. It stops at the first one,
    /// so a bundle of roots costs no more than a small store.
    pub(crate) fn has_issuer(&self) -> bool {
        self.anchors.iter().any(|anchor| {
            anchor.issues()
                && !self.anchor_cert_distrusted(anchor)
                && self
                    .check_distrust_spki(&anchor.spki_der, &anchor.key)
                    .is_ok()
        })
    }

    /// The number of trust anchors held.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Whether the store has no trust anchors.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Distrusts every certificate whose `SubjectPublicKeyInfo` (DER) has
    /// this SHA-256 hash - the same value as an HPKP / `openssl x509
    /// -pubkey | openssl pkey -pubin -outform der | sha256sum` pin. Chain
    /// verification refuses such a certificate anywhere in the validated
    /// path, and refuses a trust anchor carrying that key. For EC keys,
    /// either the compressed or the uncompressed point encoding of the
    /// same key matches an entry made with either encoding. Other key
    /// types match the exact SPKI bytes, including algorithm restrictions.
    pub fn distrust_spki_sha256(&mut self, spki_sha256: crate::SpkiSha256) {
        Arc::make_mut(&mut self.distrusted)
            .spki_sha256
            .insert(spki_sha256.0);
    }

    /// Distrusts the one certificate whose DER encoding has this SHA-256
    /// hash (its usual fingerprint). Chain verification refuses it anywhere
    /// in the validated path, and stops using it as a trust anchor when it
    /// is a root in this store (whether it was added before or after this
    /// call): a chain that leads only to that root fails, while one that
    /// also reaches another, still-trusted anchor - a re-issued root with
    /// the same key, a cross-sign - keeps verifying through that one. Prefer
    /// [`distrust_spki_sha256`](Self::distrust_spki_sha256) when the key
    /// itself is compromised: it also catches re-issued certificates.
    pub fn distrust_cert_sha256(&mut self, cert_sha256: crate::CertSha256) {
        Arc::make_mut(&mut self.distrusted)
            .cert_sha256
            .insert(cert_sha256.0);
    }

    /// Whether the DER certificate `cert_der` is on this store's distrust
    /// list, by its own fingerprint or by its public key. A certificate that
    /// does not parse is reported as not distrusted (verification refuses
    /// it anyway).
    pub fn is_distrusted(&self, cert_der: &[u8]) -> bool {
        if self.distrusted.is_empty() {
            return false;
        }
        Certificate::decode_checked(cert_der).is_ok_and(|cert| {
            self.check_distrust(cert_der, cert.fields.spki, &IssuerKey::new(cert.key))
                .is_err()
        })
    }

    /// Refuses `cert` when its fingerprint or its public key is distrusted.
    /// Return the checked fingerprint for exact-anchor matching.
    pub(super) fn check_distrust(
        &self,
        der: &[u8],
        spki: &[u8],
        key: &IssuerKey,
    ) -> Result<[u8; 32], CertificateReason> {
        self.check_distrust_spki(spki, key)?;
        let fp = straumr_crypto::hash::sha256(der);
        if self.distrusted.cert_sha256.contains(&fp) {
            return Err(CertificateReason::Distrusted);
        }
        Ok(fp)
    }

    /// EC has exactly two accepted point forms. The memo digest covers
    /// the uncompressed one, even for a compressed key on the wire.
    pub(super) fn check_distrust_spki(
        &self,
        spki_der: &[u8],
        key: &IssuerKey,
    ) -> Result<(), CertificateReason> {
        let listed = &self.distrusted.spki_sha256;
        if listed.is_empty() {
            return Ok(());
        }
        let refused = match key.key() {
            AnyPublicKey::Ecdsa(ec) => {
                listed.contains(&key.digest())
                    || listed.contains(&straumr_crypto::hash::sha256(&ec.compressed_spki_der()))
            }
            // Listed as they were encoded, the restrictions of a PSS key included.
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::RsaPss(..)
            | AnyPublicKey::X25519(_)
            | AnyPublicKey::MlDsa(_) => listed.contains(&straumr_crypto::hash::sha256(spki_der)),
        };
        if refused {
            return Err(CertificateReason::Distrusted);
        }
        Ok(())
    }

    /// Whether `anchor`'s own certificate is distrusted by fingerprint. Such
    /// an anchor terminates no path (its key is covered separately, by
    /// [`check_distrust_spki`](Self::check_distrust_spki)).
    pub(crate) fn anchor_cert_distrusted(&self, anchor: &TrustAnchor) -> bool {
        self.distrusted.cert_sha256.contains(&anchor.cert_sha256)
    }

    /// Iterates over every trust anchor whose subject `Name` DER matches
    /// `name_der`. Multiple anchors may share a name (cross-signed renewal
    /// scenarios), so callers should try them all rather than stopping at
    /// the first hit.
    pub(crate) fn anchors_with_subject<'a, 'n>(
        &'a self,
        name_der: &'n [u8],
    ) -> impl Iterator<Item = &'a TrustAnchor> + use<'a, 'n> {
        self.by_subject
            .get(name_der)
            .into_iter()
            .flatten()
            .filter_map(|&index| self.anchors.get(index))
    }
}

#[cfg(any(
    feature = "webpki-roots",
    feature = "native-roots",
    feature = "system-trust",
    test
))]
impl RootCertStore {
    /// Adds a root out of a bundle that somebody else put together. `imposed` says by the
    /// SHA-256 fingerprint which names it is good for, beyond what it says itself.
    pub(crate) fn add_imported(
        &mut self,
        der: &[u8],
        imposed: impl FnOnce(&[u8; 32]) -> Option<NameConstraints>,
    ) -> Result<(), StoreError> {
        let parsed = Certificate::decode_checked(der).map_err(StoreError::Certificate)?;
        let mut anchor = TrustAnchor::new(parsed)?;
        anchor.imposed = imposed(&anchor.cert_sha256);
        self.add_anchor(anchor);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit from outside of the certificate binds all below the root and holds beside
    /// the certificate's own. A root that is granted without it as well is free of it,
    /// in either order, and copies of the store made before keep it.
    #[test]
    fn an_imposed_constraint_holds_until_the_root_is_granted_without() {
        use crate::tls::{CertificatePolicy, Error, NameForm, ReferenceName};
        use crate::x509::KeyUsageBits as Ku;
        use crate::x509::{
            CertSigner, DistinguishedName, DnsSubtree, GeneralName, NameSubtrees, Time,
            extension::{basic_constraints, key_usage, name_constraints, subject_alt_name},
        };
        let key = |seed| crate::test_util::p384_key(seed);
        let (ca, middle, leaf) = (key(b"ca"), key(b"middle"), key(b"leaf"));
        let (ca, middle) = (CertSigner::Ecdsa(&ca), CertSigner::Ecdsa(&middle));
        let leaf_key = CertSigner::Ecdsa(&leaf).public_key();
        let named = DistinguishedName::common_name;
        let valid = crate::test_dates::validity();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let issuing = || {
            alloc::vec![
                basic_constraints(true, None).unwrap(),
                key_usage(Ku::KEY_CERT_SIGN).unwrap()
            ]
        };
        let imposed = |_: &[u8; 32]| {
            Some(NameConstraints {
                permitted: NameSubtrees {
                    dns: alloc::vec![DnsSubtree::from(".tr")],
                    ..NameSubtrees::default()
                },
                ..NameConstraints::default()
            })
        };
        // The root's own constraint permits what follows, or a part of it.
        for own in [None, Some("example.tr")] {
            let mut extensions = issuing();
            let own_names = own.map(|name| GeneralName::Dns(name.into()));
            extensions.extend(own_names.map(|name| name_constraints(&[name], &[]).unwrap()));
            let root = Certificate::self_signed_with_extensions(
                &ca,
                &named("root"),
                &valid,
                1,
                &extensions,
            )
            .unwrap();
            let between = Certificate::issue_with_extensions(
                &ca,
                &named("root"),
                &named("middle"),
                &middle.public_key(),
                &valid,
                2,
                &issuing(),
            )
            .unwrap();
            let verdict = |store: &RootCertStore, host: &str, direct: bool| {
                let (signer, issuer) = if direct {
                    (&ca, "root")
                } else {
                    (&middle, "middle")
                };
                let leaf = Certificate::issue_with_extensions(
                    signer,
                    &named(issuer),
                    &named("leaf"),
                    &leaf_key,
                    &valid,
                    3,
                    &[
                        basic_constraints(false, None).unwrap(),
                        key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                        subject_alt_name(&[GeneralName::Dns(host.into())]).unwrap(),
                    ],
                )
                .unwrap();
                let mut chain = alloc::vec![leaf.to_der().to_vec()];
                if !direct {
                    chain.push(between.to_der().to_vec());
                }
                let name = ReferenceName::parse(host).unwrap();
                let policy = CertificatePolicy::new(store.clone());
                match policy.verify_server_chain(&chain, &name, &now) {
                    Ok(()) => true,
                    Err(Error::Certificate(refusal)) => {
                        let expected = CertificateReason::NameConstraint(NameForm::Dns);
                        assert_eq!(refusal.reason(), &expected);
                        false
                    }
                    Err(other) => panic!("{other:?}"),
                }
            };
            let der = root.to_der();
            let mut limited = RootCertStore::new();
            limited.add_imported(der, imposed).unwrap();
            let before = limited.clone();
            // Once more with the limit changes nothing.
            limited.add_imported(der, imposed).unwrap();
            let mut last = limited.clone();
            last.add_der(der.to_vec()).unwrap();
            let mut first = RootCertStore::new();
            first.add_der(der.to_vec()).unwrap();
            first.add_imported(der, imposed).unwrap();
            for (store, is_limited) in [
                (&limited, true),
                (&before, true),
                (&last, false),
                (&first, false),
            ] {
                assert_eq!(store.len(), 1);
                for direct in [true, false] {
                    for host in ["a.example.tr", "other.tr", "example.com", "a.tr.example"] {
                        let within = own.is_none_or(|own| host.ends_with(own));
                        let within = within && (!is_limited || host.ends_with(".tr"));
                        assert_eq!(verdict(store, host, direct), within, "{own:?} {host}");
                    }
                }
            }
        }
    }

    #[test]
    fn malformed_certificate_never_matches_distrust() {
        let mut store = RootCertStore::new();
        for _ in 0..2 {
            for der in [&[0x30, 0][..], &[0x30, 1]] {
                assert!(!store.is_distrusted(der));
            }
            store.distrust_cert_sha256(crate::CertSha256([1; 32]));
            store.distrust_spki_sha256(crate::SpkiSha256([2; 32]));
        }
    }
}
