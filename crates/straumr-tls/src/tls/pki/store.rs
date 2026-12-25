//! A store of trusted root certificates (trust anchors).

use super::error::{CertificateReason, StoreError};
use super::search::IssuerKey;
use crate::x509::cert::{CaConstraints, ParsedCert, PolicyLimits};
use crate::x509::{AnyPublicKey, Certificate, KeyUsage, cert::CaRole};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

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
        if let Some(bit) = key.forbidden_usage(cert.usage) {
            return Err(StoreError::ForbiddenKeyUsage(bit));
        }
        CaRole::Anchor
            .check_critical_extensions(&cert)
            .map_err(StoreError::UnsupportedCritical)?;
        Ok(Self {
            subject_der: cert.subject.to_vec(),
            key: IssuerKey::new(key),
            spki_der: cert.spki.to_vec(),
            cert_sha256: crate::hash::sha256(cert.der),
            key_usage: cert.usage,
            constraints: cert.constraints,
            policy_limits: cert.policies.limits,
        })
    }

    pub(super) fn usage(&self) -> KeyUsage {
        self.key_usage
    }

    /// Whether it may issue certificates. If not, it is trusted as itself alone.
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
        if self
            .anchors_with_subject(&anchor.subject_der)
            .any(|known| known.cert_sha256 == anchor.cert_sha256)
        {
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
        let fp = crate::hash::sha256(der);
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
                    || listed.contains(&crate::hash::sha256(&ec.compressed_spki_der()))
            }
            _ => listed.contains(&crate::hash::sha256(spki_der)),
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

    /// Whether the store refuses anything, which it can do without trusting
    /// anything.
    pub(crate) fn distrusts_any(&self) -> bool {
        !self.distrusted.is_empty()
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

#[cfg(test)]
mod tests {
    use super::*;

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
