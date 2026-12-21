//! A store of trusted root certificates (trust anchors).

use super::error::{PathError, StoreError};
use super::policy::PolicyLimits;
use crate::x509::{
    AnyPublicKey, CaStatus, Certificate, ExtendedKeyUsage, KeyUsage, NameConstraints, cert::CaRole,
};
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
    pub(crate) key: AnyPublicKey,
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
    pub(crate) key_usage: KeyUsage,
    pub(super) constraints: CaConstraints,
    pub(super) policy_limits: PolicyLimits,
}

#[derive(Clone)]
pub(super) struct CaConstraints {
    pub status: CaStatus,
    pub names: Option<NameConstraints>,
    pub eku: ExtendedKeyUsage,
}

impl CaConstraints {
    pub fn parse(cert: &Certificate) -> Result<Self, crate::x509::Error> {
        Ok(Self {
            status: cert.ca_status()?,
            names: cert.name_constraints()?,
            eku: cert.extended_key_usages()?,
        })
    }
}

impl TrustAnchor {
    pub(super) fn issues(&self) -> bool {
        self.constraints
            .status
            .permits(self.key_usage, CaRole::Anchor)
    }
}

/// A set of trusted root certificates against which peer chains are verified.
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
/// count (every connection built from a [`crate::tls::Config`] takes its own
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

/// Stable domain tags for the two kinds of ticket-bound distrust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DistrustEntry<'a> {
    Spki(&'a [u8; 32]),
    Cert(&'a [u8; 32]),
}

impl<'a> DistrustEntry<'a> {
    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::Spki(_) => 0,
            Self::Cert(_) => 1,
        }
    }

    pub(crate) fn digest(self) -> &'a [u8; 32] {
        match self {
            Self::Spki(hash) | Self::Cert(hash) => hash,
        }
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
    /// form is refused. Because an admin installing a constrained root does
    /// so deliberately, a root whose `nameConstraints` extension does not
    /// parse is rejected rather than added with its constraints silently
    /// ignored.
    ///
    /// [`StoreError`] distinguishes invalid certificates from unsupported critical extensions.
    pub fn add_der(&mut self, der: Vec<u8>) -> Result<(), StoreError> {
        let (cert, key) = Certificate::decode_checked(der).map_err(StoreError::Certificate)?;
        let subject_der = cert
            .subject_der()
            .map_err(StoreError::Certificate)?
            .to_vec();
        // An anchor may carry a smaller key than the default policy permits.
        // Verification applies the active signature policy before using it.
        CaRole::Anchor
            .check_critical_extensions(&cert)
            .map_err(|err| match err {
                crate::x509::CriticalError::Invalid(e) => StoreError::Certificate(e),
                crate::x509::CriticalError::Unsupported(oid) => {
                    StoreError::UnsupportedCritical(oid)
                }
            })?;
        let spki_der = cert.spki_der().map_err(StoreError::Certificate)?.to_vec();
        let cert_sha256 = cert.sha256_thumbprint();
        let constraints = CaConstraints::parse(&cert).map_err(StoreError::Certificate)?;
        let key_usage = cert.key_usage().map_err(StoreError::Certificate)?;
        let policy_limits = PolicyLimits::parse(&cert).map_err(StoreError::Certificate)?;
        Arc::make_mut(&mut self.by_subject)
            .entry(subject_der.clone())
            .or_default()
            .push(self.anchors.len());
        Arc::make_mut(&mut self.anchors).push(TrustAnchor {
            subject_der,
            key,
            spki_der,
            cert_sha256,
            constraints,
            key_usage,
            policy_limits,
        });
        Ok(())
    }

    /// Adds a trust anchor from a PEM-encoded root certificate.
    pub fn add_pem(&mut self, pem: &str) -> Result<(), StoreError> {
        let cert = Certificate::from_pem(pem).map_err(StoreError::Certificate)?;
        self.add_der(cert.to_der().to_vec())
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
    /// path, and refuses a trust anchor carrying that key.
    pub fn distrust_spki_sha256(&mut self, spki_sha256: [u8; 32]) {
        Arc::make_mut(&mut self.distrusted)
            .spki_sha256
            .insert(spki_sha256);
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
    pub fn distrust_cert_sha256(&mut self, cert_sha256: [u8; 32]) {
        Arc::make_mut(&mut self.distrusted)
            .cert_sha256
            .insert(cert_sha256);
    }

    /// Whether the DER certificate `cert_der` is on this store's distrust
    /// list, by its own fingerprint or by its public key. A certificate that
    /// does not parse is reported as not distrusted (verification refuses
    /// it anyway).
    pub fn is_distrusted(&self, cert_der: &[u8]) -> bool {
        if self.distrusted.is_empty() {
            return false;
        }
        match Certificate::from_der(cert_der.to_vec()) {
            Ok(cert) => self.check_distrust(&cert).is_err(),
            Err(_) => false,
        }
    }

    /// Refuses `cert` when its fingerprint or its public key is distrusted.
    /// Return the checked fingerprint for exact-anchor matching.
    pub(super) fn check_distrust(&self, cert: &Certificate) -> Result<[u8; 32], PathError> {
        let spki = cert.spki_der()?;
        self.check_distrust_spki(spki)?;
        let fp = cert.sha256_thumbprint();
        if self.distrusted.cert_sha256.contains(&fp) {
            return Err(PathError::Distrusted);
        }
        Ok(fp)
    }

    /// Refuses a public key (`SubjectPublicKeyInfo` DER) that is distrusted.
    pub(super) fn check_distrust_spki(&self, spki_der: &[u8]) -> Result<(), PathError> {
        if self.distrusted.spki_sha256.is_empty() {
            return Ok(());
        }
        if self
            .distrusted
            .spki_sha256
            .contains(&crate::hash::sha256(spki_der))
        {
            return Err(PathError::Distrusted);
        }
        Ok(())
    }

    /// Whether `anchor`'s own certificate is distrusted by fingerprint. Such
    /// an anchor terminates no path (its key is covered separately, by
    /// [`check_distrust_spki`](Self::check_distrust_spki)).
    pub(crate) fn anchor_cert_distrusted(&self, anchor: &TrustAnchor) -> bool {
        self.distrusted.cert_sha256.contains(&anchor.cert_sha256)
    }

    /// Public keys first, then certificates, each sorted by hash.
    pub(crate) fn distrust_identities(&self) -> impl Iterator<Item = DistrustEntry<'_>> {
        self.distrusted
            .spki_sha256
            .iter()
            .map(DistrustEntry::Spki)
            .chain(self.distrusted.cert_sha256.iter().map(DistrustEntry::Cert))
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

    /// Identity material for each trust anchor, in insertion order: the
    /// anchor's subject `Name` DER and its `SubjectPublicKeyInfo` DER.
    ///
    /// Used to derive a stable digest of "which roots does this store
    /// trust" - e.g. to bind a session ticket to the exact client-auth
    /// trust configuration of the listener that issued it, so a listener
    /// with different roots cannot resume it.
    pub(crate) fn anchor_identities(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.anchors
            .iter()
            .map(|a| (a.subject_der.as_slice(), a.spki_der.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_distrust_encoding_is_stable_and_domain_separated() {
        let mut store = RootCertStore::new();
        store.distrust_cert_sha256([1; 32]);
        store.distrust_spki_sha256([2; 32]);
        store.distrust_spki_sha256([1; 32]);
        store.distrust_cert_sha256([1; 32]);
        let entries: Vec<_> = store
            .distrust_identities()
            .map(|entry| (entry.tag(), *entry.digest()))
            .collect();
        assert_eq!(entries, [(0, [1; 32]), (0, [2; 32]), (1, [1; 32])]);
    }
}
