//! A store of trusted root certificates (trust anchors).

use super::error::{CertificateReason, StoreError};
use super::keys::IssuerKey;
use crate::tls::pki::profile::CaRole;
use crate::x509::cert::{CaConstraints, CertificateRef};
use crate::x509::{Certificate, KeyUsage, NameConstraints};
use crate::{CertSha256, SpkiSha256};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use straumr_crypto::keys::AnyPublicKey;

/// A trust anchor: a root certificate's subject name (raw DER), its public
/// key, and any `nameConstraints` the root declared. The name + key are the
/// minimum needed to terminate a chain. Chain building compares the subject
/// and issuer names byte for byte. The same text encoded as PrintableString
/// and UTF8String therefore gives different names. The anchor's `nameConstraints` (parsed once, at
/// [`RootCertStore::add_der`] time) are seeded into the RFC 5280 §6.1.4
/// constraint state so a deliberately constrained root (e.g. a corporate
/// root limited to `.corp.example`) governs every certificate in the
/// validated path, exactly as an in-chain CA's constraints would.
#[derive(Clone)]
pub(crate) struct TrustAnchor {
    pub(crate) subject_der: crate::x509::EncodedName<Vec<u8>>,
    /// The key, and its memo digest, taken once here rather than per use.
    pub(crate) key: IssuerKey,
    /// The anchor's `SubjectPublicKeyInfo` exactly as encoded in the root
    /// certificate (full TLV). Retained so a leaf that anchors *directly* on
    /// this root can be checked against an OCSP `CertID` - whose
    /// `issuerKeyHash` is computed over the on-the-wire `subjectPublicKey`
    /// BIT STRING (RFC 6960 §4.1.1), not over a re-encoding of `key`.
    pub(crate) spki_der: crate::x509::EncodedSpki<Vec<u8>>,
    /// SHA-256 of the root certificate's DER (its fingerprint), so a
    /// certificate-fingerprint distrust entry
    /// ([`RootCertStore::distrust_cert_sha256`]) applies to a root that is in
    /// the store: the root certificate itself is not part of the validated
    /// path and is otherwise never hashed.
    pub(crate) cert_sha256: CertSha256,
    /// Private, so that [`TrustAnchor::new`] is the only way to an anchor.
    authority: Authority,
    key_usage: KeyUsage,
    pub(super) constraints: CaConstraints,
    pub(super) policy_limits: super::policy::AnchorPolicyFlags,
    /// What whoever published the root allows it, which the certificate does not say.
    /// It holds beside the constraints of the certificate, not in their place: a
    /// name has to be within both.
    imposed: Option<NameConstraints>,
}

/// The digest used to look up a grant is computed before any key decoding.
pub(crate) struct RootInput<'a> {
    der: &'a [u8],
    digest: CertSha256,
}

/// The source of an anchor determines its grant from the certificate fingerprint.
pub(crate) struct Origin(fn(CertSha256) -> Option<NameConstraints>);
impl Origin {
    pub(crate) const MANUAL: Self = Self(|_| None);
    #[cfg(any(
        feature = "native-roots",
        feature = "system-trust",
        feature = "webpki-roots"
    ))]
    pub(crate) const BUNDLE: Self = Self(crate::roots::imposed_names);

    fn grant(self, digest: CertSha256) -> Option<NameConstraints> {
        (self.0)(digest)
    }
}

/// How adding one root changed trust.
#[derive(PartialEq, Eq, Debug)]
pub enum Admission {
    /// A new trust anchor was installed.
    Inserted,
    /// The store already granted this trust.
    AlreadyGranted,
    /// The manual grant lifted a bundle's additional name constraints.
    Relaxed,
}

impl<'a> RootInput<'a> {
    pub(crate) fn new(der: &'a [u8]) -> Self {
        Self {
            der,
            digest: CertSha256::of_der(der),
        }
    }
    #[cfg(feature = "system-trust")]
    pub(crate) fn digest(&self) -> CertSha256 {
        self.digest
    }

    pub(crate) fn anchor<T, E: From<StoreError>>(
        self,
        origin: Origin,
        inspect: impl FnOnce(&CertificateRef<'_>) -> Result<T, E>,
    ) -> Result<(TrustAnchor, T), E> {
        use crate::x509::cert::AdmissionError;
        let parsed = CertificateRef::anchor(self.der).map_err(|error| match error {
            AdmissionError::Forbidden(bit) => StoreError::ForbiddenKeyUsage(bit),
            error => StoreError::Certificate(error.x509()),
        })?;
        let value = inspect(&parsed)?;
        Ok((
            TrustAnchor::new(parsed, self.digest, origin.grant(self.digest))?,
            value,
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grant {
    Issue,
    SelfIssuedPin,
    ExternalPin,
}

#[derive(Clone, Copy)]
enum Authority {
    Issuer,
    IssuerAndPin,
    SelfIssuedPin,
    ExternalPin,
}

impl TrustAnchor {
    pub(crate) fn grant(&self, exact: bool) -> Option<Grant> {
        match (exact, self.authority) {
            (false, Authority::Issuer | Authority::IssuerAndPin) => Some(Grant::Issue),
            (true, Authority::IssuerAndPin | Authority::SelfIssuedPin) => {
                Some(Grant::SelfIssuedPin)
            }
            (true, Authority::ExternalPin) => Some(Grant::ExternalPin),
            _ => None,
        }
    }

    /// The one check of whether a certificate can be a trust anchor, whoever
    /// builds the paths that end at it. The anchors handed to a platform's verifier
    /// pass it too.
    ///
    /// An anchor may carry a smaller key than the default policy permits.
    /// Verification applies the active signature policy before using it.
    ///
    fn new(
        parsed: CertificateRef<'_>,
        cert_sha256: CertSha256,
        imposed: Option<NameConstraints>,
    ) -> Result<Self, StoreError> {
        let CertificateRef {
            fields: cert, key, ..
        } = parsed;
        CaRole::Anchor
            .check_critical_extensions(&cert)
            .map_err(StoreError::UnsupportedCritical)?;
        Ok(Self {
            subject_der: cert.subject_der().owned(),
            key: IssuerKey::new(key),
            spki_der: cert.spki_der().owned(),
            cert_sha256,
            authority: match (
                CaRole::Anchor.permits(cert.constraints.status, cert.usage),
                cert.self_issued(),
            ) {
                (true, true) => Authority::IssuerAndPin,
                (true, false) => Authority::Issuer,
                (false, true) => Authority::SelfIssuedPin,
                (false, false) => Authority::ExternalPin,
            },
            key_usage: cert.usage,
            constraints: cert.constraints,
            policy_limits: cert.policies.limits.into(),
            imposed,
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
        matches!(self.authority, Authority::Issuer | Authority::IssuerAndPin)
    }
}

/// A set of trusted root certificates against which peer chains are verified.
/// Adding the same certificate again succeeds and keeps one entry. Adding a
/// bundled root explicitly also grants trust without the bundle's extra name
/// constraints. The certificate's own constraints still apply.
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
    anchors: Arc<Anchors>,
    distrusted: Arc<Distrust>,
}

/// The anchors in the order in which they came, and where each is found.
#[derive(Clone, Default)]
struct Anchors {
    list: Vec<TrustAnchor>,
    /// Indices into `list` by subject `Name` DER, in insertion order.
    by_subject: BTreeMap<Vec<u8>, Vec<usize>>,
    /// Indices into `list` by the SHA-256 of the certificate, which is what makes two roots the
    /// same one here. A renewal can share both name and key.
    by_fingerprint: BTreeMap<CertSha256, usize>,
}

/// The distrust list of a [`RootCertStore`]: SHA-256 hashes of refused
/// `SubjectPublicKeyInfo`s and of refused whole certificates (DER).
#[derive(Clone, Default)]
struct Distrust {
    spki_sha256: BTreeSet<SpkiSha256>,
    cert_sha256: BTreeSet<CertSha256>,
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
    /// the certificate says, also if a bundle has it too. Lifting those limits
    /// returns [`Admission::Relaxed`].
    ///
    /// [`StoreError`] distinguishes invalid certificates, unsupported critical
    /// extensions and key usages that the kind of key rules out.
    pub fn add_der(&mut self, der: impl AsRef<[u8]>) -> Result<Admission, StoreError> {
        self.admit(der.as_ref(), Origin::MANUAL)
    }

    /// Adds a PEM root with the same trust and outcome as [`Self::add_der`].
    pub fn add_pem(&mut self, pem: &str) -> Result<Admission, StoreError> {
        let cert =
            crate::x509::CertificateInspection::from_pem(pem).map_err(StoreError::Certificate)?;
        self.add_der(cert.to_der())
    }

    /// Probe before parsing so that repeated roots never decode their keys twice.
    pub(crate) fn admit(&mut self, der: &[u8], origin: Origin) -> Result<Admission, StoreError> {
        let input = RootInput::new(der);
        if let Some(&index) = self.anchors.by_fingerprint.get(&input.digest) {
            return Ok(self.merge(index, origin.grant(input.digest).is_none()));
        }
        self.insert(input.anchor::<_, StoreError>(origin, |_| Ok(()))?.0);
        Ok(Admission::Inserted)
    }

    /// Grants combine by union. A limited grant cannot narrow existing authority.
    fn merge(&mut self, index: usize, unrestricted: bool) -> Admission {
        if unrestricted && self.anchors.list[index].imposed.is_some() {
            Arc::make_mut(&mut self.anchors).list[index].imposed = None;
            Admission::Relaxed
        } else {
            Admission::AlreadyGranted
        }
    }

    #[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
    pub(crate) fn add_anchor(&mut self, anchor: TrustAnchor) {
        if let Some(&index) = self.anchors.by_fingerprint.get(&anchor.cert_sha256) {
            self.merge(index, anchor.imposed.is_none());
        } else {
            self.insert(anchor);
        }
    }

    fn insert(&mut self, anchor: TrustAnchor) {
        let Anchors {
            list,
            by_subject,
            by_fingerprint,
        } = Arc::make_mut(&mut self.anchors);
        by_fingerprint.insert(anchor.cert_sha256, list.len());
        by_subject
            .entry(anchor.subject_der.borrow().as_bytes().to_vec())
            .or_default()
            .push(list.len());
        list.push(anchor);
    }

    /// Whether anybody here may issue certificates and is not distrusted. All
    /// others are trusted as themselves or not at all. It stops at the first one,
    /// so a bundle of roots costs no more than a small store.
    ///
    /// At ClientHello the path is unknown. Suppressing status_request for
    /// a mixed store would let adding one pin silence revocations on every
    /// ordinary CA path, including those unrelated to the pin.
    pub(crate) fn has_issuer(&self) -> bool {
        self.anchors.list.iter().any(|anchor| {
            anchor.issues()
                && !self.anchor_cert_distrusted(anchor)
                && self
                    .check_distrust_spki(anchor.spki_der.borrow(), &anchor.key)
                    .is_ok()
        })
    }

    /// The number of trust anchors held.
    pub fn len(&self) -> usize {
        self.anchors.list.len()
    }

    /// Whether the store has no trust anchors.
    pub fn is_empty(&self) -> bool {
        self.anchors.list.is_empty()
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
    pub fn distrust_cert_sha256(&mut self, cert_sha256: crate::CertSha256) {
        Arc::make_mut(&mut self.distrusted)
            .cert_sha256
            .insert(cert_sha256);
    }

    /// Whether the DER certificate `cert_der` is on this store's distrust
    /// list, by its own fingerprint or by its public key. Returns the
    /// decoding error for an unreadable certificate even on an empty list.
    pub fn is_distrusted(&self, cert_der: &[u8]) -> Result<bool, crate::x509::Error> {
        let cert = Certificate::decode_checked(cert_der)?;
        if self.distrusted.is_empty() {
            return Ok(false);
        }
        Ok(self
            .check_distrust(cert_der, cert.fields.spki_der(), &IssuerKey::new(cert.key))
            .is_err())
    }

    /// Refuses `cert` when its fingerprint or its public key is distrusted.
    /// Return the checked fingerprint for exact-anchor matching.
    pub(super) fn check_distrust(
        &self,
        der: &[u8],
        spki: crate::x509::SpkiRef<'_>,
        key: &IssuerKey,
    ) -> Result<CertSha256, CertificateReason> {
        self.check_distrust_spki(spki, key)?;
        let fp = CertSha256::of_der(der);
        if self.distrusted.cert_sha256.contains(&fp) {
            return Err(CertificateReason::Distrusted);
        }
        Ok(fp)
    }

    /// EC has exactly two accepted point forms. The memo digest covers
    /// the uncompressed one, even for a compressed key on the wire.
    pub(super) fn check_distrust_spki(
        &self,
        spki_der: crate::x509::SpkiRef<'_>,
        key: &IssuerKey,
    ) -> Result<(), CertificateReason> {
        let listed = &self.distrusted.spki_sha256;
        if listed.is_empty() {
            return Ok(());
        }
        let refused = match key.key() {
            AnyPublicKey::Ecdsa(ec) => {
                key.matches_pin(listed) || listed.contains(&SpkiSha256::compressed(ec))
            }
            // Listed as they were encoded, the restrictions of a PSS key included.
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::RsaPss(..)
            | AnyPublicKey::X25519(_)
            | AnyPublicKey::MlDsa(_) => listed.contains(&spki_der.fingerprint()),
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
        name_der: crate::x509::NameRef<'n>,
    ) -> impl Iterator<Item = &'a TrustAnchor> + use<'a, 'n> {
        self.anchors
            .by_subject
            .get(name_der.as_bytes())
            .into_iter()
            .flatten()
            .map(|&index| &self.anchors.list[index])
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
        use crate::tls::{CertificatePolicy, NameForm, ReferenceName};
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
        let now = Time::fixture();
        let issuing = || {
            alloc::vec![
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                key_usage(Ku::KEY_CERT_SIGN).unwrap()
            ]
        };
        let imposed = || {
            Origin(|_| {
                Some(NameConstraints {
                    permitted: NameSubtrees {
                        dns: alloc::vec![DnsSubtree::from(".tr")],
                        ..NameSubtrees::default()
                    },
                    ..NameConstraints::default()
                })
            })
        };
        // The root's own constraint permits what follows, or a part of it.
        for own in [None, Some("example.tr")] {
            let mut extensions = issuing();
            let own_names = own.map(|name| GeneralName::Dns(name.into()));
            extensions.extend(own_names.map(|name| {
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &crate::x509::Subtree::fixture_bases(&[name]),
                    excluded: &[],
                })
                .unwrap()
            }));
            let root =
                Certificate::fixture_self(&ca, &named("root"), &valid, 1, &extensions).unwrap();
            let between = Certificate::fixture(
                &ca,
                &named("root"),
                Ok(crate::x509::Profile::from_extensions(
                    &named("middle"),
                    &middle.public_key(),
                    &valid,
                    2,
                    &issuing(),
                )),
            )
            .unwrap();
            let verdict = |store: &RootCertStore, host: &str, direct: bool| {
                let (signer, issuer) = if direct {
                    (&ca, "root")
                } else {
                    (&middle, "middle")
                };
                let leaf = Certificate::fixture(
                    signer,
                    &named(issuer),
                    Ok(crate::x509::Profile::from_extensions(
                        &named("leaf"),
                        &leaf_key,
                        &valid,
                        3,
                        &[
                            basic_constraints(crate::x509::DeclaredRole::EndEntity),
                            key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                            subject_alt_name(&[GeneralName::Dns(host.into())]).unwrap(),
                        ],
                    )),
                )
                .unwrap();
                let mut chain = alloc::vec![leaf.to_der().to_vec()];
                if !direct {
                    chain.push(between.to_der().to_vec());
                }
                let name = ReferenceName::parse(host).unwrap();
                let policy = CertificatePolicy::new(store.clone());
                match policy.verify_server_chain(&chain, &name, &now) {
                    Ok(_) => true,
                    Err(refusal) => {
                        let expected = CertificateReason::NameConstraint(NameForm::Dns);
                        assert_eq!(refusal.reason(), &expected);
                        false
                    }
                }
            };
            let der = root.to_der();
            let mut limited = RootCertStore::new();
            assert_eq!(limited.admit(der, imposed()).unwrap(), Admission::Inserted);
            let before = limited.clone();
            // Once more with the limit changes nothing.
            assert_eq!(
                limited.admit(der, imposed()).unwrap(),
                Admission::AlreadyGranted
            );
            let mut last = limited.clone();
            assert_eq!(last.add_der(der).unwrap(), Admission::Relaxed);
            assert_eq!(last.add_der(der).unwrap(), Admission::AlreadyGranted);
            let mut pem = limited.clone();
            assert_eq!(pem.add_pem(&root.to_pem()).unwrap(), Admission::Relaxed);
            let mut first = RootCertStore::new();
            assert_eq!(first.add_der(der).unwrap(), Admission::Inserted);
            assert_eq!(
                first.admit(der, imposed()).unwrap(),
                Admission::AlreadyGranted
            );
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

    /// One that is there is known by its bytes and not read again, however it came, and a
    /// store that shares it stays as it is. One that is refused is refused each time.
    #[test]
    fn a_root_is_read_once() {
        use crate::x509::cert::STRICT_READS;
        use crate::x509::{CertSigner, DistinguishedName};
        let key = crate::test_util::p384_key(b"root");
        let root = |serial| {
            let name = DistinguishedName::common_name("root");
            let valid = crate::test_dates::validity();
            let signer = CertSigner::Ecdsa(&key);
            Certificate::fixture_self_hosts(
                &signer,
                &name,
                &valid,
                serial,
                crate::x509::DeclaredRole::Ca { path_len: None },
                &[],
            )
            .unwrap()
        };
        let reads = |work: &mut dyn FnMut()| {
            let before = STRICT_READS.get();
            work();
            STRICT_READS.get() - before
        };
        let (first, renewed) = (root(1), root(2));
        let mut store = RootCertStore::new();
        let add = |store: &mut RootCertStore, root: &Certificate| {
            store.add_der(root.to_der()).unwrap();
        };
        assert_eq!(reads(&mut || add(&mut store, &first)), 1);
        let shared = store.clone();
        assert_eq!(reads(&mut || add(&mut store, &first)), 0);
        let pem = first.to_pem();
        assert_eq!(
            reads(&mut || {
                assert_eq!(store.add_pem(&pem).unwrap(), Admission::AlreadyGranted);
            }),
            0
        );
        assert!(Arc::ptr_eq(&shared.anchors, &store.anchors));
        // The same name and key are another root.
        assert_eq!(reads(&mut || add(&mut store, &renewed)), 1);
        assert_eq!((shared.len(), store.len()), (1, 2));
        let subject = first.subject_der();
        assert_eq!(store.anchors_with_subject(subject).count(), 2);
        for snapshot in [&store, &shared] {
            let entries = &snapshot.anchors;
            let mut names = BTreeMap::<_, Vec<_>>::new();
            let mut fingerprints = BTreeMap::new();
            for (i, root) in entries.list.iter().enumerate() {
                names
                    .entry(root.subject_der.borrow().as_bytes().to_vec())
                    .or_default()
                    .push(i);
                assert!(fingerprints.insert(root.cert_sha256, i).is_none());
            }
            assert_eq!(entries.by_subject, names);
            assert_eq!(entries.by_fingerprint, fingerprints);
        }

        let mut damaged = first.to_der().to_vec();
        damaged.push(0);
        let refused = || store.clone().add_der(&damaged).unwrap_err();
        assert_eq!(refused(), refused());
    }

    #[test]
    fn malformed_certificate_cannot_answer_distrust() {
        let mut store = RootCertStore::new();
        for _ in 0..2 {
            for der in [&[0x30, 0][..], &[0x30, 1]] {
                assert_eq!(
                    store.is_distrusted(der).unwrap_err(),
                    Certificate::from_der((der).to_vec()).unwrap_err()
                );
            }
            store.distrust_cert_sha256(crate::CertSha256::of_der(&[1; 32]));
            store.distrust_spki_sha256("02".repeat(32).parse().unwrap());
        }
    }
}
