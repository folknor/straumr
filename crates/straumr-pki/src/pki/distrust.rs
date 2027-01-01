//! What must never be accepted, whatever the roots say.

use super::error::CertificateReason;
use super::keys::IssuerKey;
use super::store::TrustAnchor;
use crate::x509::Certificate;
use crate::{CertSha256, SpkiSha256};
use alloc::collections::BTreeSet;
use alloc::sync::Arc;

use straumr_crypto::keys::{AnyPublicKey, PssRestriction};

/// A distrust pin may name all uses of a key. A signature memo must
/// always distinguish keys with different signing restrictions.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Pin([u8; 32]);

impl Pin {
    fn encoded(key: &AnyPublicKey) -> Self {
        Self(straumr_crypto::hash::sha256(&key.to_spki_der()))
    }

    fn material(key: &AnyPublicKey) -> Self {
        match key {
            AnyPublicKey::RsaPss(rsa, _) => Self::encoded(&AnyPublicKey::Rsa(rsa.clone())),
            _ => Self::encoded(key),
        }
    }
}

impl From<SpkiSha256> for Pin {
    fn from(hash: SpkiSha256) -> Self {
        Self(*hash.as_bytes())
    }
}

/// Public keys and certificates that must never be accepted, wherever they appear in a chain, such
/// as a compromised intermediate or a disabled root that is reached through a cross-sign.
///
/// It is the application's own and no part of a [`RootCertStore`](super::RootCertStore), so roots
/// that are loaded again take nothing from it. Give it to
/// [`CertificatePolicy::with_distrust`](super::CertificatePolicy::with_distrust), or to `distrust`
/// of the `RootTrust` or `ClientAuth` of a TLS configuration. Each of them needs it.
///
/// Cloning a list is cheap: the entries are shared behind a reference count, and are copied only
/// when a shared list is added to. It is not capped, since every entry comes from the application
/// and never from a peer.
#[derive(Clone, Default)]
pub struct DistrustList(Arc<Entries>);

#[derive(Clone, Default)]
struct Entries {
    spki_sha256: BTreeSet<Pin>,
    cert_sha256: BTreeSet<CertSha256>,
}

impl DistrustList {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether nothing is on the list.
    pub fn is_empty(&self) -> bool {
        self.0.spki_sha256.is_empty() && self.0.cert_sha256.is_empty()
    }

    /// Distrusts every certificate whose `SubjectPublicKeyInfo` (DER) has
    /// this SHA-256 hash - the same value as an HPKP / `openssl x509
    /// -pubkey | openssl pkey -pubin -outform der | sha256sum` pin. Chain
    /// verification refuses such a certificate anywhere in the validated
    /// path, and refuses a trust anchor carrying that key. For EC keys,
    /// either the compressed or the uncompressed point encoding of the
    /// same key matches an entry made with either encoding. A pin on a
    /// plain RSA or unrestricted PSS key also covers every PSS restriction
    /// on that key. A restricted PSS hash alone identifies only its exact
    /// encoding. Use [`add_key`](Self::add_key) for a compromised key.
    pub fn add_spki_sha256(&mut self, spki_sha256: SpkiSha256) {
        Arc::make_mut(&mut self.0)
            .spki_sha256
            .insert(spki_sha256.into());
    }

    /// Distrust this key under every supported encoding and restriction.
    /// For example, pass [`Certificate::decoded_key`] even when the
    /// certificate restricts the key to one PSS parameter set.
    pub fn add_key(&mut self, key: &AnyPublicKey) {
        Arc::make_mut(&mut self.0)
            .spki_sha256
            .insert(Pin::material(key));
    }

    /// Distrusts the one certificate whose DER encoding has this SHA-256
    /// hash (its usual fingerprint). Chain verification refuses it anywhere
    /// in the validated path, and does not use it as a trust anchor when it
    /// is a root: a chain that leads only to that root fails, while one that
    /// also reaches another, still-trusted anchor - a re-issued root with
    /// the same key, a cross-sign - keeps verifying through that one. Prefer
    /// [`add_key`](Self::add_key) when the key
    /// itself is compromised: it also catches re-issued certificates.
    pub fn add_cert_sha256(&mut self, cert_sha256: CertSha256) {
        Arc::make_mut(&mut self.0).cert_sha256.insert(cert_sha256);
    }

    /// Whether the DER certificate `cert_der` is on this list, by its own
    /// fingerprint or by its public key. Returns the decoding error for an
    /// unreadable certificate even on an empty list.
    pub fn is_distrusted(&self, cert_der: &[u8]) -> Result<bool, crate::x509::Error> {
        let cert = Certificate::decode_checked(cert_der)?;
        if self.is_empty() {
            return Ok(false);
        }
        Ok(self
            .check(cert_der, cert.fields.spki_der(), &IssuerKey::new(cert.key))
            .is_err())
    }

    /// Refuses a certificate when its fingerprint or its public key is listed.
    /// Returns the checked fingerprint for exact-anchor matching.
    pub(super) fn check(
        &self,
        der: &[u8],
        spki: crate::x509::SpkiRef<'_>,
        key: &IssuerKey,
    ) -> Result<CertSha256, CertificateReason> {
        let fingerprint = CertSha256::of_der(der);
        self.check_parts(&fingerprint, spki, key)?;
        Ok(fingerprint)
    }

    /// The same for an anchor, whose certificate is on no path. A listed one ends no path.
    pub(super) fn check_anchor(&self, anchor: &TrustAnchor) -> Result<(), CertificateReason> {
        self.check_parts(&anchor.cert_sha256, anchor.spki_der.borrow(), &anchor.key)
    }

    /// EC has exactly two accepted point forms. The memo digest covers
    /// the uncompressed one, even for a compressed key on the wire.
    fn check_parts(
        &self,
        fingerprint: &CertSha256,
        spki: crate::x509::SpkiRef<'_>,
        key: &IssuerKey,
    ) -> Result<(), CertificateReason> {
        let Entries {
            spki_sha256,
            cert_sha256,
        } = &*self.0;
        let key_listed = !spki_sha256.is_empty()
            && (spki_sha256.contains(&spki.fingerprint().into())
                || match key.key() {
                    AnyPublicKey::Ecdsa(ec) => {
                        spki_sha256.contains(&Pin(*key.digest().as_bytes()))
                            || spki_sha256.contains(&SpkiSha256::compressed(ec).into())
                    }
                    AnyPublicKey::Rsa(rsa) | AnyPublicKey::RsaPss(rsa, _) => {
                        spki_sha256.contains(&Pin::material(key.key()))
                            || spki_sha256.contains(&Pin::encoded(&AnyPublicKey::RsaPss(
                                rsa.clone(),
                                PssRestriction::Unrestricted,
                            )))
                    }
                    AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_) => false,
                });
        if key_listed || cert_sha256.contains(fingerprint) {
            return Err(CertificateReason::Distrusted);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_distrust_spans_restrictions_but_signature_memos_do_not() {
        use straumr_crypto::hash::HashId;
        let rsa = straumr_test_crypto::rsa_test_key_a().public_key().clone();
        let forms = [
            AnyPublicKey::Rsa(rsa.clone()),
            AnyPublicKey::RsaPss(rsa.clone(), PssRestriction::Unrestricted),
            AnyPublicKey::RsaPss(rsa.clone(), PssRestriction::for_hash(HashId::Sha256)),
            AnyPublicKey::RsaPss(rsa, PssRestriction::for_hash(HashId::Sha384)),
        ];
        let fingerprint = CertSha256::of_der(&[]);
        for (i, source) in forms.iter().enumerate() {
            let mut raw = DistrustList::new();
            raw.add_spki_sha256(
                crate::x509::SpkiRef::from_der(&source.to_spki_der())
                    .unwrap()
                    .fingerprint(),
            );
            let mut keys = DistrustList::new();
            keys.add_key(source);
            let memo = IssuerKey::new(source.clone());
            for (j, other) in forms.iter().enumerate() {
                let key = IssuerKey::new(other.clone());
                let der = other.to_spki_der();
                let spki = crate::x509::SpkiRef::from_der(&der).unwrap();
                assert_eq!(memo.digest() == key.digest(), i == j);
                assert_eq!(
                    raw.check_parts(&fingerprint, spki, &key).is_err(),
                    i < 2 || i == j
                );
                assert_eq!(
                    keys.check_parts(&fingerprint, spki, &key),
                    Err(CertificateReason::Distrusted)
                );
            }
        }
    }

    #[test]
    fn malformed_certificate_cannot_answer_distrust() {
        let mut list = DistrustList::new();
        for _ in 0..2 {
            for der in [&[0x30, 0][..], &[0x30, 1]] {
                assert_eq!(
                    list.is_distrusted(der).unwrap_err(),
                    Certificate::from_der((der).to_vec()).unwrap_err()
                );
            }
            list.add_cert_sha256(CertSha256::of_der(&[1; 32]));
            list.add_spki_sha256("02".repeat(32).parse().unwrap());
        }
    }

    /// An entry for one copy is none for the others.
    #[test]
    fn copies_are_added_to_apart() {
        let empty = DistrustList::new();
        let mut one = empty.clone();
        one.add_cert_sha256(CertSha256::of_der(&[1]));
        let mut two = one.clone();
        two.add_spki_sha256("02".repeat(32).parse().unwrap());
        assert!(empty.is_empty() && !one.is_empty());
        assert!(one.0.spki_sha256.is_empty() && two.0.cert_sha256.len() == 1);
    }
}
