//! A store of CRLs the chain validator consults for revocation lookups.
//!
//! `CrlStore` is the counterpart to [`super::store::RootCertStore`]: it
//! holds CRLs as parsed [`CertificateRevocationList`] objects, indexed by
//! their issuer name (raw DER, RFC 5280 §7.1 byte-exact comparison).
//!
//! Revocation checking is **opt-in per issuer**:
//!   * If the store has no CRL naming a cert's issuer, nothing asked for
//!     that issuer to be checked and the cert is not considered revoked.
//!   * If CRLs naming the issuer are present, at least one must be usable -
//!     signed by the issuer key under the signature policy, current, and
//!     carrying a `cRLNumber` - and the cert is rejected iff a usable one
//!     lists it ([`CertificateRevocationList::is_revoked`]).
//!   * If none of them is usable, the status is undetermined and the path
//!     fails closed. Only the party that configured or stapled the CRLs can
//!     cause that, and it already decides whom it trusts.
//!
//! The checks run at chain-validation time, where the issuer key is known
//! (`tls::pki::verify::check_revocation`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::x509::{CertificateRevocationList, Error};

/// A set of CRLs against which peer certificate chains may be checked.
///
/// Cloning a store is cheap: the CRLs are shared behind a reference count
/// and copied only when a shared store is added to. Lookups by issuer are
/// indexed. The store is not capped: the configured CRLs come from the
/// application, and a peer can add at most one stapled CRL to a connection
/// (one extension of each type per certificate entry, within the 64 KiB an
/// extension and the 128 KiB a handshake message may hold).
#[derive(Clone, Default)]
pub struct CrlStore {
    crls: Arc<Vec<StoredCrl>>,
    /// Indices into `crls` by issuer `Name` DER, in insertion order.
    by_issuer: Arc<BTreeMap<Vec<u8>, Vec<usize>>>,
    /// SHA-256 of each CRL's DER, in the same order as `crls`: computed
    /// once at insertion so session-ticket sealing keys can be bound to the
    /// store's contents without rehashing every CRL per handshake.
    digests: Arc<Vec<[u8; 32]>>,
}

#[derive(Clone)]
struct StoredCrl {
    crl: CertificateRevocationList,
    issuer_der: Vec<u8>,
}

impl CrlStore {
    /// An empty store.
    pub fn new() -> Self {
        CrlStore::default()
    }

    /// Adds a CRL from its DER encoding. The CRL's signature is **not**
    /// verified at this point - verification happens during chain
    /// validation, where the issuer key is known. Only the wire-format
    /// well-formedness is checked here (single SEQUENCE, parsable issuer,
    /// internal algid consistency). A refused CRL reports why, as the
    /// [`crate::x509::Error`] that refused it.
    pub fn add_der(&mut self, der: Vec<u8>) -> Result<(), Error> {
        let crl = CertificateRevocationList::from_der(der)?;
        crl.check_signature_algid_consistent()?;
        // Cheap sanity: issuer must parse and entries must decode.
        crl.issuer()?;
        let issuer_der = crl.issuer_der()?.to_vec();
        crl.entries()?;
        let d: [u8; 32] = <crate::hash::Sha256 as crate::hash::Digest>::digest(crl.to_der());
        self.push(StoredCrl { crl, issuer_der }, d);
        Ok(())
    }

    fn push(&mut self, stored: StoredCrl, digest: [u8; 32]) {
        Arc::make_mut(&mut self.by_issuer)
            .entry(stored.issuer_der.clone())
            .or_default()
            .push(self.crls.len());
        Arc::make_mut(&mut self.crls).push(stored);
        Arc::make_mut(&mut self.digests).push(digest);
    }

    /// Adds a CRL from its PEM encoding (RFC 7468 `X509 CRL` label).
    pub fn add_pem(&mut self, pem: &str) -> Result<(), Error> {
        let crl = CertificateRevocationList::from_pem(pem)?;
        self.add_der(crl.to_der().to_vec())
    }

    /// The number of CRLs held.
    pub fn len(&self) -> usize {
        self.crls.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.crls.is_empty()
    }

    /// Iterates every CRL whose issuer `Name` DER matches `name_der`.
    pub(crate) fn crls_with_issuer<'a>(
        &'a self,
        name_der: &'a [u8],
    ) -> impl Iterator<Item = (usize, &'a CertificateRevocationList)> + 'a {
        self.by_issuer
            .get(name_der)
            .into_iter()
            .flatten()
            .filter_map(|&index| self.crls.get(index).map(|stored| (index, &stored.crl)))
    }

    /// SHA-256 of every CRL's DER, in insertion order. Session-ticket
    /// sealing keys mix these in, so a CRL added to (or removed from) a
    /// listener's store invalidates tickets minted before the change - a
    /// resumed handshake re-uses the original client authentication and
    /// would otherwise never consult the new CRL. An empty store yields
    /// nothing, so tickets of CRL-less listeners are unaffected.
    pub(crate) fn digests(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.digests.iter()
    }

    /// Builds a new store containing every CRL from `self` followed by every
    /// CRL from `other`. Used to unite the connection-config CRLs with
    /// per-connection stapled CRLs at verify time.
    pub(crate) fn merged_with(&self, other: &CrlStore) -> CrlStore {
        // The common cases share rather than copy: no stapled CRLs, or no
        // configured ones.
        if other.crls.is_empty() {
            return self.clone();
        }
        if self.crls.is_empty() {
            return other.clone();
        }
        let mut merged = self.clone();
        for (stored, digest) in other.crls.iter().zip(other.digests.iter()) {
            merged.push(stored.clone(), *digest);
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::x509::{CertSigner, CrlBuilder, DistinguishedName, Time};

    fn rsa_a() -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../../../testdata/rsa2048_test_a.pem"))
            .expect("rsa key A")
    }

    #[test]
    fn add_der_and_lookup_by_issuer() {
        let key = rsa_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let mut b = CrlBuilder::new(&dn, Time::utc(2026, 1, 1, 0, 0, 0), None);
        b.revoke(&[0x42], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&CertSigner::Rsa(&key)).unwrap();

        let mut store = CrlStore::new();
        assert!(store.is_empty());
        store.add_der(crl.to_der().to_vec()).unwrap();
        assert_eq!(store.len(), 1);

        let dn_der = dn.to_der();
        let found: Vec<_> = store.crls_with_issuer(&dn_der).collect();
        assert_eq!(found.len(), 1);
        // The CRL we get back is the one we stored (matches by signature).
        assert!(
            found[0]
                .1
                .verify_signature_with(&CertSigner::Rsa(&key).public_key())
                .is_ok()
        );

        // Lookups against a *different* DN find nothing.
        let other = DistinguishedName::common_name("nope").to_der();
        assert_eq!(store.crls_with_issuer(&other).count(), 0);
    }

    #[test]
    fn add_der_rejects_garbage() {
        let mut store = CrlStore::new();
        // Plain garbage.
        assert!(store.add_der(alloc::vec![0u8; 4]).is_err());
        // Valid SEQUENCE but not a CRL: a tiny SEQUENCE { }.
        let bogus = alloc::vec![0x30, 0x00];
        assert!(store.add_der(bogus).is_err());
    }
}
