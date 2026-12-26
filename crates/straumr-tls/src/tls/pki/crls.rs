//! A store of CRLs the chain validator consults for revocation lookups.
//!
//! `CrlStore` is the counterpart to [`super::store::RootCertStore`]: it
//! holds CRLs as parsed [`CertificateRevocationList`] objects, indexed by
//! their issuer name. Certificates are linked to their issuers by the exact
//! encoding of the name, where a difference refuses the path. Here it would
//! pass over a list and accept what that revokes, so names are compared by
//! what they say (RFC 5280 §7.1): a CA that was reissued can write its name
//! with another string type than its older certificates have it.
//!
//! Revocation checking is **opt-in per issuer**:
//!   * If the store has no CRL naming a cert's issuer, nothing asked for
//!     that issuer to be checked and the cert is not considered revoked.
//!   * If CRLs naming the issuer are present, at least one must be usable -
//!     signed by an issuer permitted to sign CRLs under the key usage and
//!     signature policy, current, and carrying a `cRLNumber`. Any usable
//!     list can establish revocation ([`CertificateRevocationList::contains_serial`]).
//!   * RFC 5280 §5.1.2.5 has every CA state a `nextUpdate` and does not say
//!     what to make of a list without one. Here such a list still revokes
//!     what it names, and is not usable otherwise. That includes a
//!     certificate that was on hold and no longer is, until somebody
//!     replaces the list.
//!   * If none of them is usable, the status is undetermined and the path
//!     fails closed. Only the party that configured or stapled the CRLs can
//!     cause that, and it already decides whom it trusts.
//!   * A CRL the store refuses is not in it and requests nothing. Whoever
//!     adds one must act on the refusal, as the check of a server does for
//!     a stapled CRL (`tls::conn::peer::verify_server`).
//!
//! The checks run at chain-validation time, where the issuer key is known
//! (`tls::pki::revocation::check_revocation`).

use super::error::{CertificateReason, StoreError};
use super::name_constraints::name_key;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_diagnostics::TlsCrl;

use crate::x509::{CertificateRevocationList, KeyUsage, KeyUsageBit};

/// A set of CRLs against which peer certificate chains may be checked.
///
/// Cloning a store is cheap: the CRLs are shared behind a reference count
/// and copied only when a shared store is added to. Lookups by issuer are
/// indexed. The store is not capped: the configured CRLs come from the
/// application, and a peer can add at most one stapled CRL to a connection
/// (the leaf's CRL extension, bounded by the TLS extension length field
/// and handshake message limit), if the client asked for one. CRL signature checks share the path
/// verification budget. Identical DER counts once, including staples.
/// Use [`Self::retain`] to retire old lists when refreshing coverage.
#[derive(Clone, Default)]
pub struct CrlStore {
    crls: Arc<Vec<StoredCrl>>,
    /// Indices into `crls` by the [`name_key`] of the issuer, in insertion order.
    by_issuer: Arc<BTreeMap<Vec<u8>, Vec<usize>>>,
}

#[derive(Clone)]
struct StoredCrl {
    crl: CertificateRevocationList,
    /// The [`name_key`] of its issuer.
    issuer: Vec<u8>,
    /// A server sent it.
    stapled: bool,
}

/// An entry of the one store that a search uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CrlId {
    /// Those of the configuration come first, so this is their place in it too.
    index: usize,
    stapled: bool,
}

impl CrlId {
    /// As the diagnostics name it.
    pub(super) fn told(self) -> TlsCrl {
        if self.stapled {
            TlsCrl::Stapled
        } else {
            TlsCrl::Configured(self.index)
        }
    }
}

impl StoredCrl {
    fn new(crl: CertificateRevocationList, stapled: bool) -> Self {
        let issuer = name_key(crl.issuer().to_der());
        Self {
            crl,
            issuer,
            stapled,
        }
    }
}

type IndexedCrl<'a> = (CrlId, &'a CertificateRevocationList);

pub(super) enum Coverage<I> {
    NotRequested,
    Lists(I),
}

impl CrlStore {
    /// An empty store.
    pub fn new() -> Self {
        CrlStore::default()
    }

    /// Adds a CRL from its DER encoding. The CRL's signature is **not**
    /// verified at this point - verification happens during chain
    /// validation, where the issuer key is known. Here it has to be one that
    /// [`CertificateRevocationList::from_der`] reads, and [`StoreError::Crl`] says why it
    /// is not.
    ///
    /// A list without a `nextUpdate` is taken for what it revokes. By itself
    /// it makes every other certificate of its issuer fail, so add a dated
    /// one as well. [`CertificateRevocationList::next_update`] tells which it is.
    pub fn add_der(&mut self, der: Vec<u8>) -> Result<(), StoreError> {
        self.add(CertificateRevocationList::from_der(der).map_err(StoreError::Crl)?);
        Ok(())
    }

    /// The store of the one CRL a server stapled. This is what admits a
    /// staple: every judgement of one goes through here, and so does a
    /// server's configuration before it sends one.
    pub(crate) fn from_staple(der: &[u8]) -> Result<Self, StoreError> {
        let crl = CertificateRevocationList::from_der(der.to_vec()).map_err(StoreError::Crl)?;
        let mut store = Self::new();
        store.push(StoredCrl::new(crl, true));
        Ok(store)
    }

    /// Adds a CRL already parsed, which has been through all the checks of
    /// [`add_der`](Self::add_der).
    pub fn add(&mut self, crl: CertificateRevocationList) {
        self.push(StoredCrl::new(crl, false));
    }

    /// The CRLs in the order in which they were added, without those that were there before.
    /// [`retain`](Self::retain) keeps that order. A diagnostic about a list names its place
    /// in here.
    pub fn iter(&self) -> impl Iterator<Item = &CertificateRevocationList> {
        self.crls.iter().map(|stored| &stored.crl)
    }

    /// Keeps the lists selected by the application and rebuilds the issuer index.
    /// A peer's unauthenticated CRL number must never evict a configured list.
    ///
    /// An issuer without any list left is no longer checked for revocation, and
    /// its certificates pass. So add the new list before you retire the old one,
    /// and keep an expired list that has no successor: it fails closed.
    pub fn retain(&mut self, mut keep: impl FnMut(&CertificateRevocationList) -> bool) {
        let mut retained = Self::new();
        for stored in self.crls.iter() {
            if keep(&stored.crl) {
                retained.push(stored.clone());
            }
        }
        *self = retained;
    }

    fn push(&mut self, stored: StoredCrl) {
        if let Some(indices) = self.by_issuer.get(&stored.issuer)
            && indices
                .iter()
                .any(|&i| self.crls[i].crl.to_der() == stored.crl.to_der())
        {
            return;
        }
        Arc::make_mut(&mut self.by_issuer)
            .entry(stored.issuer.clone())
            .or_default()
            .push(self.crls.len());
        Arc::make_mut(&mut self.crls).push(stored);
    }

    /// Adds a CRL from its PEM encoding (RFC 7468 `X509 CRL` label).
    pub fn add_pem(&mut self, pem: &str) -> Result<(), StoreError> {
        self.add(CertificateRevocationList::from_pem(pem).map_err(StoreError::Crl)?);
        Ok(())
    }

    /// Whether every CRL has a `nextUpdate`, without which it vouches for
    /// nothing.
    pub(crate) fn is_dated(&self) -> bool {
        let dated = |stored: &StoredCrl| stored.crl.next_update().is_some();
        self.crls.iter().all(dated)
    }

    /// The number of CRLs held.
    pub fn len(&self) -> usize {
        self.crls.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.crls.is_empty()
    }

    /// Only complete CRLs can enter the store (the parser rejects
    /// delta and issuingDistributionPoint CRLs). A matching issuer name
    /// therefore requests coverage for every certificate it signed, however
    /// either side spells it. A namesake's list counts for nothing, since the
    /// key of the issuer has to have signed it. If
    /// keyUsage forbids cRLSign the requested status is undetermined.
    pub(super) fn coverage(
        &self,
        name_der: &[u8],
        usage: KeyUsage,
    ) -> Result<Coverage<impl Iterator<Item = IndexedCrl<'_>>>, CertificateReason> {
        // Most stores are empty, and then no name needs preparing.
        if self.is_empty() {
            return Ok(Coverage::NotRequested);
        }
        let Some(indices) = self.by_issuer.get(&name_key(name_der)) else {
            return Ok(Coverage::NotRequested);
        };
        if !usage.permits(KeyUsageBit::CrlSign) {
            return Err(CertificateReason::MissingKeyUsage(KeyUsageBit::CrlSign));
        }
        Ok(Coverage::Lists(indices.iter().map(|&index| {
            let StoredCrl { crl, stapled, .. } = &self.crls[index];
            let stapled = *stapled;
            (CrlId { index, stapled }, crl)
        })))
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
        for stored in other.crls.iter() {
            merged.push(stored.clone());
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{CertSigner, CrlBuilder, DistinguishedName, Time};
    use straumr_crypto::rsa::BoxedRsaPrivateKey;

    fn rsa_a() -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../../straumr-crypto/testdata/rsa2048_test_a.pem"
        ))
        .expect("rsa key A")
    }

    #[test]
    fn add_der_and_lookup_by_issuer() {
        let key = rsa_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let mut b = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&[0x42]),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
        let crl = b.sign(&CertSigner::Rsa(&key)).unwrap();

        let mut store = CrlStore::new();
        assert!(store.is_empty());
        store.add_der(crl.to_der().to_vec()).unwrap();
        store.add(crl.clone());
        assert_eq!(store.len(), 1);
        let mut merged = store.merged_with(&store);
        assert_eq!(merged.len(), 1);
        merged.retain(|_| false);
        assert!(merged.is_empty());

        let dn_der = dn.to_der();
        let Coverage::Lists(lists) = store.coverage(&dn_der, KeyUsage::Absent).unwrap() else {
            panic!("missing issuer coverage");
        };
        let found: Vec<_> = lists.collect();
        assert_eq!(found.len(), 1);
        // The CRL we get back is the one we stored (matches by signature).
        assert!(
            found[0]
                .1
                .verify_signature_with(&CertSigner::Rsa(&key).public_key())
                .is_ok()
        );

        let forbidden = KeyUsage::Present(crate::x509::KeyUsageBits::KEY_CERT_SIGN);
        assert!(matches!(
            store.coverage(&dn_der, forbidden),
            Err(CertificateReason::MissingKeyUsage(KeyUsageBit::CrlSign))
        ));
        // A usage restriction is irrelevant without a matching list.
        let other = DistinguishedName::common_name("nope").to_der();
        assert!(matches!(
            store.coverage(&other, forbidden),
            Ok(Coverage::NotRequested)
        ));
    }

    /// A list is found under every spelling of its issuer's name, and under no
    /// other name.
    #[test]
    fn lookup_does_not_depend_on_the_spelling_of_a_name() {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
        let key = rsa_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let crl = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap()
        .sign(&CertSigner::Rsa(&key))
        .unwrap();
        let mut store = CrlStore::new();
        store.add(crl);
        for (string, cn, known) in [
            (tag::UTF8_STRING, "crl-store-test", true),
            (tag::PRINTABLE_STRING, "crl-store-test", true),
            (tag::UTF8_STRING, "CRL-Store-Test ", true),
            (tag::UTF8_STRING, "crl-store-tests", false),
        ] {
            let attribute = [
                encode_oid(crate::x509::oid::COMMON_NAME),
                encode_string(string, cn),
            ];
            let rdn = encode_tlv(tag::SET, &encode_sequence(&attribute.concat()));
            let name = encode_sequence(&rdn);
            let found = store.coverage(&name, KeyUsage::Absent).unwrap();
            assert_eq!(matches!(found, Coverage::Lists(_)), known, "{cn:?}");
        }
    }

    #[test]
    fn add_der_rejects_garbage() {
        let mut store = CrlStore::new();
        // Plain garbage.
        assert!(matches!(
            store.add_der(alloc::vec![0u8; 4]),
            Err(super::StoreError::Crl(_))
        ));
        // Valid SEQUENCE but not a CRL: a tiny SEQUENCE { }.
        let bogus = alloc::vec![0x30, 0x00];
        assert!(store.add_der(bogus).is_err());
    }
}
