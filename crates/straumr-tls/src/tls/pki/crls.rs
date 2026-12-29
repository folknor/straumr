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
//!     a stapled CRL (`tls::pki::verify_server`).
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
/// and handshake message limit), if the client asked for one, which is never added to a store.
/// CRL signature checks share the path
/// verification budget. Identical DER counts once, including staples.
/// Use [`Self::refresh`] for checked, bounded replacement or [`Self::retain`] to retire old lists.
#[derive(Clone, Default)]
pub struct CrlStore {
    entries: Arc<Entries>,
}

#[derive(Clone, Default)]
struct Entries {
    crls: Vec<StoredCrl>,
    /// Indices into `crls` by the [`name_key`] of the issuer, in insertion order.
    by_issuer: BTreeMap<Vec<u8>, Vec<usize>>,
}

#[derive(Clone)]
struct StoredCrl {
    crl: CertificateRevocationList,
    /// The [`name_key`] of its issuer.
    issuer: Vec<u8>,
}

impl StoredCrl {
    fn new(crl: CertificateRevocationList) -> Self {
        let issuer = name_key(crl.issuer().to_der());
        Self { crl, issuer }
    }
}

/// The one CRL that a server stapled. This is what admits a staple: every
/// judgement of one goes through here, and so does a server's configuration
/// before it sends one.
pub(crate) struct StapledCrl(StoredCrl);

impl StapledCrl {
    /// It has to be a CRL that [`CrlStore::add_der`] takes.
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, crate::x509::CrlError> {
        let crl = CertificateRevocationList::from_der(der.to_vec())?;
        Ok(Self(StoredCrl::new(crl)))
    }

    pub(crate) fn check_admission(&self) -> Result<(), crate::x509::CrlError> {
        self.0.crl.check_admission()
    }

    /// Whether it has a `nextUpdate`, without which it vouches for nothing.
    pub(crate) fn is_dated(&self) -> bool {
        self.0.crl.next_update().is_some()
    }
}

/// The lists that one search goes by: those of the application, and beside them the one that
/// the server stapled. They are not put into one store, since that would copy all of the
/// application's for each connection with a staple.
#[derive(Clone, Copy)]
pub(super) struct Lists<'a> {
    configured: &'a CrlStore,
    /// Never one that is configured too.
    stapled: Option<&'a StoredCrl>,
}

/// With each list, how the diagnostics name it, which is also what tells it from the others.
type NamedCrl<'a> = (TlsCrl, &'a CertificateRevocationList);

pub(super) enum Coverage<I> {
    NotRequested,
    Lists(I),
}

impl<'a> Lists<'a> {
    pub(super) fn of(configured: &'a CrlStore) -> Self {
        Self {
            configured,
            stapled: None,
        }
    }

    /// The same with what the server stapled. Identical DER counts once, as a configured list.
    pub(super) fn with_stapled(self, stapled: Option<&'a StapledCrl>) -> Self {
        let stapled = stapled.map(|StapledCrl(stored)| stored);
        Self {
            stapled: stapled.filter(|stored| !self.configured.has(stored)),
            ..self
        }
    }

    /// The lists that name this issuer, the application's first. Only complete CRLs
    /// are among them (the parser rejects
    /// delta and issuingDistributionPoint CRLs). A matching issuer name
    /// therefore requests coverage for every certificate it signed, however
    /// either side spells it. A namesake's list counts for nothing, since the
    /// key of the issuer has to have signed it. If
    /// keyUsage forbids cRLSign the requested status is undetermined.
    pub(super) fn coverage(
        self,
        name_der: &[u8],
        usage: KeyUsage,
    ) -> Result<Coverage<impl Iterator<Item = NamedCrl<'a>> + use<'a>>, CertificateReason> {
        let Self {
            configured,
            stapled,
        } = self;
        // Mostly there are none, and then no name needs preparing.
        if configured.is_empty() && stapled.is_none() {
            return Ok(Coverage::NotRequested);
        }
        let issuer = name_key(name_der);
        let own = configured.entries.by_issuer.get(&issuer);
        let stapled = stapled.filter(|stored| stored.issuer == issuer);
        if own.is_none() && stapled.is_none() {
            return Ok(Coverage::NotRequested);
        }
        if !usage.permits(KeyUsageBit::CrlSign) {
            return Err(CertificateReason::MissingKeyUsage(KeyUsageBit::CrlSign));
        }
        let own = own.into_iter().flatten().map(|&index| {
            (
                TlsCrl::Configured(straumr_diagnostics::CrlIndex(index)),
                &configured.entries.crls[index].crl,
            )
        });
        let stapled = stapled.map(|stored| (TlsCrl::Stapled, &stored.crl));
        Ok(Coverage::Lists(own.chain(stapled)))
    }
}

/// Outcome of loading a PEM bundle. Check every refusal before relying on coverage.
#[derive(Debug)]
#[must_use]
pub struct PemCrls {
    /// Readable CRLs including duplicates.
    pub accepted: usize,
    /// Distinct new CRLs.
    pub loaded: usize,
    /// Zero-based block positions in the whole input and their errors.
    pub skipped: Vec<(usize, StoreError)>,
}

/// A bundle without a readable CRL leaves the store unchanged.
#[derive(Debug)]
#[non_exhaustive]
pub struct PemCrlsError {
    /// Rejected blocks in input order. Empty when there was no CRL block.
    pub skipped: Vec<(usize, StoreError)>,
}
impl core::fmt::Display for PemCrlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.skipped.is_empty() {
            f.write_str("no CRL in the PEM text")
        } else {
            f.write_str("no readable CRL in the PEM text")
        }
    }
}
impl core::error::Error for PemCrlsError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.skipped.first()?.1)
    }
}

/// Submitted DER limits, charged before deduplication.
#[derive(Clone, Copy, Debug)]
pub struct CrlLimits {
    /// Maximum number of lists.
    pub lists: usize,
    /// Maximum total DER bytes.
    pub bytes: usize,
}

/// Why the old store remains in place. Input indices start at zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrlRefreshError {
    /// Too many submitted lists.
    Count { index: usize },
    /// The cumulative DER allowance was exceeded.
    Bytes { index: usize },
    /// This list did not pass static admission.
    List {
        index: usize,
        cause: crate::x509::CrlError,
    },
    /// The caller declined the new coverage.
    Coverage,
}

impl core::fmt::Display for CrlRefreshError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Count { index } => write!(f, "too many CRLs at index {index}"),
            Self::Bytes { index } => write!(f, "CRL byte limit exceeded at index {index}"),
            Self::List { index, .. } => write!(f, "unusable CRL at index {index}"),
            Self::Coverage => f.write_str("replacement CRL coverage declined"),
        }
    }
}

impl core::error::Error for CrlRefreshError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::List { cause, .. } => Some(cause),
            _ => None,
        }
    }
}

impl CrlStore {
    /// Replace all lists only after static admission and explicit review of
    /// the old and proposed coverage, in that order. An empty proposal
    /// disables checking if approved. Verification still checks policy,
    /// dates, issuer authority and signatures.
    pub fn refresh(
        &mut self,
        lists: impl IntoIterator<Item = Vec<u8>>,
        limits: CrlLimits,
        approve: impl FnOnce(&Self, &Self) -> bool,
    ) -> Result<(), CrlRefreshError> {
        let mut next = Self::new();
        let mut left = limits.bytes;
        for (index, der) in lists.into_iter().enumerate() {
            if index >= limits.lists {
                return Err(CrlRefreshError::Count { index });
            }
            left = left
                .checked_sub(der.len())
                .ok_or(CrlRefreshError::Bytes { index })?;
            let refused = |cause| CrlRefreshError::List { index, cause };
            let crl = CertificateRevocationList::from_der(der).map_err(refused)?;
            crl.check_admission().map_err(refused)?;
            next.add(crl);
        }
        if !approve(self, &next) {
            return Err(CrlRefreshError::Coverage);
        }
        *self = next;
        Ok(())
    }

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

    /// Adds a CRL already parsed, which has been through all the checks of
    /// [`add_der`](Self::add_der).
    pub fn add(&mut self, crl: CertificateRevocationList) {
        let stored = StoredCrl::new(crl);
        if !self.has(&stored) {
            self.push(stored);
        }
    }

    /// The CRLs in the order in which they were added, without those that were there before.
    /// [`retain`](Self::retain) keeps that order. A diagnostic about a list names its place
    /// in here.
    pub fn iter(&self) -> impl Iterator<Item = &CertificateRevocationList> {
        self.entries.crls.iter().map(|stored| &stored.crl)
    }

    /// Keeps the lists selected by the application and rebuilds the issuer index.
    /// A peer's unauthenticated CRL number must never evict a configured list.
    ///
    /// An issuer without any list left is no longer checked for revocation, and
    /// its certificates pass. So add the new list before you retire the old one,
    /// and keep an expired list that has no successor: it fails closed.
    pub fn retain(&mut self, mut keep: impl FnMut(&CertificateRevocationList) -> bool) {
        let mut retained = Self::new();
        for stored in self.entries.crls.iter() {
            // No two of them are the same.
            if keep(&stored.crl) {
                retained.push(stored.clone());
            }
        }
        *self = retained;
    }

    /// Whether the same DER is there. This goes through the lists of the issuer, and there is no
    /// index by a digest on purpose. A digest reads all of every list that is added, and a
    /// comparison mostly ends at the length or at the first bytes that differ. An index
    /// would only pay with very many lists of one issuer, and those are a burden to every
    /// verification, which goes through them for each certificate of that issuer.
    fn has(&self, stored: &StoredCrl) -> bool {
        let same_issuer = self
            .entries
            .by_issuer
            .get(&stored.issuer)
            .into_iter()
            .flatten();
        same_issuer
            .map(|&index| &self.entries.crls[index].crl)
            .any(|crl| crl.to_der() == stored.crl.to_der())
    }

    /// Adds one that is not there.
    fn push(&mut self, stored: StoredCrl) {
        let Entries { crls, by_issuer } = Arc::make_mut(&mut self.entries);
        by_issuer
            .entry(stored.issuer.clone())
            .or_default()
            .push(crls.len());
        crls.push(stored);
    }

    /// Adds a CRL from its PEM encoding (RFC 7468 `X509 CRL` label).
    pub fn add_pem(&mut self, pem: &str) -> Result<(), StoreError> {
        self.add(CertificateRevocationList::from_pem(pem).map_err(StoreError::Crl)?);
        Ok(())
    }

    /// Adds each readable `X509 CRL` block. Other identified labels are ignored.
    /// Damaged boundaries are reported even if the label cannot be determined.
    /// Returns [`PemCrlsError`] if no CRL was readable, leaving the store unchanged.
    pub fn add_all_pem(&mut self, pem: &str) -> Result<PemCrls, PemCrlsError> {
        use straumr_crypto::der::{self, PemLabel, pem_blocks};
        let before = self.len();
        let mut report = PemCrls {
            accepted: 0,
            loaded: 0,
            skipped: Vec::new(),
        };
        for (index, block) in pem_blocks(pem).enumerate() {
            if block.label().is_some() && block.known() != Some(PemLabel::X509Crl) {
                continue;
            }
            let added = block
                .decode_as(PemLabel::X509Crl)
                .map_err(|cause| StoreError::Crl(der::Error::from(cause).into()))
                .and_then(|der| self.add_der(der));
            match added {
                Ok(()) => report.accepted += 1,
                Err(error) => report.skipped.push((index, error)),
            }
        }
        report.loaded = self.len() - before;
        if report.accepted == 0 {
            Err(PemCrlsError {
                skipped: report.skipped,
            })
        } else {
            Ok(report)
        }
    }

    /// The number of CRLs held.
    pub fn len(&self) -> usize {
        self.entries.crls.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.crls.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{CertSigner, CrlBuilder, DistinguishedName, Time};

    #[test]
    fn add_der_and_lookup_by_issuer() {
        let key = crate::test_util::rsa_test_key_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let mut b = CrlBuilder::new(
            &dn,
            1.into(),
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
        let old = store.clone();
        let der = crl.to_der().to_vec();
        let limits = CrlLimits {
            lists: 1,
            bytes: der.len(),
        };
        assert_eq!(
            store.refresh([der.clone(), der.clone()], limits, |_, _| true),
            Err(CrlRefreshError::Count { index: 1 })
        );
        assert_eq!(
            store.refresh(
                [der.clone(), der.clone()],
                CrlLimits { lists: 2, ..limits },
                |_, _| true
            ),
            Err(CrlRefreshError::Bytes { index: 1 })
        );
        assert_eq!(
            store.refresh([], limits, |_, _| false),
            Err(CrlRefreshError::Coverage)
        );
        assert_eq!(store.len(), 1);
        store
            .refresh([], limits, |before, after| {
                before.len() == 1 && after.is_empty()
            })
            .unwrap();
        assert!(store.is_empty());
        assert_eq!(old.len(), 1);
        for _ in 0..2 {
            store.refresh([der.clone()], limits, |_, _| true).unwrap();
            assert_eq!(store.len(), 1);
        }
        let mut bundle = CrlStore::new();
        let bad = "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n";
        let other = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let pem = crl.to_pem();
        let report = bundle
            .add_all_pem(&alloc::format!("{other}{pem}\n{bad}{pem}"))
            .unwrap();
        assert_eq!((report.accepted, report.loaded), (2, 1));
        assert!(matches!(
            report.skipped.as_slice(),
            [(2, StoreError::Crl(_))]
        ));
        let error = bundle.add_all_pem(bad).unwrap_err();
        assert_eq!(error.skipped.len(), 1);
        assert!(
            core::error::Error::source(&error)
                .unwrap()
                .is::<StoreError>()
        );
        assert!(bundle.add_all_pem(other).unwrap_err().skipped.is_empty());
        assert_eq!(bundle.len(), 1);
        let mut emptied = store.clone();
        emptied.retain(|_| false);
        assert!(emptied.is_empty());
        assert_eq!(store.len(), 1);

        let dn_der = dn.to_der();
        let Coverage::Lists(lists) = Lists::of(&store)
            .coverage(&dn_der, KeyUsage::Absent)
            .unwrap()
        else {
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
            Lists::of(&store).coverage(&dn_der, forbidden),
            Err(CertificateReason::MissingKeyUsage(KeyUsageBit::CrlSign))
        ));
        // A usage restriction is irrelevant without a matching list.
        let other = DistinguishedName::common_name("nope").to_der();
        assert!(matches!(
            Lists::of(&store).coverage(&other, forbidden),
            Ok(Coverage::NotRequested)
        ));
    }

    /// A staple counts beside the configured lists and after them, for its own issuer alone,
    /// and not at all if it is one of them.
    #[test]
    fn a_staple_counts_beside_the_configured_lists() {
        let key = crate::test_util::rsa_test_key_a();
        let list = |issuer: &DistinguishedName, year| {
            let (from, to) = (
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(year, 1, 1, 0, 0, 0),
            );
            let list = CrlBuilder::new(issuer, 1.into(), from, to).unwrap();
            list.sign(&CertSigner::Rsa(&key)).unwrap()
        };
        let [ours, other] = ["ours", "other"].map(DistinguishedName::common_name);
        let configured = |lists: &[&CertificateRevocationList]| {
            let mut store = CrlStore::new();
            for &list in lists {
                store.add(list.clone());
            }
            store
        };
        let (first, second, third) = (list(&ours, 2090), list(&ours, 2091), list(&other, 2092));
        let original = configured(&[&first, &third, &second, &first]);
        let mut retained = original.clone();
        retained.retain(|list| list != &first);
        for store in [original, retained] {
            let mut model = BTreeMap::<_, Vec<_>>::new();
            for (index, list) in store.iter().enumerate() {
                model
                    .entry(name_key(list.issuer().to_der()))
                    .or_default()
                    .push(index);
            }
            assert_eq!(model, store.entries.by_issuer);
        }
        let (own, stapled) = (
            |i| TlsCrl::Configured(straumr_diagnostics::CrlIndex(i)),
            TlsCrl::Stapled,
        );
        for (lists, staple, expected) in [
            (&[][..], &first, &[(stapled, &first)][..]),
            (&[&third], &first, &[(stapled, &first)]),
            (
                &[&third, &first],
                &second,
                &[(own(1), &first), (stapled, &second)],
            ),
            (
                &[&first, &second],
                &second,
                &[(own(0), &first), (own(1), &second)],
            ),
            (&[&first], &third, &[(own(0), &first)]),
            (&[], &third, &[]),
            (&[&third], &third, &[]),
        ] {
            let store = configured(lists);
            let staple = StapledCrl::from_der(staple.to_der()).unwrap();
            let lists = Lists::of(&store).with_stapled(Some(&staple));
            let found = match lists.coverage(&ours.to_der(), KeyUsage::Absent).unwrap() {
                Coverage::NotRequested => Vec::new(),
                Coverage::Lists(found) => found.collect(),
            };
            assert!(found == expected, "{found:?}");
            // Whoever may not sign lists is at fault only if there is one.
            let forbidden = KeyUsage::Present(crate::x509::KeyUsageBits::KEY_CERT_SIGN);
            let refused = lists.coverage(&ours.to_der(), forbidden).is_err();
            assert_eq!(refused, !expected.is_empty());
        }
    }

    /// A list is found under every spelling of its issuer's name, and under no
    /// other name.
    #[test]
    fn lookup_does_not_depend_on_the_spelling_of_a_name() {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
        let key = crate::test_util::rsa_test_key_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let crl = CrlBuilder::new(
            &dn,
            1.into(),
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
            let found = Lists::of(&store).coverage(&name, KeyUsage::Absent).unwrap();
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
