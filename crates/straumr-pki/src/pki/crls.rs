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
//!   * A CRL the store refuses requests nothing. Whoever adds one must
//!     act on the refusal. A peer staple is separate. If unreadable it
//!     fails verification, and if readable it requests coverage even
//!     when its number or signature parameters make it unusable.
//!
//! Signature and policy checks run at chain-validation time, where the issuer key is known
//! (`pki::revocation::check_revocation`).

use super::error::CertificateReason;

use crate::model::{CrlRejection, PkiCrl};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::x509::{
    CertificateRevocationList, CrlError, CrlInspection, KeyUsage, KeyUsageBit, ParseBudget, Time,
};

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
    crls: Vec<AdmittedList>,
    /// Indices into `crls` by the canonical name of the issuer, in insertion order.
    by_issuer: BTreeMap<IssuerName, Vec<crate::model::CrlIndex>>,
}

/// Only a numbered list with readable signature parameters gets an expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Expiry {
    Until(Time),
    RevokesOnly,
}

impl Expiry {
    fn admit(crl: &CrlInspection) -> Result<Self, CrlError> {
        crl.check_admission()?;
        Ok(crl.next_update().map_or(Self::RevokesOnly, Self::Until))
    }
}

#[derive(Clone)]
struct IndexedList<A, C = CertificateRevocationList> {
    crl: C,
    issuer: IssuerName,
    admission: A,
}

/// Comparison key for CRL issuers after directory name preparation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct IssuerName(Vec<u8>);
impl From<&crate::x509::Name> for IssuerName {
    fn from(name: &crate::x509::Name) -> Self {
        Self(name.canonical_key())
    }
}

impl IndexedList<Result<Expiry, CrlError>> {
    fn inspect(crl: CertificateRevocationList) -> Self {
        let admission = Expiry::admit(crl.inspected());
        let issuer = IssuerName::from(crl.issuer());
        Self {
            crl,
            issuer,
            admission,
        }
    }

    fn admitted(self) -> Result<AdmittedList, CrlError> {
        Ok(AdmittedList {
            crl: self.crl,
            issuer: self.issuer,
            admission: self.admission?,
        })
    }
}

type AdmittedList = IndexedList<Expiry>;

/// A peer can send a structurally readable list that requests coverage
/// but cannot decide it. Keep its refusal for the matching issuer's diagnostics.
#[doc(hidden)]
pub struct StapledCrl(IndexedList<Result<Expiry, CrlError>, CrlInspection>);

impl StapledCrl {
    pub fn from_der(der: &[u8]) -> Result<Self, CrlError> {
        let crl = CrlInspection::from_der(der.to_vec())?;
        Ok(Self(IndexedList {
            issuer: IssuerName::from(crl.issuer()),
            admission: Expiry::admit(&crl),
            crl,
        }))
    }

    /// A server must be able to vouch for unlisted serials as well.
    pub fn check_for_server(der: &[u8]) -> Result<(), crate::StapledCrlError> {
        use crate::StapledCrlError;
        let Self(list) = Self::from_der(der).map_err(StapledCrlError::Invalid)?;
        match list.admission.map_err(StapledCrlError::Invalid)? {
            Expiry::Until(_) => Ok(()),
            Expiry::RevokesOnly => Err(StapledCrlError::Undated),
        }
    }
}

/// The lists that one search goes by: those of the application, and beside them the one that
/// the server stapled. They are not put into one store, since that would copy all of the
/// application's for each connection with a staple.
#[derive(Clone, Copy)]
pub(super) struct Lists<'a> {
    configured: &'a CrlStore,
    /// Never one that is configured too.
    stapled: Option<&'a StapledCrl>,
}

/// With each list, how the diagnostics name it, which is also what tells it from the others.
type NamedCrl<'a> = (PkiCrl, &'a CrlInspection, Result<Expiry, CrlRejection>);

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
        Self {
            stapled: stapled
                .filter(|stored| !self.configured.has(&stored.0.issuer, stored.0.crl.to_der())),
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
        name_der: &crate::x509::Name,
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
        let issuer = IssuerName::from(name_der);
        let own = configured.entries.by_issuer.get(&issuer);
        let stapled = stapled
            .map(|s| &s.0)
            .filter(|stored| stored.issuer == issuer);
        if own.is_none() && stapled.is_none() {
            return Ok(Coverage::NotRequested);
        }
        if !usage.permits(KeyUsageBit::CrlSign) {
            return Err(CertificateReason::MissingKeyUsage(KeyUsageBit::CrlSign));
        }
        let own = own.into_iter().flatten().map(|&index| {
            let stored = &configured.entries.crls[index.0];
            (
                PkiCrl::Configured(index),
                stored.crl.inspected(),
                Ok(stored.admission),
            )
        });
        let stapled = stapled.map(|stored| {
            let admission = stored
                .admission
                .as_ref()
                .copied()
                .map_err(|cause| match cause {
                    CrlError::MissingNumber | CrlError::InvalidNumber(_) => {
                        CrlRejection::MissingOrInvalidNumber
                    }
                    _ => CrlRejection::InvalidAlgorithm,
                });
            (PkiCrl::Stapled, &stored.crl, admission)
        });
        Ok(Coverage::Lists(own.chain(stapled)))
    }
}

/// Outcome of loading a PEM bundle. Check every refusal before relying on coverage.
#[derive(Debug)]
#[must_use]
pub struct PemCrls {
    /// Admitted CRLs including duplicates.
    pub accepted: usize,
    /// Distinct new CRLs.
    pub loaded: usize,
    /// Zero-based positions among CRL candidates, including boundaries whose damage could hide a list.
    pub skipped: Vec<crate::SkippedPem<CrlError>>,
}

/// A bundle without an admissible CRL leaves the store unchanged.
#[derive(Debug)]
#[non_exhaustive]
pub struct PemCrlsError {
    /// Rejected blocks in input order. Empty when there was no candidate.
    pub skipped: Vec<crate::SkippedPem<CrlError>>,
}
impl core::fmt::Display for PemCrlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.skipped.is_empty() {
            f.write_str("no CRL in the PEM text")
        } else {
            f.write_str("no admissible CRL in the PEM text")
        }
    }
}
impl core::error::Error for PemCrlsError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.skipped.first()?.reason)
    }
}
impl straumr_base::QuotesNobody for PemCrlsError {}

/// Submitted DER limits, charged before deduplication.
#[derive(Clone, Copy, Debug)]
pub struct CrlLimits {
    /// Maximum number of lists.
    pub lists: usize,
    /// Maximum total DER bytes.
    pub bytes: usize,
    /// DER bytes and revoked entries allowed per list.
    pub budget: ParseBudget,
}

/// Zero-based position in a proposed replacement, before deduplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrlInputIndex(pub usize);
impl core::fmt::Display for CrlInputIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Why the old store remains in place. Input indices start at zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrlRefreshError {
    /// Too many submitted lists.
    Count { index: CrlInputIndex },
    /// The cumulative DER allowance was exceeded.
    Bytes { index: CrlInputIndex },
    /// This list did not pass static admission.
    List {
        index: CrlInputIndex,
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::List { cause, .. } => Some(cause),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for CrlRefreshError {}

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
            let index = CrlInputIndex(index);
            if index.0 >= limits.lists {
                return Err(CrlRefreshError::Count { index });
            }
            left = left
                .checked_sub(der.len())
                .ok_or(CrlRefreshError::Bytes { index })?;
            let refused = |cause| CrlRefreshError::List { index, cause };
            let crl = CertificateRevocationList::from_der_with_budget(der, limits.budget)
                .map_err(refused)?;
            next.add(crl).map_err(refused)?;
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

    /// Parses with [`ParseBudget::STANDARD`] and applies [`Self::add`].
    pub fn add_der(&mut self, der: Vec<u8>) -> Result<(), CrlError> {
        self.add_der_with_budget(der, ParseBudget::STANDARD)
    }

    /// Like [`Self::add_der`] with explicit document limits, e.g. [`ParseBudget::LARGE_CRL`].
    pub fn add_der_with_budget(
        &mut self,
        der: Vec<u8>,
        budget: ParseBudget,
    ) -> Result<(), CrlError> {
        let crl = CertificateRevocationList::from_der_with_budget(der, budget)?;
        self.add(crl)
    }

    /// Requires readable signature parameters and a valid list number.
    /// Verification checks the signature when the issuer key is known.
    /// A list without a `nextUpdate` only revokes. By itself it makes every
    /// other certificate of its issuer fail, so add a dated one as well.
    pub fn add(&mut self, crl: CertificateRevocationList) -> Result<(), CrlError> {
        let stored = IndexedList::inspect(crl).admitted()?;
        if !self.has(&stored.issuer, stored.crl.to_der()) {
            self.push(stored);
        }
        Ok(())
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
        for stored in &self.entries.crls {
            // No two of them are the same.
            if keep(&stored.crl) {
                retained.push(stored.clone());
            }
        }
        *self = retained;
    }

    /// Unlike trust anchors, lists have no local constraints to merge on a duplicate.
    /// Whether the same DER is there. This goes through the lists of the issuer, and there is no
    /// index by a digest on purpose. A digest reads all of every list that is added, and a
    /// comparison mostly ends at the length or at the first bytes that differ. An index
    /// would only pay with very many lists of one issuer, and those are a burden to every
    /// verification, which goes through them for each certificate of that issuer.
    fn has(&self, issuer: &IssuerName, der: &[u8]) -> bool {
        let same_issuer = self.entries.by_issuer.get(issuer).into_iter().flatten();
        same_issuer
            .map(|&index| &self.entries.crls[index.0].crl)
            .any(|crl| crl.to_der() == der)
    }

    /// Adds one that is not there.
    fn push(&mut self, stored: AdmittedList) {
        let Entries { crls, by_issuer } = Arc::make_mut(&mut self.entries);
        by_issuer
            .entry(stored.issuer.clone())
            .or_default()
            .push(crate::model::CrlIndex(crls.len()));
        crls.push(stored);
    }

    /// Parses one `X509 CRL` with [`ParseBudget::STANDARD`] and applies [`Self::add`].
    pub fn add_pem(&mut self, pem: &str) -> Result<(), CrlError> {
        self.add_pem_with_budget(pem, ParseBudget::STANDARD)
    }

    /// Like [`Self::add_pem`] with explicit document limits.
    pub fn add_pem_with_budget(&mut self, pem: &str, budget: ParseBudget) -> Result<(), CrlError> {
        let crl = CertificateRevocationList::from_pem_with_budget(pem, budget)?;
        self.add(crl)
    }

    /// Adds each admissible `X509 CRL` block with [`ParseBudget::STANDARD`].
    /// Other CRL formats and uncertain damage are reported. Unrelated blocks are ignored.
    /// Damaged boundaries are reported even if the label cannot be determined.
    /// Returns [`PemCrlsError`] if no CRL was admitted, leaving the store unchanged.
    pub fn add_all_pem(&mut self, pem: &str) -> Result<PemCrls, PemCrlsError> {
        self.add_all_pem_with_budget(pem, ParseBudget::STANDARD)
    }

    /// Like [`Self::add_all_pem`] with limits per decoded list. Bound the
    /// bundle text separately, including whitespace and unrelated blocks.
    pub fn add_all_pem_with_budget(
        &mut self,
        pem: &str,
        budget: ParseBudget,
    ) -> Result<PemCrls, PemCrlsError> {
        use straumr_crypto::der::{self, PemLabel};
        let before = self.len();
        let mut report = PemCrls {
            accepted: 0,
            loaded: 0,
            skipped: Vec::new(),
        };
        for (index, block) in crate::x509::bundle::Candidates::crls(pem) {
            let invalid = |cause| CrlError::from(der::Error::from(cause));
            let added = block.decoded_len().map_err(invalid).and_then(|len| {
                budget.der(len)?;
                let der = block.decode_as(PemLabel::X509Crl).map_err(invalid)?;
                self.add_der_with_budget(der, budget)
            });
            match added {
                Ok(()) => report.accepted += 1,
                Err(error) => report.skipped.push(crate::SkippedPem {
                    index,
                    reason: error,
                }),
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
    use crate::issue::fixtures::CrlFixture;
    use crate::x509::{CertSigner, DistinguishedName, Time};

    #[test]
    fn add_der_and_lookup_by_issuer() {
        let key = straumr_test_crypto::rsa_test_key_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let mut b = CrlFixture::new(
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
        store.add(crl.clone()).unwrap();
        assert_eq!(store.len(), 1);
        let old = store.clone();
        let der = crl.to_der().to_vec();
        let limits = CrlLimits {
            lists: 1,
            bytes: der.len(),
            budget: ParseBudget::STANDARD,
        };
        assert_eq!(
            store.refresh([der.clone(), der.clone()], limits, |_, _| true),
            Err(CrlRefreshError::Count {
                index: crate::CrlInputIndex(1)
            })
        );
        assert_eq!(
            store.refresh(
                [der.clone(), der.clone()],
                CrlLimits { lists: 2, ..limits },
                |_, _| true
            ),
            Err(CrlRefreshError::Bytes {
                index: crate::CrlInputIndex(1)
            })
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
            [crate::SkippedPem {
                index: crate::PemIndex(1),
                ..
            }]
        ));
        let broken = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END OTHER-----\n";
        let mixed = bundle
            .add_all_pem(&alloc::format!("{other}{broken}{pem}{bad}"))
            .unwrap();
        assert_eq!(
            mixed.skipped.iter().map(|s| s.index.0).collect::<Vec<_>>(),
            [0, 2]
        );
        let error = bundle.add_all_pem(bad).unwrap_err();
        assert_eq!(error.skipped.len(), 1);
        assert!(core::error::Error::source(&error).unwrap().is::<CrlError>());
        assert!(bundle.add_all_pem(other).unwrap_err().skipped.is_empty());
        assert_eq!(bundle.len(), 1);
        let mut emptied = store.clone();
        emptied.retain(|_| false);
        assert!(emptied.is_empty());
        assert_eq!(store.len(), 1);

        let dn_der = dn.to_der();
        let Coverage::Lists(lists) = Lists::of(&store)
            .coverage(
                &crate::x509::Name::from_der(&dn_der).unwrap(),
                KeyUsage::Absent,
            )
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
            Lists::of(&store).coverage(&crate::x509::Name::from_der(&dn_der).unwrap(), forbidden),
            Err(CertificateReason::MissingKeyUsage(KeyUsageBit::CrlSign))
        ));
        // A usage restriction is irrelevant without a matching list.
        let other = DistinguishedName::common_name("nope").to_der();
        assert!(matches!(
            Lists::of(&store).coverage(&crate::x509::Name::from_der(&other).unwrap(), forbidden),
            Ok(Coverage::NotRequested)
        ));
    }

    /// A staple counts beside the configured lists and after them, for its own issuer alone,
    /// and not at all if it is one of them.
    #[test]
    fn a_staple_counts_beside_the_configured_lists() {
        let key = straumr_test_crypto::rsa_test_key_a();
        let list = |issuer: &DistinguishedName, year| {
            let (from, to) = (
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(year, 1, 1, 0, 0, 0),
            );
            let list = CrlFixture::new(issuer, 1.into(), from, to).unwrap();
            list.sign(&CertSigner::Rsa(&key)).unwrap()
        };
        let [ours, other] = ["ours", "other"].map(DistinguishedName::common_name);
        let configured = |lists: &[&CertificateRevocationList]| {
            let mut store = CrlStore::new();
            for &list in lists {
                store.add(list.clone()).unwrap();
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
                    .entry(IssuerName::from(list.issuer()))
                    .or_default()
                    .push(crate::model::CrlIndex(index));
            }
            assert_eq!(model, store.entries.by_issuer);
        }
        let (own, stapled) = (
            |i| PkiCrl::Configured(crate::model::CrlIndex(i)),
            PkiCrl::Stapled,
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
            let found = match lists
                .coverage(
                    &crate::x509::Name::from_der(&ours.to_der()).unwrap(),
                    KeyUsage::Absent,
                )
                .unwrap()
            {
                Coverage::NotRequested => Vec::new(),
                Coverage::Lists(found) => found.map(|(id, list, _)| (id, list)).collect(),
            };
            assert!(
                found
                    .iter()
                    .copied()
                    .eq(expected.iter().map(|(id, list)| (*id, list.inspected()))),
                "{found:?}"
            );
            // Whoever may not sign lists is at fault only if there is one.
            let forbidden = KeyUsage::Present(crate::x509::KeyUsageBits::KEY_CERT_SIGN);
            let refused = lists
                .coverage(
                    &crate::x509::Name::from_der(&ours.to_der()).unwrap(),
                    forbidden,
                )
                .is_err();
            assert_eq!(refused, !expected.is_empty());
        }
    }

    /// A list is found under every spelling of its issuer's name, and under no
    /// other name.
    #[test]
    fn lookup_does_not_depend_on_the_spelling_of_a_name() {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
        let key = straumr_test_crypto::rsa_test_key_a();
        let dn = DistinguishedName::common_name("crl-store-test");
        let crl = CrlFixture::new(
            &dn,
            1.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap()
        .sign(&CertSigner::Rsa(&key))
        .unwrap();
        let mut store = CrlStore::new();
        store.add(crl).unwrap();
        for (string, cn, known) in [
            (tag::UTF8_STRING, "crl-store-test", true),
            (tag::PRINTABLE_STRING, "crl-store-test", true),
            (tag::UTF8_STRING, "CRL-Store-Test ", true),
            (tag::UTF8_STRING, "crl-store-tests", false),
        ] {
            let attribute = [
                encode_oid(crate::x509::oid::COMMON_NAME),
                encode_string(straumr_crypto::der::tag::TextTag::new(string).unwrap(), cn),
            ];
            let rdn = encode_tlv(tag::Tag::SET, &encode_sequence(&attribute.concat()));
            let name = encode_sequence(&rdn);
            let found = Lists::of(&store)
                .coverage(
                    &crate::x509::Name::from_der(&name).unwrap(),
                    KeyUsage::Absent,
                )
                .unwrap();
            assert_eq!(matches!(found, Coverage::Lists(_)), known, "{cn:?}");
        }
    }

    #[test]
    fn unreadable_parameters_are_refused_before_the_store_changes() {
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let name = DistinguishedName::common_name("parameters");
        let key = straumr_test_crypto::rsa_test_key_a();
        let signer = CertSigner::Rsa(&key);
        let list = CrlFixture::new(&name, 1.into(), at, at)
            .unwrap()
            .sign(&signer)
            .unwrap();
        // Replace the NULL in both PKCS#1 identifiers by an empty OCTET STRING.
        let algorithm = signer.algorithm().algorithm_identifier();
        let mut der = list.to_der().to_vec();
        let positions: Vec<_> = der
            .windows(algorithm.len())
            .enumerate()
            .filter_map(|(i, window)| (window == algorithm.as_slice()).then_some(i))
            .collect();
        assert_eq!(positions.len(), 2);
        for i in positions {
            der[i + algorithm.len() - 2] = straumr_crypto::der::tag::OCTET_STRING;
        }
        let inspected = CrlInspection::from_der(der.clone()).unwrap();
        let cause = inspected.check_admission().unwrap_err();
        assert!(matches!(cause, CrlError::InvalidAlgorithm(_)));
        let mut store = CrlStore::new();
        store.add(list.clone()).unwrap();
        assert_eq!(
            inspected.into_list().and_then(|list| store.add(list)),
            Err(cause.clone())
        );
        assert_eq!(store.add_der(der), Err(cause));
        assert!(store.iter().eq([&list]));
    }

    #[test]
    fn each_load_checks_the_selected_document_budget() {
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let name = DistinguishedName::common_name("budget");
        let mut list = CrlFixture::new(&name, 1.into(), at, at).unwrap();
        list.revoke(1u64.into(), at, None);
        let key = straumr_test_crypto::rsa_test_key_a();
        let crl = list.sign(&CertSigner::Rsa(&key)).unwrap();
        let der = crl.to_der();
        let pem = crl.to_pem();
        let bytes = der.len();
        let mut store = CrlStore::new();
        let exact = ParseBudget { bytes, records: 1 };
        for (budget, limit) in [
            (
                ParseBudget { bytes, records: 0 },
                crate::x509::DocumentLimit::Records(0),
            ),
            (
                ParseBudget {
                    bytes: bytes - 1,
                    ..exact
                },
                crate::x509::DocumentLimit::DerBytes(bytes - 1),
            ),
        ] {
            let cause = CrlError::Invalid(crate::x509::Error::DocumentLimit(limit));
            let refused = cause.clone();
            assert_eq!(
                store.add_der_with_budget(der.to_vec(), budget),
                Err(refused.clone())
            );
            assert_eq!(
                store.add_pem_with_budget(&pem, budget),
                Err(refused.clone())
            );
            let error = store.add_all_pem_with_budget(&pem, budget).unwrap_err();
            assert_eq!(
                error.skipped,
                [crate::SkippedPem {
                    index: crate::PemIndex(0),
                    reason: refused
                }]
            );
            let limits = CrlLimits {
                lists: 1,
                bytes,
                budget,
            };
            assert_eq!(
                store.refresh([der.to_vec()], limits, |_, _| panic!("not admitted")),
                Err(CrlRefreshError::List {
                    index: crate::CrlInputIndex(0),
                    cause
                })
            );
            assert!(store.is_empty());
        }
        for budget in [exact, ParseBudget::LARGE_CRL] {
            store.add_der_with_budget(der.to_vec(), budget).unwrap();
            store.add_pem_with_budget(&pem, budget).unwrap();
            let report = store.add_all_pem_with_budget(&pem, budget).unwrap();
            assert_eq!((report.accepted, report.loaded), (1, 0));
            let limits = CrlLimits {
                lists: 1,
                bytes,
                budget,
            };
            store.refresh([der.to_vec()], limits, |_, _| true).unwrap();
            assert!(store.iter().eq([&crl]));
        }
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
