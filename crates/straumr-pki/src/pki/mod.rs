//! PKI: trust anchors and certificate-chain verification.

pub(crate) mod limits;
pub(crate) mod ocsp;
pub(crate) mod profile;
pub(crate) use limits::VERIFY_LIMITS;

/// A nonempty certificate list in presentation order, leaf first.
/// Entries are the original DER bytes. Construction asserts no trust or path
/// ordering beyond that supplied by the sender. Path validation produces its
/// own selected path.
///
/// Clones share the entries. `Debug` tells their number and not what is in them: a certificate
/// can say who a client is.
#[derive(Clone, PartialEq, Eq)]
pub struct CertChain(alloc::sync::Arc<ChainData>);

#[derive(Clone, PartialEq, Eq)]
struct ChainData {
    certificates: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    responses: alloc::collections::BTreeMap<crate::OcspIndex, alloc::vec::Vec<u8>>,
}

/// One certificate as a peer sends it, for [`CertChain::presented`].
pub struct PresentedEntry<'a> {
    /// The original bytes.
    pub der: &'a [u8],
    /// The DER of the OCSP response that came with this entry.
    pub response: Option<alloc::vec::Vec<u8>>,
}

impl core::fmt::Debug for CertChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertChain")
            .field("certificates", &self.0.certificates.len())
            .finish()
    }
}

#[cfg(test)]
impl CertChain {
    pub(crate) fn with_responses(&self, responses: &[Option<alloc::vec::Vec<u8>>]) -> Self {
        assert!(responses.len() <= self.as_slice().len());
        Self::presented(
            self.as_slice()
                .iter()
                .enumerate()
                .map(|(i, der)| PresentedEntry {
                    der,
                    response: responses.get(i).cloned().flatten(),
                })
                .collect(),
        )
        .unwrap()
    }
}
impl CertChain {
    /// An empty Certificate message means no chain was presented.
    pub fn new(entries: alloc::vec::Vec<alloc::vec::Vec<u8>>) -> Option<Self> {
        (!entries.is_empty()).then(|| {
            Self(
                ChainData {
                    certificates: entries,
                    responses: Default::default(),
                }
                .into(),
            )
        })
    }

    /// The chain with the stapled responses, in the order in which it was sent. `None` if there is
    /// no entry. Only the entry being inserted can supply a response for its position.
    pub fn presented(entries: alloc::vec::Vec<PresentedEntry<'_>>) -> Option<Self> {
        let mut certificates = alloc::vec::Vec::with_capacity(entries.len());
        let mut responses = alloc::collections::BTreeMap::new();
        for entry in entries {
            if let Some(response) = entry.response {
                responses.insert(crate::OcspIndex(certificates.len()), response);
            }
            certificates.push(entry.der.to_vec());
        }
        (!certificates.is_empty()).then(|| {
            Self(
                ChainData {
                    certificates,
                    responses,
                }
                .into(),
            )
        })
    }
    /// The same chain with this OCSP response for the leaf, as TLS 1.2 sends it. It replaces an
    /// earlier one.
    #[must_use]
    pub fn with_leaf_response(mut self, response: alloc::vec::Vec<u8>) -> Self {
        alloc::sync::Arc::make_mut(&mut self.0)
            .responses
            .insert(crate::OcspIndex(0), response);
        self
    }
    /// The OCSP response that came with this entry. Nothing has been checked of it.
    pub fn ocsp_response(&self, index: crate::OcspIndex) -> Option<&[u8]> {
        self.0.responses.get(&index).map(alloc::vec::Vec::as_slice)
    }

    /// The leaf certificate.
    pub fn leaf(&self) -> &[u8] {
        &self.0.certificates[0]
    }

    /// All entries, including the leaf.
    pub fn as_slice(&self) -> &[alloc::vec::Vec<u8>] {
        &self.0.certificates
    }
}

#[cfg(feature = "system-trust")]
pub(crate) mod bounded;
mod crls;
mod distrust;
mod error;
mod identity;
mod issuers;
mod judgement;
mod keys;
pub(crate) mod name_constraints;
mod origin;
#[cfg(feature = "system-trust")]
mod platform_staples;
mod policy;
mod presentation;
pub(crate) use presentation::Presentation;
mod revocation;

pub(super) mod search;
mod store;
#[cfg(test)]
mod test_support;
mod verify;

pub use crls::StapledCrl;
pub use crls::{CrlInputIndex, CrlLimits, CrlRefreshError, CrlStore, PemCrls, PemCrlsError};
pub use distrust::DistrustList;
pub(crate) use error::Fault;
pub use error::{
    CertificateReason, CertificateRejection, CrlSkips, NameForm, OcspRefusal, PathLimit, StoreError,
};
pub use identity::registry_suffix;
pub use issuers::ChainRules;
pub use issuers::IssuerPolicy;
pub use judgement::Judgement;
#[doc(hidden)]
pub const MAX_CERTIFICATE_ENTRIES: usize = VERIFY_LIMITS.certificates;
pub(crate) use origin::Origin;
#[cfg(feature = "system-trust")]
pub(crate) use platform_staples::StapleChecks;
#[cfg(feature = "system-trust")]
pub(crate) use revocation::Pair;
#[cfg(any(feature = "system-trust", all(test, feature = "webpki-roots")))]
pub(crate) use store::RootInput;
#[cfg(feature = "system-trust")]
pub(crate) use store::TrustAnchor;
pub use store::{Admission, RootCertStore};
pub use verify::CertificatePolicyRef;
#[cfg(test)]
pub(crate) use verify::is_self_signed;
#[cfg(feature = "system-trust")]
pub(crate) use verify::supplied_path;
pub use verify::{CertificatePolicy, VerifiedPath};
pub(crate) use verify::{JudgedLeaf, LeafSource, decode_peer, platform_leaf};
use verify::{verify_client, verify_server};

/// A known count is checked first. A streaming decoder charges the
/// prospective count before each entry. Within the count, check individual
/// size and then running total in wire order, before any copy.
#[derive(Default)]
pub(crate) struct PoolMeter {
    count: usize,
    bytes: usize,
}

impl PoolMeter {
    /// For an already assembled pool, reject an excess count before
    /// looking at any entry. The position is in the peer presentation,
    /// even for paths built elsewhere.
    pub(crate) fn check<'a>(
        entries: impl Iterator<Item = &'a alloc::vec::Vec<u8>> + Clone,
        position: impl Fn(usize, &[u8]) -> Option<crate::ChainIndex>,
    ) -> Result<(), Fault> {
        let mut meter = Self::default();
        meter.room(entries.clone().count())?;
        for (i, cert) in entries.enumerate() {
            meter.charge(cert.len(), || position(i, cert))?;
        }
        Ok(())
    }

    pub(crate) fn room(&self, more: usize) -> Result<(), Fault> {
        if more > MAX_CERTIFICATE_ENTRIES - self.count {
            return Err(CertificateReason::Limit(PathLimit::CertificateCount).into());
        }
        Ok(())
    }
    pub(crate) fn charge(
        &mut self,
        len: usize,
        position: impl FnOnce() -> Option<crate::ChainIndex>,
    ) -> Result<(), Fault> {
        self.room(1)?;
        if len > VERIFY_LIMITS.certificate_bytes {
            return Err(Fault::at(
                CertificateReason::Limit(PathLimit::CertificateBytes),
                position(),
            ));
        }
        if len > VERIFY_LIMITS.chain_bytes - self.bytes {
            return Err(CertificateReason::Limit(PathLimit::ChainBytes).into());
        }
        self.count += 1;
        self.bytes += len;
        Ok(())
    }
}

fn check_chain_size(chain: &[alloc::vec::Vec<u8>]) -> Result<(), Fault> {
    if chain.is_empty() {
        return Err(CertificateReason::Missing.into());
    }
    check_limits(chain)
}

fn check_limits(chain: &[alloc::vec::Vec<u8>]) -> Result<(), Fault> {
    PoolMeter::check(chain.iter(), |i, _| Some(crate::ChainIndex(i)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn certificate_list_preserves_presentation_order() {
        assert!(CertChain::new(vec![]).is_none());
        let entries = vec![vec![3], vec![1], vec![2]];
        let chain = CertChain::new(entries.clone()).unwrap();
        assert_eq!(chain.leaf(), &[3]);
        assert_eq!(chain.as_slice(), entries);
    }

    #[test]
    fn clones_of_a_chain_share_it_and_tell_nobody_what_it_says() {
        let chain = CertChain::new(vec![vec![77; 9], vec![1]])
            .unwrap()
            .with_responses(&[None, Some(vec![88; 10])]);
        let shared = chain.clone();
        let place = chain.as_slice().as_ptr();
        drop(chain);
        assert_eq!(shared.as_slice().as_ptr(), place);
        assert_eq!(shared.as_slice(), [vec![77; 9], vec![1]]);
        assert_eq!(
            shared.ocsp_response(crate::OcspIndex(1)),
            Some([88; 10].as_slice())
        );
        let told = alloc::format!("{shared:?}");
        assert_eq!(told, "CertChain { certificates: 2 }");
    }

    #[test]
    fn peer_pool_bounds_are_inclusive() {
        let mut mixed = vec![vec![]; MAX_CERTIFICATE_ENTRIES + 1];
        mixed[0] = vec![0; VERIFY_LIMITS.certificate_bytes + 1];
        assert_eq!(
            check_chain_size(&mixed),
            Err(CertificateReason::Limit(PathLimit::CertificateCount).into())
        );
        let mut copied = 0;
        let mut meter = PoolMeter::default();
        for size in [1, VERIFY_LIMITS.certificate_bytes + 1] {
            if meter.charge(size, || None).is_err() {
                break;
            }
            copied += 1;
        }
        assert_eq!(copied, 1);

        assert_eq!(
            check_chain_size(&[]),
            Err(CertificateReason::Missing.into())
        );
        let mut pool = vec![vec![0]; VERIFY_LIMITS.certificates];
        check_chain_size(&pool).unwrap();
        pool.push(vec![0]);
        assert_eq!(
            check_chain_size(&pool),
            Err(CertificateReason::Limit(PathLimit::CertificateCount).into())
        );

        let mut pool = [vec![0; VERIFY_LIMITS.certificate_bytes]];
        check_chain_size(&pool).unwrap();
        pool[0].push(0);
        assert_eq!(
            check_chain_size(&pool),
            Err(Fault::at(
                CertificateReason::Limit(PathLimit::CertificateBytes),
                crate::ChainIndex(0)
            ))
        );

        // The last certificate need not fill its individual allowance.
        let mut pool: vec::Vec<_> = (0..VERIFY_LIMITS.chain_bytes)
            .step_by(VERIFY_LIMITS.certificate_bytes)
            .map(|start| {
                let remaining = VERIFY_LIMITS.chain_bytes - start;
                vec![0; remaining.min(VERIFY_LIMITS.certificate_bytes)]
            })
            .collect();
        check_chain_size(&pool).unwrap();
        pool.push(vec![0]);
        assert_eq!(
            check_chain_size(&pool),
            Err(CertificateReason::Limit(PathLimit::ChainBytes).into())
        );
    }
}

mod check;
pub use check::{
    ChainBudget, Checked, ClientPurpose, DelegateKey, DelegateLeaf, ServerPurpose, UncheckedKey,
};
#[doc(hidden)]
pub const MAX_SIGNATURE_CHECKS: usize = VERIFY_LIMITS.signatures;
#[doc(hidden)]
pub const MAX_CERTIFICATE_BYTES: usize = VERIFY_LIMITS.certificate_bytes;
#[doc(hidden)]
pub const MAX_CHAIN_BYTES: usize = VERIFY_LIMITS.chain_bytes;
