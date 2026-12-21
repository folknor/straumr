//! TLS PKI: trust anchors and certificate-chain verification.

use crate::x509::limits::VERIFY_LIMITS;
use error::{Limit, PathError};

/// A nonempty TLS certificate list in presentation order, leaf first.
/// Entries are the original DER bytes. With raw public keys the sole entry
/// is the SPKI. Construction asserts no trust or path ordering beyond that
/// supplied by the sender. Path validation produces its own selected path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertChain(alloc::vec::Vec<alloc::vec::Vec<u8>>);

impl CertChain {
    /// An empty Certificate message means no chain was presented.
    pub fn new(entries: alloc::vec::Vec<alloc::vec::Vec<u8>>) -> Option<Self> {
        (!entries.is_empty()).then_some(Self(entries))
    }

    /// The leaf certificate or raw public key.
    pub fn leaf(&self) -> &[u8] {
        &self.0[0]
    }

    /// All entries, including the leaf.
    pub fn as_slice(&self) -> &[alloc::vec::Vec<u8>] {
        &self.0
    }

    /// Recover the original entries without copying them.
    pub fn into_vec(self) -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
        self.0
    }
}

mod crls;
mod error;
mod identity;
mod name_constraints;
mod policy;
mod revocation;
pub(super) mod search;
mod store;
#[cfg(test)]
mod test_support;
mod verify;

#[allow(unused_imports)]
pub use crls::CrlStore;
pub use error::StoreError;
pub use identity::is_public_suffix;
#[cfg(test)]
pub(crate) use identity::verify_hostname;
pub(crate) use identity::{is_ip_literal, reference_name};
#[allow(unused_imports)]
pub(crate) use revocation::check_stapled_ocsp_for_issuer;
pub(crate) use verify::LeafIssuer;
pub(crate) const MAX_CERTIFICATE_ENTRIES: usize = VERIFY_LIMITS.certificates;
#[allow(unused_imports)]
pub use store::RootCertStore;
#[allow(unused_imports)]
pub(crate) use verify::{is_self_signed, platform_leaf, verification_time};

/// Bounds on the unordered peer pool, shared by both verifiers.
pub(crate) fn check_chain_size(chain: &[alloc::vec::Vec<u8>]) -> Result<(), PathError> {
    if chain.is_empty() {
        return Err(PathError::Malformed);
    }
    if chain.len() > MAX_CERTIFICATE_ENTRIES {
        return Err(PathError::Limit(Limit::CertificateCount));
    }
    if chain
        .iter()
        .any(|cert| cert.len() > VERIFY_LIMITS.certificate_bytes)
    {
        return Err(PathError::Limit(Limit::CertificateBytes));
    }
    if chain.iter().map(alloc::vec::Vec::len).sum::<usize>() > VERIFY_LIMITS.chain_bytes {
        return Err(PathError::Limit(Limit::ChainBytes));
    }
    Ok(())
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
        assert_eq!(chain.into_vec(), entries);
    }

    #[test]
    fn peer_pool_bounds_are_inclusive() {
        assert_eq!(check_chain_size(&[]), Err(PathError::Malformed));
        let mut pool = vec![vec![0]; 64];
        check_chain_size(&pool).unwrap();
        pool.push(vec![0]);
        assert_eq!(
            check_chain_size(&pool),
            Err(PathError::Limit(Limit::CertificateCount))
        );

        let mut pool = vec![vec![0; 128 * 1024]; 4];
        check_chain_size(&pool).unwrap();
        pool[0].push(0);
        assert_eq!(
            check_chain_size(&pool[..1]),
            Err(PathError::Limit(Limit::CertificateBytes))
        );
        pool[0].pop();
        pool.push(vec![0]);
        assert_eq!(
            check_chain_size(&pool),
            Err(PathError::Limit(Limit::ChainBytes))
        );
    }
}
