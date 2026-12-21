//! TLS PKI: trust anchors and certificate-chain verification.

use crate::x509::limits::VERIFY_LIMITS;
use error::{Limit, PathError};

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
pub(crate) use identity::{is_ip_literal, reference_name, verify_hostname};
#[allow(unused_imports)]
pub(crate) use revocation::check_stapled_ocsp_for_issuer;
pub(crate) use verify::{LeafIssuer, verify_chain_with_crls_verified};
pub(crate) const MAX_CERTIFICATE_ENTRIES: usize = VERIFY_LIMITS.certificates;
#[allow(unused_imports)]
pub use store::RootCertStore;
#[allow(unused_imports)]
pub(crate) use verify::{
    cert_key, is_self_signed, platform_leaf, spki_key, verification_time, verify_client_chain,
};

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
