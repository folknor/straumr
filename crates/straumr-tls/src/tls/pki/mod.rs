//! TLS PKI: trust anchors and certificate-chain verification.

use crate::x509::limits::VERIFY_LIMITS;

mod crls;
mod ocsp;
mod policy;
mod public_suffix;
mod search;
mod store;
mod verify;

#[allow(unused_imports)]
pub use crls::CrlStore;
#[allow(unused_imports)]
pub(crate) use ocsp::check_stapled_ocsp_for_issuer;
pub use public_suffix::is_public_suffix;
pub(crate) use verify::{LeafIssuer, check_signature_policy, verify_chain_with_crls_verified};
pub(crate) const MAX_CERTIFICATE_ENTRIES: usize = VERIFY_LIMITS.certificates;
#[allow(unused_imports)]
pub(crate) use policy::PolicyOptions;
#[allow(unused_imports)]
pub use store::RootCertStore;
#[allow(unused_imports)]
pub(crate) use verify::{
    ChainPurpose, cert_key, is_ip_literal, is_self_signed, platform_leaf, reference_name, spki_key,
    verification_time, verify_chain_with_crls, verify_chain_with_crls_for_purpose,
    verify_client_chain, verify_hostname,
};

/// Bounds on the unordered peer pool, shared by both verifiers.
pub(crate) fn check_chain_size(chain: &[alloc::vec::Vec<u8>]) -> Result<(), crate::tls::Error> {
    if chain.is_empty() {
        return Err(crate::tls::Error::BadCertificate);
    }
    if chain.len() > MAX_CERTIFICATE_ENTRIES
        || chain
            .iter()
            .any(|cert| cert.len() > VERIFY_LIMITS.certificate_bytes)
        || chain.iter().map(alloc::vec::Vec::len).sum::<usize>() > VERIFY_LIMITS.chain_bytes
    {
        return Err(crate::tls::Error::PathLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::Error;
    use alloc::vec;

    #[test]
    fn peer_pool_bounds_are_inclusive() {
        assert_eq!(check_chain_size(&[]), Err(Error::BadCertificate));
        let mut pool = vec![vec![0]; 64];
        check_chain_size(&pool).unwrap();
        pool.push(vec![0]);
        assert_eq!(check_chain_size(&pool), Err(Error::PathLimit));

        let mut pool = vec![vec![0; 128 * 1024]; 4];
        check_chain_size(&pool).unwrap();
        pool[0].push(0);
        assert_eq!(check_chain_size(&pool[..1]), Err(Error::PathLimit));
        pool[0].pop();
        pool.push(vec![0]);
        assert_eq!(check_chain_size(&pool), Err(Error::PathLimit));
    }
}
