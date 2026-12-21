//! TLS PKI: trust anchors and certificate-chain verification.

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
pub(crate) const MAX_CERTIFICATE_ENTRIES: usize = 64;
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

/// Work limits for one verification. Search branches share the signature,
/// expansion and closure budgets. Each closure has its own policy-tree cap.
pub(super) struct PathBudget {
    signatures: usize,
    expansions: usize,
    closures: usize,
    depth: usize,
    policy_nodes: usize,
}

impl Default for PathBudget {
    fn default() -> Self {
        Self {
            signatures: 64,
            expansions: 512,
            closures: 32,
            depth: 10,
            // Policy mappings can multiply the leaf row at each level.
            // Cap the tree at the same size as OpenSSL after CVE-2023-0464.
            policy_nodes: 1000,
        }
    }
}

/// Bounds on the unordered peer pool, shared by both verifiers.
pub(crate) fn check_chain_size(chain: &[alloc::vec::Vec<u8>]) -> Result<(), crate::tls::Error> {
    const MAX_CERTIFICATE_BYTES: usize = 128 * 1024;
    const MAX_CHAIN_BYTES: usize = 512 * 1024;
    if chain.is_empty() {
        return Err(crate::tls::Error::BadCertificate);
    }
    if chain.len() > MAX_CERTIFICATE_ENTRIES
        || chain.iter().any(|cert| cert.len() > MAX_CERTIFICATE_BYTES)
        || chain.iter().map(alloc::vec::Vec::len).sum::<usize>() > MAX_CHAIN_BYTES
    {
        return Err(crate::tls::Error::PathLimit);
    }
    Ok(())
}

#[cfg(all(feature = "system-trust", any(windows, test)))]
pub(crate) use store::{anchor_ca, anchor_may_issue};
