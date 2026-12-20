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
pub(crate) use verify::{LeafIssuer, verify_chain_with_crls_verified};
pub(crate) const MAX_CERTIFICATE_ENTRIES: usize = 64;
#[allow(unused_imports)]
pub(crate) use policy::PolicyOptions;
#[allow(unused_imports)]
pub use store::RootCertStore;
#[allow(unused_imports)]
pub(crate) use verify::{
    ChainPurpose, cert_key, is_ip_literal, is_self_signed, platform_leaf, reference_name, spki_key,
    verify_chain, verify_chain_for_purpose, verify_chain_with_crls,
    verify_chain_with_crls_for_purpose, verify_chain_with_policy, verify_client_chain,
    verify_hostname,
};
