//! Fixed bounds for X.509 parsing and path verification. The peer pool
//! limits also apply before platform verification. TLS framing can impose
//! tighter bounds before a chain ever reaches a verifier.

pub(crate) struct VerifyLimits {
    pub certificates: usize,
    pub certificate_bytes: usize,
    pub chain_bytes: usize,
    pub signatures: usize,
    pub expansions: usize,
    pub closures: usize,
    pub depth: usize,
    pub comparisons: usize,
    /// Larger RDNs are undecodable for exhaustive attribute pairing.
    pub rdn_attributes: usize,
    /// Per certificatePolicies or policyMappings extension. Bounds the
    /// fan-out before the policy tree cap applies.
    pub policy_entries: usize,
    /// Includes the root and all rows, including mapped siblings.
    pub policy_nodes: usize,
    /// Bound quadratic duplicate detection in certificates and CSRs.
    pub certificate_extensions: usize,
    /// Per CRL and per revoked entry.
    pub crl_extensions: usize,
}

pub(crate) const VERIFY_LIMITS: VerifyLimits = VerifyLimits {
    certificates: 64,
    certificate_bytes: 128 * 1024,
    chain_bytes: 512 * 1024,
    signatures: 64,
    expansions: 512,
    closures: 32,
    depth: 10,
    comparisons: 100_000,
    rdn_attributes: 8,
    policy_entries: 256,
    // Same policy tree ceiling as OpenSSL after CVE-2023-0464.
    policy_nodes: 1000,
    certificate_extensions: 64,
    crl_extensions: 32,
};
