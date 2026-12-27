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
    /// Per certificatePolicies or policyMappings extension, and so for the policies that a
    /// path can come to: no certificate adds more than it has.
    pub policy_entries: usize,
    /// Bounds quadratic duplicate detection in every list of extensions.
    pub extensions: usize,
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
    extensions: 64,
};
