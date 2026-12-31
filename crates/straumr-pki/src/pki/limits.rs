/// The limits of the peer pool also apply before platform verification, and once more to the
/// path that a platform has chosen, which can have certificates that the peer did not send.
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
};

// One certificate of the largest size is no reason to refuse a chain for its bytes.
const _: () = assert!(VERIFY_LIMITS.certificate_bytes <= VERIFY_LIMITS.chain_bytes);

pub(crate) struct SignatureBudget(pub(crate) usize);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

impl From<Exhausted> for crate::OcspCheckError {
    fn from(_: Exhausted) -> Self {
        Self::SignatureLimit
    }
}

impl SignatureBudget {
    pub(crate) fn new() -> Self {
        Self(crate::pki::limits::VERIFY_LIMITS.signatures)
    }

    pub(crate) fn charge(&mut self) -> Result<(), Exhausted> {
        self.0 = self.0.checked_sub(1).ok_or(Exhausted)?;
        Ok(())
    }
}

/// Seconds that an OCSP response without `nextUpdate` counts for, unless its caller says
/// otherwise. The public name is
/// [`DEFAULT_MAX_AGE`](crate::OcspCheckOptions::DEFAULT_MAX_AGE).
pub(crate) const OCSP_MAX_AGE: u64 = 24 * 60 * 60;

pub(crate) const MAX_OWN_LINK_CHECKS: usize = 1024;
