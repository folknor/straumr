//! What is chosen about trust: the bounds of parsing X.509 and of verifying a path, and the
//! sizes and times of what goes with that, such as revocation and the roots of the system. In
//! `x509/`, `tls/pki/`, `system/`, `roots.rs` and `roots/` any other constant that is a number
//! comes from a format or a system (`brokkr.toml` checks). What a connection may take is in
//! `tls/limits.rs`, with the relations between the two, and the sizes of keys are up to the
//! signature policy.

#[cfg(all(windows, feature = "system-trust"))]
use core::time::Duration;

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

// One certificate of the largest size is no reason to refuse a chain for its bytes.
const _: () = assert!(VERIFY_LIMITS.certificate_bytes <= VERIFY_LIMITS.chain_bytes);

/// SCTs in one list. The public name is [`MAX_SCTS`](super::MAX_SCTS).
pub(crate) const SCTS: usize = 32;

/// Seconds that an OCSP response without `nextUpdate` counts for, unless its caller says
/// otherwise. The public name is
/// [`DEFAULT_MAX_AGE`](super::OcspCheckOptions::DEFAULT_MAX_AGE).
pub(crate) const OCSP_MAX_AGE: u64 = 24 * 60 * 60;

/// The time that Windows has for fetching revocation data, for all certificates together. It
/// is not one for the whole verification.
#[cfg(all(windows, feature = "system-trust"))]
pub(crate) const REVOCATION_FETCH: Duration = Duration::from_secs(5);

/// Bound the input iterator even if every certificate is a duplicate.
#[cfg(feature = "system-trust")]
pub(crate) const EXTRA_ROOTS: usize = 4096;

/// A bundle of the system's roots.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) const ROOT_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
/// One file in a directory of roots that are named by their hash.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) const HASHED_ROOT_BYTES: u64 = 1024 * 1024;

/// So many details one search may tell. The peer chooses what there is to tell. The search
/// itself goes on.
pub(crate) const DETAILS: usize = 32;

/// Reserve a small batch for multi-extension certificates to avoid growing
/// the list repeatedly. The first entry lives inline.
pub(super) const EXTENSION_RESERVE: usize = 16;

// RFC 5280 wire widths, independent of the path search budget. Issuance
// counts the INTEGER sign pad. On input allow the same number of magnitude
// octets even if the INTEGER has an additional sign pad.
pub(super) const INTEGER_OCTETS: usize = 20;
pub(super) const MAGNITUDE_OCTETS: usize = INTEGER_OCTETS;

/// Bound normalization and duplicate detection for caller-supplied host
/// lists. A repeated input still costs one normalization.
pub(super) const HOSTS: usize = 4096;

/// Default verification profile. CT logs and key generation have their own floors.
pub(crate) const DEFAULT_MIN_RSA_BITS: u32 = 2048;
/// All generated key sizes must fit this verification ceiling.
pub(crate) const MAX_RSA_BITS: u32 = 8192;

/// Aggregate work across the bundle and every selected directory.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) const ROOT_LOAD_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) const ROOT_LOAD_ENTRIES: usize = 65_536;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) const ROOT_LOAD_CERTIFICATES: usize = 16_384;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) const ROOT_LOAD_DETAILS: usize = 64;

/// Per-document admission limits. Bound acquisition separately. The PEM
/// envelope (including whitespace) may take twice the DER allowance plus
/// 128 bytes. Record limits count CRL entries, OCSP rows and embedded
/// certificates together, or requested extensions in a CSR. Certificate
/// inspection stays lazy with separate fixed limits on its extension lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseBudget {
    pub bytes: usize,
    pub records: usize,
}

impl ParseBudget {
    pub const STANDARD: Self = Self {
        bytes: 16 * 1024 * 1024,
        records: 262_144,
    };
    pub const LARGE_CRL: Self = Self {
        bytes: 256 * 1024 * 1024,
        records: 4_194_304,
    };

    pub(super) fn admit(self, bytes: usize, records: usize) -> Result<(), super::Error> {
        if bytes > self.bytes || records > self.records {
            return Err(super::Error::DocumentLimit {
                bytes: self.bytes,
                records: self.records,
            });
        }
        Ok(())
    }

    pub(super) fn pem(self, text: &str) -> Result<(), super::Error> {
        if text.len() > self.bytes.saturating_mul(2).saturating_add(128) {
            return Err(super::Error::DocumentLimit {
                bytes: self.bytes,
                records: self.records,
            });
        }
        Ok(())
    }
}

#[test]
fn document_budget_boundaries() {
    let budget = ParseBudget {
        bytes: 5,
        records: 3,
    };
    assert!(budget.admit(5, 3).is_ok());
    assert!(budget.admit(6, 3).is_err());
    assert!(budget.admit(5, 4).is_err());
    assert!(budget.pem(&" ".repeat(138)).is_ok());
    assert!(budget.pem(&" ".repeat(139)).is_err());
}
