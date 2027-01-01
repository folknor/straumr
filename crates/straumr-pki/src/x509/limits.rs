//! What is read of one X.509 document, and what is compared of its names. The signature policy, the
//! search for a path, the loading of roots and the verifier of the system have limits of their own,
//! in the `limits.rs` of each. In this crate any other constant that is a number comes from a format
//! or a system (`brokkr.toml` checks).
use super::{DocumentLimit, Error};
use alloc::vec::Vec;
use straumr_crypto::der::{PemLabel, pem_decode};

/// Entries in one policy or mapping list.
pub(super) const POLICY_ENTRIES: usize = 256;
/// Caps quadratic duplicate detection in one extension list.
pub(super) const EXTENSIONS: usize = 64;

/// SCTs in one list. The public name is [`MAX_SCTS`](super::MAX_SCTS).
pub(super) const SCTS: usize = 32;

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

/// Attributes of one RDN that are paired off in a comparison. Nothing is refused for having
/// more: two RDNs of the same larger size count as names that cannot be compared, so they match
/// where a match refuses and not where it permits.
pub(super) const RDN_ATTRIBUTES: usize = 8;

/// What one CRL or OCSP response may take. Bound acquisition separately.
///
/// The PEM envelope, with its white space, may take twice the DER allowance plus 128 bytes.
/// Records are the entries of a CRL, and the rows and the certificates of an OCSP response together.
/// Certificates and certification requests are always held to the bytes of
/// [`STANDARD`](Self::STANDARD), and have fixed limits of their own on what is in them
/// ([`ParseLimit`](super::ParseLimit)).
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

    /// Whether DER of this length may be read.
    pub(crate) fn der(self, len: usize) -> Result<(), Error> {
        if len > self.bytes {
            return Err(Error::DocumentLimit(DocumentLimit::DerBytes(self.bytes)));
        }
        Ok(())
    }

    /// Whether as many as `count` records may be read, which includes the next one.
    pub(super) fn record(self, count: usize) -> Result<(), Error> {
        if count > self.records {
            return Err(Error::DocumentLimit(DocumentLimit::Records(self.records)));
        }
        Ok(())
    }

    /// The DER in the PEM text of one document. [`Self::der`] remains to be asked about it, which
    /// every reader of DER does first.
    ///
    /// This is all that the readers of PEM have in common, so it is a function and not a trait
    /// of documents: each kind has its own errors, and a CRL and an OCSP response a budget.
    pub(super) fn pem(self, text: &str, label: PemLabel) -> Result<Vec<u8>, Error> {
        let envelope = self.bytes.saturating_mul(2).saturating_add(128);
        if text.len() > envelope {
            return Err(Error::DocumentLimit(DocumentLimit::PemBytes(envelope)));
        }
        Ok(pem_decode(text, label)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_budget_boundaries() {
        use DocumentLimit::*;
        let budget = ParseBudget {
            bytes: 5,
            records: 3,
        };
        let refused = |limit| Err(Error::DocumentLimit(limit));
        assert_eq!(budget.der(5), Ok(()));
        assert_eq!(budget.der(6), refused(DerBytes(5)));
        assert_eq!(budget.record(3), Ok(()));
        assert_eq!(budget.record(4), refused(Records(3)));
        let label = PemLabel::X509Crl;
        let text = straumr_crypto::der::pem_encode(label, &[7; 5]);
        let padded = |len: usize| text.clone() + &"\n".repeat(len - text.len());
        assert_eq!(budget.pem(&padded(138), label).unwrap(), [7; 5]);
        assert_eq!(
            budget.pem(&padded(139), label).unwrap_err(),
            Error::DocumentLimit(PemBytes(138))
        );
        let most = ParseBudget {
            bytes: usize::MAX,
            records: 0,
        };
        assert_eq!(most.pem(&text, label).unwrap(), [7; 5]);
    }
}
