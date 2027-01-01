//! Selection and numbering are independent of the consumer's admission policy.
use straumr_crypto::der::{CrlBoundary, PemBlock, PemBlocks, PemError, PemLabel, pem_blocks};

/// Zero-based position among candidates for this kind of document, including refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PemIndex(pub usize);
impl core::fmt::Display for PemIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// A candidate left out while loading a PEM bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedPem<E> {
    /// Its position among the candidates of the text, counting from 0.
    pub index: PemIndex,
    /// Why it was refused.
    pub reason: E,
}

impl<E: core::fmt::Display> core::fmt::Display for SkippedPem<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "#{}: {}", self.index, self.reason)
    }
}

#[derive(Clone, Copy)]
enum Family {
    Certificate,
    Crl,
}

/// Candidates in input order. The consumer can check the size before decoding.
pub struct Candidates<'a> {
    blocks: PemBlocks<'a>,
    family: Family,
    count: usize,
    other: Option<PemError>,
}

impl<'a> Candidates<'a> {
    pub fn certificates(text: &'a str) -> Self {
        Self {
            blocks: pem_blocks(text),
            family: Family::Certificate,
            count: 0,
            other: None,
        }
    }
    pub(crate) fn crls(text: &'a str) -> Self {
        Self {
            family: Family::Crl,
            ..Self::certificates(text)
        }
    }

    pub(crate) fn absence(&self) -> Option<PemError> {
        (self.count == 0).then(|| self.other.unwrap_or(PemError::NoBlock))
    }
}

impl<'a> Iterator for Candidates<'a> {
    type Item = (PemIndex, PemBlock<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        for block in self.blocks.by_ref() {
            let (wanted, label) = match self.family {
                Family::Certificate => (block.is_certificate(), PemLabel::Certificate),
                // A missed CRL can leave its
                // issuer unchecked, so report even unattributable damage.
                Family::Crl => (
                    block.crl_boundary() != CrlBoundary::Unrelated,
                    PemLabel::X509Crl,
                ),
            };
            if wanted {
                let index = PemIndex(self.count);
                self.count += 1;
                return Some((index, block));
            }
            if self.count == 0 && self.other.is_none() {
                self.other = block.decode_as(label).err();
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_definitely_unrelated_damage_is_free() {
        for (begin, end, counted) in [
            ("PRIVATE KEY", "RSA PRIVATE KEY", false),
            ("PRIVATE KEY", "PRIVATE K", true),
            ("PRIVATE KEY", "X509 CRL", true),
            ("X509 CRL", "PRIVATE KEY", true),
            ("VENDOR CRL", "VENDOR CRL", true),
            ("VENDOR", "VENDOR", false),
            ("", "", true),
        ] {
            let text = alloc::format!("-----BEGIN {begin}-----\n!\n-----END {end}-----\n");
            let mut candidates = Candidates::crls(&text);
            assert_eq!(
                candidates.next().map(|(i, block)| {
                    assert!(block.decode_as(PemLabel::X509Crl).is_err());
                    i
                }),
                counted.then_some(PemIndex(0)),
                "{text}"
            );
            assert!(candidates.next().is_none());
        }
        assert_eq!(
            Candidates::crls("-----BEGIN PRIVATE KEY-----\n!").count(),
            0
        );
        assert_eq!(Candidates::crls("-----BEGIN VENDOR-----\n!").count(), 1);
        let hidden = "-----BEGIN PRIVATE KEY-----\n!-----BEGIN X509 CRL-----\n";
        assert_eq!(Candidates::crls(hidden).count(), 1);
    }
}
