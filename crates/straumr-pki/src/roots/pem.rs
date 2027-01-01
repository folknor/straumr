//! Every certificate of a PEM text.
use crate::pki::{Admission, Origin};
use crate::{RootCertStore, StoreError};
use straumr_crypto::der::{self, PemError, PemLabel, pem_blocks};

/// Zero-based position among PEM certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PemIndex(pub usize);
impl core::fmt::Display for PemIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Only certificate blocks consume an index, even when decoding fails.
pub(super) struct Certificates<'a> {
    blocks: der::PemBlocks<'a>,
    count: usize,
    other: Option<PemError>,
}

impl<'a> Certificates<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            blocks: pem_blocks(text),
            count: 0,
            other: None,
        }
    }

    pub(super) fn no_certificate(&self) -> Option<PemError> {
        (self.count == 0).then(|| self.other.unwrap_or(PemError::NoBlock))
    }
}

impl Iterator for Certificates<'_> {
    type Item = (PemIndex, Result<alloc::vec::Vec<u8>, PemError>);

    fn next(&mut self) -> Option<Self::Item> {
        for block in self.blocks.by_ref() {
            if block.is_certificate() {
                let index = PemIndex(self.count);
                self.count += 1;
                return Some((index, block.decode_as(PemLabel::Certificate)));
            }
            if self.count == 0 && self.other.is_none() {
                self.other = block.decode_as(PemLabel::Certificate).err();
            }
        }
        None
    }
}

impl RootCertStore {
    /// Adds every certificate in a PEM text, as [`add_pem`](Self::add_pem) adds one: the CAs of
    /// an organisation, say. Blocks of other kinds, such as keys and CRLs, are passed over.
    ///
    /// A certificate that cannot be read or cannot be an anchor costs none of the others and is listed
    /// in the report. If none was added, the error has the list, and the store
    /// is unchanged.
    ///
    /// Each root is trusted as its certificate says, like any that you add yourself. Mozilla trusts
    /// a few only for some names, and a store that has such a root with that limit has it
    /// without afterwards, though [`loaded`](PemRoots::loaded) does not count it.
    /// `RootPlan`, with `native-roots` or `system-trust`, reads a file of public roots
    /// and keeps the limits.
    pub fn add_all_pem(&mut self, pem: &str) -> Result<PemRoots, PemRootsError> {
        let before = self.len();
        let (mut accepted, mut relaxed, mut skipped) = (0, 0, alloc::vec::Vec::new());
        let mut blocks = Certificates::new(pem);
        for (index, decoded) in blocks.by_ref() {
            let added = decoded
                .map_err(|cause| StoreError::Certificate(der::Error::from(cause).into()))
                .and_then(|der| self.admit(&der, Origin::Manual));
            match added {
                Ok(change) => {
                    accepted += 1;
                    relaxed += usize::from(change == Admission::Relaxed);
                }
                Err(reason) => skipped.push(SkippedPem { index, reason }),
            }
        }
        if let Some(reason) = blocks.no_certificate() {
            return Err(PemRootsError::NoCertificate(reason));
        }
        if accepted == 0 {
            return Err(PemRootsError::Refused(skipped));
        }
        Ok(PemRoots {
            relaxed,
            accepted,
            loaded: self.len() - before,
            skipped,
        })
    }
}

/// What [`RootCertStore::add_all_pem`] did.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PemRoots {
    /// Existing roots whose bundle restrictions the explicit grant lifted.
    pub relaxed: usize,
    /// How many certificates were taken, those included that are in the text twice or were in
    /// the store before. Never zero. That one is taken does not mean that it may issue
    /// others, or that it is not distrusted.
    pub accepted: usize,
    /// How many roots the store has gained.
    pub loaded: usize,
    /// The certificates that were left out, in their order.
    pub skipped: alloc::vec::Vec<SkippedPem>,
}

/// A certificate in a PEM text that [`RootCertStore::add_all_pem`] left out.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SkippedPem {
    /// Its position among the certificates of the text, counting from 0.
    pub index: PemIndex,
    /// What [`RootCertStore::add_pem`] would say of it.
    pub reason: StoreError,
}

impl core::fmt::Display for SkippedPem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "#{}: {}", self.index, self.reason)
    }
}

/// Why [`RootCertStore::add_all_pem`] added nothing.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PemRootsError {
    /// There is no certificate in the text. The cause says what there is instead.
    NoCertificate(PemError),
    /// None of them can be a trust anchor. The source is the first reason.
    Refused(alloc::vec::Vec<SkippedPem>),
}

impl core::fmt::Display for PemRootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoCertificate(_) => "the text has no certificate",
            Self::Refused(_) => "no certificate in the text can be a trust anchor",
        })
    }
}

impl core::error::Error for PemRootsError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NoCertificate(cause) => Some(cause),
            Self::Refused(skipped) => Some(&skipped.first()?.reason),
        }
    }
}
impl straumr_base::QuotesNobody for PemRootsError {}
