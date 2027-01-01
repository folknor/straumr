//! Every certificate of a PEM text.
use crate::SkippedPem;
use crate::pki::{Admission, Origin};
use crate::{RootCertStore, StoreError};
use straumr_crypto::der::{self, PemError, PemLabel};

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
        let mut blocks = crate::x509::bundle::Candidates::certificates(pem);
        for (index, block) in blocks.by_ref() {
            let added = block
                .decode_as(PemLabel::Certificate)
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
        if let Some(reason) = blocks.absence() {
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
    pub skipped: alloc::vec::Vec<SkippedPem<StoreError>>,
}

/// Why [`RootCertStore::add_all_pem`] added nothing.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PemRootsError {
    /// There is no certificate in the text. The cause says what there is instead.
    NoCertificate(PemError),
    /// None of them can be a trust anchor. The source is the first reason.
    Refused(alloc::vec::Vec<SkippedPem<StoreError>>),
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
