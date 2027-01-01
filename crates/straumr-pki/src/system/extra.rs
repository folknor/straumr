//! Validate extra roots before either backend can use them.
use crate::x509::Validity;
use crate::{
    StoreError,
    pki::{Origin, RootInput, TrustAnchor},
};
use alloc::vec::Vec;

/// A root the caller supplied.
pub(crate) struct Extra {
    /// Original input position before deduplication.
    #[cfg(any(target_os = "macos", test))]
    pub(super) index: crate::ExtraRootIndex,
    pub(super) der: Vec<u8>,
    /// Whether it may issue, and the limits it sets for what is below it.
    pub(super) anchor: TrustAnchor,
    #[cfg(any(target_os = "macos", test))]
    pub(super) validity: Validity,
}

/// Input order matters when consulting native trust settings. A digest
/// narrows the candidates but never stands in for certificate equality.
#[derive(Default)]
pub(crate) struct Extras {
    pub(super) roots: Vec<Extra>,
    by_digest: alloc::collections::BTreeMap<crate::CertSha256, Vec<usize>>,
}

impl Extras {
    #[cfg(test)]
    pub(super) fn new(roots: Vec<Extra>) -> Self {
        let mut result = Self {
            roots,
            by_digest: Default::default(),
        };
        for (index, extra) in result.roots.iter().enumerate() {
            result
                .by_digest
                .entry(extra.anchor.cert_sha256)
                .or_default()
                .push(index);
        }
        result
    }

    pub(super) fn exact(&self, der: &[u8]) -> Option<&Extra> {
        if self.roots.is_empty() {
            return None;
        }
        let indices = self.by_digest.get(&crate::CertSha256::of_der(der))?;
        Self::ending(indices.iter().map(|&i| &self.roots[i]), der)
    }

    pub(super) fn ending<'a>(
        mut offered: impl Iterator<Item = &'a Extra>,
        last: &[u8],
    ) -> Option<&'a Extra> {
        offered.find(|extra| extra.matches(last))
    }
}
impl Extra {
    pub(super) fn matches(&self, der: &[u8]) -> bool {
        self.der == der
    }
}

/// A root handed to [`super::SystemTrust`] that it does not take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraRootError {
    index: crate::ExtraRootIndex,
    fault: ExtraRootFault,
}

/// What is wrong with an extra root.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtraRootFault {
    /// It is not a certificate that can be a trust anchor.
    Refused(StoreError),
    /// The platform could not import the certificate.
    Platform(super::PlatformError),
    /// Its subject and issuer differ, so it is not a root.
    NotSelfIssued,
    /// Too many entries, including duplicates.
    Count,
    /// The total input would exceed the root bundle allowance.
    Bytes,
}

impl ExtraRootError {
    fn input(index: crate::ExtraRootIndex, fault: ExtraRootFault) -> Self {
        Self { index, fault }
    }

    /// Which of the roots it is, counting from 0.
    pub fn index(&self) -> crate::ExtraRootIndex {
        self.index
    }

    /// What is wrong with it.
    pub fn fault(&self) -> &ExtraRootFault {
        &self.fault
    }
}

impl core::fmt::Display for ExtraRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let index = self.index.0;
        match self.fault {
            ExtraRootFault::Count => write!(f, "too many extra roots at index {index}"),
            ExtraRootFault::Bytes => {
                write!(f, "extra roots exceed the byte limit at index {index}")
            }
            ExtraRootFault::Platform(_) => write!(
                f,
                "the system could not import the extra root at index {index}"
            ),
            ExtraRootFault::Refused(_) => write!(f, "the extra root at index {index} is unusable"),
            ExtraRootFault::NotSelfIssued => {
                write!(
                    f,
                    "the extra root at index {index} has another issuer than itself"
                )
            }
        }
    }
}

impl core::error::Error for ExtraRootError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.fault {
            ExtraRootFault::Platform(cause) => Some(cause),
            ExtraRootFault::Refused(cause) => Some(cause),
            ExtraRootFault::NotSelfIssued | ExtraRootFault::Bytes | ExtraRootFault::Count => None,
        }
    }
}
impl straumr_base::QuotesNobody for ExtraRootError {}

/// Every extra root comes through here, whoever verifies with it. Subject and issuer have
/// to be the same name, which a `RootCertStore` does not ask of a pin.
fn parse_extra(input: RootInput<'_>) -> Result<(TrustAnchor, Validity), ExtraRootFault> {
    let imposed = Origin::Manual.imposed(input.digest());
    input.anchor(imposed, |parsed| {
        if !parsed.fields.self_issued() {
            return Err(ExtraRootFault::NotSelfIssued);
        }
        Ok(parsed.fields.validity.clone())
    })
}

impl From<StoreError> for ExtraRootFault {
    fn from(error: StoreError) -> Self {
        Self::Refused(error)
    }
}

pub(super) fn collect_extras(
    roots: impl IntoIterator<Item = Vec<u8>>,
) -> Result<Extras, ExtraRootError> {
    #[cfg(windows)]
    let import = super::windows::binding::importer();
    #[cfg(target_os = "macos")]
    let import = super::macos::binding::import;
    #[cfg(not(any(windows, target_os = "macos")))]
    let import = |_: &[u8]| Ok(());
    collect_with(roots, import)
}

pub(super) fn collect_with(
    roots: impl IntoIterator<Item = Vec<u8>>,
    mut import: impl FnMut(&[u8]) -> Result<(), super::PlatformError>,
) -> Result<Extras, ExtraRootError> {
    use crate::roots::limits::ROOT_BUNDLE_BYTES;
    use crate::system::limits::EXTRA_ROOTS;
    let mut left = ROOT_BUNDLE_BYTES;
    let mut extras = Extras::default();
    for (index, der) in roots.into_iter().enumerate() {
        let index = crate::ExtraRootIndex(index);
        if index.0 >= EXTRA_ROOTS {
            return Err(ExtraRootError::input(index, ExtraRootFault::Count));
        }
        left = left
            .checked_sub(der.len() as u64)
            .ok_or_else(|| ExtraRootError::input(index, ExtraRootFault::Bytes))?;
        let input = RootInput::new(&der);
        let matches = extras.by_digest.entry(input.digest()).or_default();
        if !matches.iter().any(|&i| extras.roots[i].matches(&der)) {
            matches.push(extras.roots.len());
            let parsed = parse_extra(input).map_err(|error| ExtraRootError::input(index, error))?;
            import(&der)
                .map_err(|error| ExtraRootError::input(index, ExtraRootFault::Platform(error)))?;
            extras.roots.push(Extra::from_input(index, der, parsed));
        }
    }
    Ok(extras)
}

impl Extra {
    #[cfg(test)]
    pub(super) fn parse(der: Vec<u8>) -> Result<Self, ExtraRootFault> {
        let parsed = parse_extra(RootInput::new(&der))?;
        Ok(Self::from_input(crate::ExtraRootIndex(0), der, parsed))
    }

    fn from_input(
        _index: crate::ExtraRootIndex,
        der: Vec<u8>,
        (anchor, _validity): (TrustAnchor, Validity),
    ) -> Self {
        Self {
            // Only macOS asks us to check a pin before offering it to the system.
            #[cfg(any(target_os = "macos", test))]
            index: _index,
            #[cfg(any(target_os = "macos", test))]
            validity: _validity,
            der,
            anchor,
        }
    }
}
