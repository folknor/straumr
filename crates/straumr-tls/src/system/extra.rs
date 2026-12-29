//! Validate extra roots before either backend can use them.
use crate::tls::{
    StoreError,
    pki::{Origin, RootInput, TrustAnchor},
};
use crate::x509::Validity;
use alloc::vec::Vec;
use std::io;

/// A root the caller supplied.
pub(crate) struct Extra {
    #[cfg(any(windows, target_os = "macos", test))]
    pub(super) der: Vec<u8>,
    /// Whether it may issue, and the limits it sets for what is below it.
    pub(super) anchor: TrustAnchor,
    #[cfg(any(target_os = "macos", test))]
    pub(super) validity: Validity,
}

/// A root handed to [`super::SystemTrust`] that it does not take. It is the payload of
/// the `InvalidInput` that the constructors return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraRootError {
    index: usize,
    fault: ExtraRootFault,
}

/// What is wrong with an extra root.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtraRootFault {
    /// It is not a certificate that can be a trust anchor.
    Refused(StoreError),
    /// Its subject and issuer differ, so it is not a root.
    NotSelfIssued,
    /// Too many entries, including duplicates.
    Count,
    /// The total input would exceed the root bundle allowance.
    Bytes,
}

impl ExtraRootError {
    fn input(index: usize, fault: ExtraRootFault) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, Self { index, fault })
    }

    /// Which of the roots it is, counting from 0.
    pub fn index(&self) -> usize {
        self.index
    }

    /// What is wrong with it.
    pub fn fault(&self) -> &ExtraRootFault {
        &self.fault
    }
}

impl core::fmt::Display for ExtraRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let index = self.index;
        match self.fault {
            ExtraRootFault::Count => write!(f, "too many extra roots at index {index}"),
            ExtraRootFault::Bytes => {
                write!(f, "extra roots exceed the byte limit at index {index}")
            }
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
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.fault {
            ExtraRootFault::Refused(cause) => Some(cause),
            ExtraRootFault::NotSelfIssued | ExtraRootFault::Bytes | ExtraRootFault::Count => None,
        }
    }
}

/// Every extra root comes through here, whoever verifies with it. Subject and issuer have
/// to be the same name, which a `RootCertStore` does not ask of a pin.
fn parse_extra(input: RootInput<'_>) -> Result<(TrustAnchor, Validity), ExtraRootFault> {
    input.anchor(Origin::Manual, |parsed| {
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

pub(super) fn collect_extras(roots: impl IntoIterator<Item = Vec<u8>>) -> io::Result<Vec<Extra>> {
    use crate::x509::limits::{EXTRA_ROOTS, ROOT_BUNDLE_BYTES};
    let mut left = ROOT_BUNDLE_BYTES;
    let mut seen = alloc::collections::BTreeSet::new();
    let mut extras = Vec::new();
    for (index, der) in roots.into_iter().enumerate() {
        if index >= EXTRA_ROOTS {
            return Err(ExtraRootError::input(index, ExtraRootFault::Count));
        }
        left = left
            .checked_sub(der.len() as u64)
            .ok_or_else(|| ExtraRootError::input(index, ExtraRootFault::Bytes))?;
        let input = RootInput::new(&der);
        if seen.insert(input.digest()) {
            let parsed = parse_extra(input).map_err(|error| ExtraRootError::input(index, error))?;
            extras.push(Extra::from_input(der, parsed));
        }
    }
    Ok(extras)
}

impl Extra {
    #[cfg(test)]
    pub(super) fn parse(der: Vec<u8>) -> Result<Self, ExtraRootFault> {
        let parsed = parse_extra(RootInput::new(&der))?;
        Ok(Self::from_input(der, parsed))
    }

    fn from_input(der: Vec<u8>, (anchor, validity): (TrustAnchor, Validity)) -> Self {
        #[cfg(not(any(windows, target_os = "macos", test)))]
        let _ = der;
        // Windows judges the validity of a pin by itself.
        #[cfg(not(any(target_os = "macos", test)))]
        let _ = validity;
        Self {
            #[cfg(any(target_os = "macos", test))]
            validity,
            #[cfg(any(windows, target_os = "macos", test))]
            der,
            anchor,
        }
    }
}
