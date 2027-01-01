//! Why a store of roots could not be had.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
use super::installed::{LoadStop, NOT_INSTALLED, NativeRoots, SkipReason};

/// Why the root store could not be loaded. Conversion to an I/O error retains this cause.
///
/// For a source that was named and cannot be read it says which setting named it,
/// and in no case what a setting is or where anything lies.
/// `RootsError::report` gives the paths too.
#[derive(Clone)]
#[non_exhaustive]
pub enum RootsError {
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Stopped {
        reason: LoadStop,
        report: alloc::sync::Arc<NativeRoots>,
    },
    /// This build has no source of roots that applies here: none is compiled in, or only
    /// that of the installed ones, on a system without a known place for them and with
    /// nothing in the environment that names one.
    NoSource,
    /// There is neither a bundle nor a directory of roots.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    NotInstalled,
    /// No usable root. Reports the first read failure, or the first other
    /// reason for skipping an entry if all reads succeeded.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Unusable {
        reason: Option<SkipReason>,
        report: alloc::sync::Arc<NativeRoots>,
    },
}

impl RootsError {
    /// Detailed load evidence. Paths are available here and omitted from
    /// ordinary error formatting.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn report(&self) -> Option<&NativeRoots> {
        match self {
            Self::Stopped { report, .. } | Self::Unusable { report, .. } => Some(report),
            Self::NoSource | Self::NotInstalled => None,
        }
    }

    /// Of the failure to read a source, `NotFound` without a source, and `InvalidData` for
    /// one that has no usable root.
    pub fn kind(&self) -> std::io::ErrorKind {
        match self {
            Self::NoSource => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped { reason, .. } => reason
                .cause()
                .map_or(std::io::ErrorKind::InvalidData, std::io::Error::kind),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { reason, .. } => match reason {
                Some(SkipReason::Io(cause)) => cause.kind(),
                _ => std::io::ErrorKind::InvalidData,
            },
        }
    }
}

/// With its [`kind`](RootsError::kind), and the error itself as the payload.
impl From<RootsError> for std::io::Error {
    fn from(error: RootsError) -> Self {
        Self::new(error.kind(), error)
    }
}

impl core::fmt::Debug for RootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSource => f.write_str("NoSource"),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped { reason, .. } => core::fmt::Debug::fmt(reason, f),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => f.write_str("NotInstalled"),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { reason, .. } => f.debug_tuple("Unusable").field(reason).finish(),
        }
    }
}

impl core::fmt::Display for RootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSource => {
                f.write_str("this build has no source of root certificates for this platform")
            }
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped { reason, .. } => reason.fmt(f),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => f.write_str(NOT_INSTALLED),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { .. } => f.write_str("no usable root certificate"),
        }
    }
}

impl core::error::Error for RootsError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NoSource => None,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::NotInstalled => None,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Stopped { reason, .. } => reason.cause().map(|cause| cause as _),
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Unusable { reason, .. } => reason.as_ref().map(|reason| reason as _),
        }
    }
}
impl straumr_base::QuotesNobody for RootsError {}
