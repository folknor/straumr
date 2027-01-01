//! Why a store of roots could not be had.
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
use super::installed::InstalledRootsError;

/// Why the roots of the enabled sources could not be loaded. Conversion to an I/O error retains
/// this cause.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum RootsError {
    /// This build has no source of roots that applies here: none is compiled in, or only
    /// that of the installed ones, on a system without a known place for them and with
    /// nothing in the environment that names one.
    NoSource,
    /// The installed roots were to be loaded, and that failed. Its message and causes are those
    /// of this error.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    Installed(InstalledRootsError),
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
impl From<InstalledRootsError> for RootsError {
    fn from(error: InstalledRootsError) -> Self {
        Self::Installed(error)
    }
}

impl RootsError {
    /// The system error that stopped the load for lack of resources.
    pub fn shortage(&self) -> Option<&std::io::Error> {
        match self {
            Self::NoSource => None,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Installed(error) => error.shortage(),
        }
    }

    /// `NotFound` without a source, and otherwise that of the failed load.
    pub fn kind(&self) -> std::io::ErrorKind {
        match self {
            Self::NoSource => std::io::ErrorKind::NotFound,
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Installed(error) => error.kind(),
        }
    }
}

/// With its [`kind`](RootsError::kind), and the error itself as the payload.
impl From<RootsError> for std::io::Error {
    fn from(error: RootsError) -> Self {
        Self::new(error.kind(), error)
    }
}

impl core::fmt::Display for RootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSource => {
                f.write_str("this build has no source of root certificates for this platform")
            }
            #[cfg(any(feature = "native-roots", feature = "system-trust"))]
            Self::Installed(error) => error.fmt(f),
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
            Self::Installed(error) => error.source(),
        }
    }
}
impl straumr_base::QuotesNobody for RootsError {}
