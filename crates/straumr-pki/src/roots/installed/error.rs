//! Why a load of installed roots added nothing.
use super::plan::{ENV_DIR, ENV_FILE, NOT_INSTALLED, RootSetting};
use super::report::{InstalledRootsError, RootSourceIndex, SkipReason};
use alloc::sync::Arc;
use std::io::ErrorKind;
use straumr_base::Shown;

/// Why the installed roots could not be loaded.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum InstalledRootsReason {
    /// The load was given up, whatever it had found.
    Stopped(LoadStop),
    /// Where the plan looks there is neither a bundle nor a directory of roots.
    NotInstalled,
    /// The load came to its end without a usable root. This is the first read failure, or the
    /// first other reason for skipping an entry if all reads succeeded. The sample of the report
    /// need not have it. `None` if there was nothing to skip, as in an empty directory.
    Unusable(Option<SkipReason>),
}

/// What ends a load before its sources can be judged as a whole.
#[derive(Clone)]
#[non_exhaustive]
pub enum LoadStop {
    Limit(RootLimit),
    Required {
        setting: RootSetting,
        ordinal: RootSourceIndex,
    },
    Resolve(Arc<std::io::Error>),
    /// The host ran out of descriptors, buffers or memory. A file in a named
    /// directory identifies that directory. Usual locations and resolution
    /// of the plan as a whole have no single named source.
    Exhausted {
        named: Option<(RootSetting, RootSourceIndex)>,
        source: Arc<std::io::Error>,
    },
    Unreadable {
        setting: RootSetting,
        ordinal: RootSourceIndex,
        source: Arc<std::io::Error>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RootLimit {
    Entries,
    Bytes,
    Certificates,
}

impl InstalledRootsError {
    /// The system error that stopped the load for lack of resources.
    pub fn shortage(&self) -> Option<&std::io::Error> {
        match self.reason() {
            InstalledRootsReason::Stopped(LoadStop::Exhausted { source, .. }) => Some(source),
            _ => None,
        }
    }

    /// Of the failure to read a source, `NotFound` without a source, and `InvalidData` for
    /// one that has no usable root.
    pub fn kind(&self) -> ErrorKind {
        match self.reason() {
            InstalledRootsReason::Stopped(stop) => stop
                .cause()
                .map_or(ErrorKind::InvalidData, std::io::Error::kind),
            InstalledRootsReason::NotInstalled => ErrorKind::NotFound,
            InstalledRootsReason::Unusable(Some(SkipReason::Io(cause))) => cause.kind(),
            InstalledRootsReason::Unusable(_) => ErrorKind::InvalidData,
        }
    }
}

/// With its [`kind`](InstalledRootsError::kind). The payload is a [`RootsError`](crate::RootsError),
/// so that there is one type to look for, whichever source of roots failed.
impl From<InstalledRootsError> for std::io::Error {
    fn from(error: InstalledRootsError) -> Self {
        crate::RootsError::Installed(error).into()
    }
}

impl core::fmt::Debug for InstalledRootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.reason().fmt(f)
    }
}

impl core::fmt::Display for InstalledRootsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.reason() {
            InstalledRootsReason::Stopped(stop) => stop.fmt(f),
            InstalledRootsReason::NotInstalled => f.write_str(NOT_INSTALLED),
            InstalledRootsReason::Unusable(_) => f.write_str("no usable root certificate"),
        }
    }
}

impl core::error::Error for InstalledRootsError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self.reason() {
            InstalledRootsReason::Stopped(stop) => stop.cause().map(|cause| cause as _),
            InstalledRootsReason::NotInstalled => None,
            InstalledRootsReason::Unusable(reason) => reason.as_ref().map(|reason| reason as _),
        }
    }
}
impl straumr_base::QuotesNobody for InstalledRootsError {}

impl LoadStop {
    /// The I/O error behind it, if there is one.
    fn cause(&self) -> Option<&std::io::Error> {
        match self {
            Self::Resolve(source)
            | Self::Exhausted { source, .. }
            | Self::Unreadable { source, .. } => Some(source),
            Self::Limit(_) | Self::Required { .. } => None,
        }
    }
}

impl core::fmt::Debug for LoadStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Limit(limit) => f.debug_tuple("Limit").field(limit).finish(),
            Self::Required { setting, ordinal } => f
                .debug_tuple("Required")
                .field(setting)
                .field(ordinal)
                .finish(),
            Self::Exhausted { named, source } => f
                .debug_struct("Exhausted")
                .field("named", named)
                .field("source", &Shown::new(&**source))
                .finish(),
            Self::Resolve(source) => f
                .debug_tuple("Resolve")
                .field(&Shown::new(&**source))
                .finish(),
            Self::Unreadable {
                setting,
                ordinal,
                source,
            } => f
                .debug_struct("Unreadable")
                .field("setting", setting)
                .field("ordinal", ordinal)
                .field("source", &Shown::new(&**source))
                .finish(),
        }
    }
}

impl core::fmt::Display for LoadStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unreadable {
                setting, ordinal, ..
            } => {
                let number = ordinal.0.saturating_add(1);
                match setting {
                    RootSetting::EnvFile => {
                        write!(f, "the root certificates {ENV_FILE} names cannot be read")
                    }
                    RootSetting::EnvDirs => {
                        write!(f, "directory #{number} in {ENV_DIR} cannot be read")
                    }
                    RootSetting::File => {
                        f.write_str("the given file of root certificates cannot be read")
                    }
                    RootSetting::Dirs => write!(
                        f,
                        "a given directory of root certificates cannot be read (#{number})"
                    ),
                }
            }
            Self::Limit(limit) => write!(f, "installed root load reached its {limit:?} limit"),
            Self::Required { setting, ordinal } => write!(
                f,
                "required root source {setting:?} at index {} had no usable roots",
                ordinal.0
            ),
            Self::Exhausted { named, .. } => {
                f.write_str("this host ran out of resources while loading installed roots")?;
                if let Some((setting, ordinal)) = named {
                    write!(f, " from {setting:?} at index {}", ordinal.0)?;
                }
                Ok(())
            }
            Self::Resolve(_) => f.write_str("cannot resolve root source paths"),
        }
    }
}
