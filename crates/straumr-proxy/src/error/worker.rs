//! Failures shared by worker threads and bounded file reads.
use super::Says;
use std::{fmt, io};
use straumr_host::failure::exhausted;
/// Why nothing came of work on a thread of its own, which such work gets where nothing would
/// interrupt it. It says nothing about what was to be read or asked. Another try can succeed,
/// so it is not remembered.
#[non_exhaustive]
pub enum WorkerFailure {
    /// Too much other work of this kind is not over yet, some of which may have been left
    /// behind. This was not begun.
    Capacity,
    /// The thread is gone without a result.
    Stopped,
    /// The system refused the thread.
    Start(io::Error),
}
impl WorkerFailure {
    pub(super) fn says(&self) -> Says {
        match self {
            Self::Capacity => Says::Full,
            Self::Start(_) | Self::Stopped => Says::Host,
        }
    }
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Start(error) => Some(error),
            Self::Capacity | Self::Stopped => None,
        }
    }
}
impl fmt::Debug for WorkerFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Start(e) => {
                return f
                    .debug_tuple("Start")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Capacity => "Capacity",
            Self::Stopped => "Stopped",
        })
    }
}
/// Fits behind the name of what was to be read and behind a colon.
impl fmt::Display for WorkerFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Capacity => "got no turn, as too many others are not over",
            Self::Stopped => "was broken off, as its thread is gone",
            Self::Start(_) => "got no turn, as there was no thread for it",
        })
    }
}

/// Why a file gave nothing: one with settings, one with a PAC script, or one that
/// this host has its name or domain in.
#[non_exhaustive]
pub enum FileFailure {
    /// What the system said. A `TimedOut` in it is the system's as well.
    Open(io::Error),
    /// The same, after it was opened.
    Read(io::Error),
    /// That of the thread that read it.
    Worker(WorkerFailure),
    /// The time for the lookup was over.
    Deadline,
    /// It has more than 1 MiB, or the settings files have together.
    TooLong,
    InvalidUtf8,
}

impl FileFailure {
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(error) | Self::Read(error) => Some(error),
            Self::Worker(why) => why.source(),
            Self::Deadline | Self::TooLong | Self::InvalidUtf8 => None,
        }
    }

    pub(crate) fn says(&self) -> Says {
        match self {
            Self::Worker(why) => why.says(),
            Self::Open(e) | Self::Read(e) if exhausted(e) => Says::Host,
            Self::Deadline => Says::Time,
            Self::Open(_) | Self::Read(_) | Self::TooLong | Self::InvalidUtf8 => Says::Source,
        }
    }
}

impl fmt::Debug for FileFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open(e) => {
                return f
                    .debug_tuple("Open")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Read(e) => {
                return f
                    .debug_tuple("Read")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Deadline => "Deadline",
            Self::TooLong => "TooLong",
            Self::InvalidUtf8 => "InvalidUtf8",
        })
    }
}

impl fmt::Display for FileFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open(_) => "could not be opened",
            Self::Read(_) => "could not be read",
            Self::Worker(why) => return why.fmt(f),
            Self::Deadline => "was not read within the deadline",
            Self::TooLong => "is too long",
            Self::InvalidUtf8 => "is not UTF-8",
        })
    }
}
