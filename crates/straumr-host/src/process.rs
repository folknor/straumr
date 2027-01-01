//! Child processes. What names one is always here, since the [events](crate::telemetry) speak of
//! it. The feature `process` adds those who start children, watch them and wait for their end.
use straumr_base::ids::{HelperId, SessionId};

#[cfg(any(test, feature = "process"))]
mod supervision;
#[cfg(any(test, feature = "process"))]
pub use supervision::*;

/// Operating system process number. This can be reused after exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessId(pub u32);

/// Whose a process is, on all reports about its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessOwner {
    /// The SFTP session with this number, which mostly speaks through `ssh`.
    SftpSession(SessionId),
    /// A program that was asked for something once. Whoever starts it names it here, so that a
    /// report of a hung one says which it is.
    Helper {
        /// This one run of it, on all reports about it.
        number: HelperId,
        name: &'static str,
    },
}

/// A step in ending a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessStopOp {
    /// Killing it.
    Kill,
    /// Finding out that it has ended.
    Reap,
}

impl std::fmt::Display for ProcessStopOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kill => "killing the process",
            Self::Reap => "reaping the process",
        })
    }
}
