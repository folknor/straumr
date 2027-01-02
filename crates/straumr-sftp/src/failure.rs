//! Transport and authenticated subsystem evidence.
use std::{fmt, io};
#[cfg(any(test, straumr_sftp_peer))]
pub(crate) mod reports;
/// How a wait with a deadline ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    Done,
    Expired,
}

#[derive(Debug)]
#[cfg(any(test, straumr_sftp_peer))]
pub(crate) enum LaunchError {
    Capacity {
        role: straumr_host::ThreadRole,
        limit: crate::model::WorkerLimit,
    },
    Thread {
        role: straumr_host::ThreadRole,
        source: crate::cause::IoCause,
    },
}
#[cfg(any(test, straumr_sftp_peer))]
impl LaunchError {
    pub(crate) fn capacity(role: straumr_host::ThreadRole, full: straumr_base::Full) -> Self {
        Self::Capacity {
            role,
            limit: crate::model::WorkerLimit::new(full.limit),
        }
    }
    pub(crate) fn handoff(role: straumr_host::ThreadRole, error: io::Error) -> Self {
        Self::Thread {
            role,
            source: error.into(),
        }
    }
}
use crate::local::LocalFault;
#[cfg(any(test, straumr_sftp_peer))]
use crate::model::PipeOp;
use crate::text::ForeignText;

/// Observations from a failed connection or a successful
/// [shutdown](crate::Sftp::close_with_report).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Failure {
    pub(crate) session: Option<straumr_base::ids::SessionId>,
    #[cfg(any(test, straumr_sftp_peer))]
    pub(crate) transport: Option<Box<PipeFailure>>,
    /// Observations of a native SSH connection.
    pub subsystem: Option<Box<Subsystem>>,
}

/// Evidence from the SSH transport and the server's SFTP subsystem.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Subsystem {
    /// Terminal SSH error, independent of channel exit status.
    pub error: Option<std::sync::Arc<straumr_ssh::blocking::Error>>,
    /// The remote exit request, when received.
    pub exit: Option<straumr_ssh::channel::Exit>,
    /// The bounded tail of the server's extended data.
    pub stderr: ForeignText,
    /// Both sides closed and the final reply was flushed.
    pub finished: bool,
}

impl fmt::Debug for Subsystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subsystem")
            .field("failed", &self.error.is_some())
            .field("exit_received", &self.exit.is_some())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, straumr_sftp_peer))]
/// A failed stream operation.
#[derive(Clone)]
#[non_exhaustive]
pub struct PipeFailure {
    // The reader and writer record errors independently. Order them before
    // reporting to an observer, which can delay either side indefinitely. Other sessions can report
    // arbitrarily many failures in between, so a wrapping comparison is unsound.
    #[cfg(any(test, straumr_sftp_peer))]
    order: std::num::NonZeroU64,
    /// The operation.
    pub operation: PipeOp,
    /// What the system, or a caller's own reader or writer, said. A timeout of the connection
    /// itself has ended that, and is a `ConnectionAborted` with the original as its source: it is
    /// no limit of the session. [`straumr_host::stream::ended_by`] finds it.
    pub source: LocalFault,
}

#[cfg(any(test, straumr_sftp_peer))]
impl fmt::Debug for PipeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeFailure")
            .field("operation", &self.operation)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, straumr_sftp_peer))]
impl PipeFailure {
    fn precedes(&self, other: &Self) -> bool {
        self.order <= other.order
    }

    /// Return the discarded error so a caller holding a lock can drop it later.
    pub(crate) fn record(slot: &mut Option<Self>, mut candidate: Option<Self>) -> Option<Self> {
        if let Some(new) = &candidate
            && slot.as_ref().is_none_or(|old| new.precedes(old))
        {
            std::mem::swap(slot, &mut candidate);
        }
        candidate
    }

    /// Tell of a failure and keep it.
    #[cfg(feature = "tokio")]
    pub(crate) fn new(
        session: straumr_base::ids::SessionId,
        operation: PipeOp,
        error: io::Error,
    ) -> Self {
        let failure = Self::untold(operation, error);
        crate::failure::reports::Report::begin(&failure, session).tell();
        failure
    }

    /// For whoever makes it known under a lock, with a [`Report`](crate::failure::reports::Report).
    pub(crate) fn untold(operation: PipeOp, error: io::Error) -> Self {
        Self::from_fault(operation, LocalFault::transport(error))
    }
    pub(crate) fn from_fault(operation: PipeOp, source: LocalFault) -> Self {
        static NEXT: straumr_base::ids::Numbers = straumr_base::ids::Numbers::new();
        // Also reached from a guard while unwinding.
        let order = NEXT.issue_or_abort();
        Self {
            order,
            operation,
            source,
        }
    }
}

impl Failure {
    /// Bounded remote stderr.
    pub fn message(&self) -> &ForeignText {
        self.subsystem
            .as_ref()
            .map_or(&crate::text::EMPTY, |s| &s.stderr)
    }
    #[cfg(any(test, straumr_sftp_peer))]
    /// First stream failure.
    pub fn io(&self) -> Option<&PipeFailure> {
        self.transport.as_deref()
    }
    /// Write the retained stderr tail once, synchronously, without flushing.
    /// Use a trusted sink. This text may contain server-controlled bytes.
    /// An error may follow a partial write. The sink controls blocking.
    pub fn write_diagnostics(
        &self,
        mut sink: impl io::Write,
    ) -> std::result::Result<(), LocalFault> {
        let bytes = self.message().as_bytes();
        let mut rest = &bytes[..bytes.len().min(crate::limits::STDERR_TAIL)];
        while !rest.is_empty() {
            match sink
                .write(rest)
                .map_err(LocalFault::from)
                .and_then(|n| crate::local::checked_write(n, rest.len()))
            {
                Ok(count) => rest = &rest[count..],
                Err(error) => {
                    if let Some(session) = self.session() {
                        straumr_diagnostics::report!(
                            crate::telemetry::Event::SftpDiagnosticsFailed {
                                session,
                                kind: error.as_io().map_or_else(
                                    || error.kind().into(),
                                    straumr_host::failure::io_code
                                )
                            }
                        );
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Nothing is known yet but whose failure it is.
    pub(crate) fn of(session: straumr_base::ids::SessionId) -> Self {
        Self {
            session: Some(session),
            ..Self::default()
        }
    }

    /// The session number used by diagnostic events for this connection.
    pub fn session(&self) -> Option<straumr_base::ids::SessionId> {
        self.session
    }

    pub(crate) fn is_silent(&self) -> bool {
        #[cfg(any(test, straumr_sftp_peer))]
        if self.io().is_some() {
            return false;
        }
        self.subsystem.is_none()
    }
    pub(crate) fn cause(&self) -> Option<&(dyn std::error::Error + 'static)> {
        #[cfg(any(test, straumr_sftp_peer))]
        if let Some(failure) = self.io() {
            return Some(failure.source.cause());
        }
        if let Some(straumr_ssh::blocking::Error::Io(e)) =
            self.subsystem.as_ref().and_then(|s| s.error.as_deref())
        {
            return Some(&**e);
        }
        None
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(report) = &self.subsystem {
            if report.error.is_some() {
                return f.write_str("SSH connection failed");
            }
            return match &report.exit {
                Some(straumr_ssh::channel::Exit::Status(code)) => {
                    write!(f, "subsystem exited with status {code}")
                }
                Some(straumr_ssh::channel::Exit::Signal { .. }) => {
                    f.write_str("subsystem terminated by signal")
                }
                None => f.write_str("subsystem ended without exit status"),
            };
        }
        #[cfg(any(test, straumr_sftp_peer))]
        if let Some(error) = self.io() {
            return write!(f, "{} failed", error.operation);
        }
        f.write_str("no further detail")
    }
}
