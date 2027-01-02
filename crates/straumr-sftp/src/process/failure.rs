//! What is known of a transport and a process that failed.

use std::{fmt, io};

use straumr_host::process::ProcessStopOp;

use super::{Capture, Collection, ProcessReport, Termination};
use crate::cause::IoCause;
use crate::local::LocalFault;
use crate::model::PipeOp;
use crate::text::ForeignText;

/// What is known about a connection that failed.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Failure {
    pub(crate) session: Option<straumr_base::ids::SessionId>,
    pub(crate) transport: Option<Box<PipeFailure>>,
    /// Evidence from a child, absent for a caller-supplied transport.
    pub process: Option<Box<ProcessReport>>,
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

/// A step in ending the process that failed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StopFailure {
    /// The step.
    pub operation: ProcessStopOp,
    /// What the system said.
    pub source: IoCause,
}

/// An operation on a pipe or the process that failed.
#[derive(Clone)]
#[non_exhaustive]
pub struct PipeFailure {
    // The pipes and the process record errors independently. Order them before
    // reporting to an observer, which can delay either side indefinitely. Other sessions can report
    // arbitrarily many failures in between, so a wrapping comparison is unsound.
    order: std::num::NonZeroU64,
    /// The operation.
    pub operation: PipeOp,
    /// What the system, or a caller's own reader or writer, said. A timeout of the connection
    /// itself has ended that, and is a `ConnectionAborted` with the original as its source: it is
    /// no limit of the session. [`straumr_host::stream::ended_by`] finds it.
    pub source: LocalFault,
}

impl fmt::Debug for PipeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeFailure")
            .field("operation", &self.operation)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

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
        crate::process::reports::Report::begin(&failure, session).tell();
        failure
    }

    /// For whoever makes it known under a lock, with a [`Report`](crate::reports::Report).
    pub(crate) fn untold(operation: PipeOp, error: io::Error) -> Self {
        Self::from_fault(
            operation,
            if operation.is_transport() {
                LocalFault::transport(error)
            } else {
                error.into()
            },
        )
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
    /// Stderr when collected by this session.
    pub fn capture(&self) -> Option<&Capture> {
        self.process.as_ref()?.capture.as_ref()
    }

    /// The retained stderr text, empty if no stream was collected.
    pub fn message(&self) -> &ForeignText {
        if let Some(report) = &self.subsystem {
            return &report.stderr;
        }
        self.capture()
            .map_or(&crate::text::EMPTY, |capture| &capture.message)
    }

    /// The earliest I/O failure across the transport, stderr reader and child wait.
    pub fn io(&self) -> Option<&PipeFailure> {
        let mut first = self.transport.as_deref();
        if let Some(process) = &self.process {
            if let Termination::Failed(error) = &process.termination
                && first.is_none_or(|old| error.precedes(old))
            {
                first = Some(error);
            }
            if let Some(Collection::Failed(error)) =
                process.capture.as_ref().map(|capture| &capture.state)
                && first.is_none_or(|old| error.precedes(old))
            {
                first = Some(error);
            }
        }
        first
    }

    fn cleanup(&self) -> Option<&StopFailure> {
        self.process.as_ref()?.cleanup.as_ref()
    }

    /// Write the retained stderr tail once, synchronously, without flushing.
    /// Use a trusted sink. This text may contain server-controlled bytes.
    /// An error may follow a partial write. The sink controls blocking and has
    /// no connection to the child or its descendants.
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
                        straumr_diagnostics::report!(crate::telemetry::Event::SftpPipeFailed {
                            session,
                            op: PipeOp::WriteDiagnostics,
                            kind: error.as_io().map_or_else(
                                || error.kind().into(),
                                straumr_host::failure::io_code
                            )
                        });
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Attribution of SSH diagnostics. Absent for custom transports.
    pub fn login_marks(&self) -> Option<crate::ssh::LoginMarks> {
        Some(self.capture()?.login.as_ref()?.marks)
    }

    /// Lines that could not establish a verdict. Absent without SSH parsing.
    pub fn login_evidence(&self) -> Option<crate::ssh::LoginEvidence> {
        Some(self.capture()?.login.as_ref()?.evidence)
    }

    /// An option refusal on shared stderr. This hint never determines the error category.
    pub fn rejected_option(&self) -> Option<crate::ssh::RejectedOption> {
        self.capture()?.login.as_ref()?.hint
    }

    /// Exit status when observed.
    pub fn exit(&self) -> Option<std::process::ExitStatus> {
        match self.process.as_ref()?.termination {
            Termination::Exited(status) => Some(status),
            _ => None,
        }
    }

    /// Exit code when the child exited normally.
    pub fn exit_code(&self) -> Option<crate::model::ExitCode> {
        self.exit()?.code().map(crate::model::ExitCode::new)
    }
    /// Terminating signal on Unix.
    pub fn signal(&self) -> Option<crate::model::SignalNumber> {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            self.exit()?.signal().map(crate::model::SignalNumber::new)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Nothing is known yet but whose failure it is.
    pub(crate) fn of(session: straumr_base::ids::SessionId) -> Self {
        Self {
            session: Some(session),
            ..Self::default()
        }
    }

    /// The number of the session that failed, as the diagnostic events about it have it.
    pub fn session(&self) -> Option<straumr_base::ids::SessionId> {
        self.session
    }

    pub(crate) fn is_silent(&self) -> bool {
        self.subsystem.is_none()
            && self.exit_code().is_none()
            && self.signal().is_none()
            && self.message().is_empty()
            && self.io().is_none()
            && self.cleanup().is_none()
    }

    /// The cleanup cause omitted from the primary error chain when I/O failed first.
    pub fn secondary_cause(&self) -> Option<&io::Error> {
        self.io()?;
        Some(&self.cleanup()?.source)
    }

    pub(crate) fn cause(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(failure) = self.io() {
            return Some(failure.source.cause());
        }
        if let Some(straumr_ssh::blocking::Error::Io(e)) =
            self.subsystem.as_ref().and_then(|s| s.error.as_deref())
        {
            return Some(&**e);
        }
        Some(&*self.cleanup()?.source)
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
        let mut detail = false;
        if let Some(error) = self.io() {
            write!(f, "{} failed", error.operation)?;
            detail = true;
        }
        if let Some(error) = self.cleanup() {
            if detail {
                f.write_str(", ")?;
            }
            write!(f, "{} failed", error.operation)?;
            detail = true;
        }
        if detail {
            if self.exit_code().is_none() && self.signal().is_none() && self.message().is_empty() {
                return Ok(());
            }
            f.write_str(": ")?;
        }
        let exit = self
            .exit_code()
            .map(|code| ("exit status", code.get()))
            .or_else(|| self.signal().map(|signal| ("signal", signal.get())));
        match (exit, self.message().is_empty()) {
            (Some((kind, value)), true) => write!(f, "{kind}: {value}, with no message"),
            (Some((kind, value)), false) => write!(f, "{} ({kind}: {value})", self.message()),
            (None, true) => f.write_str("no further detail"),
            (None, false) => write!(f, "{}", self.message()),
        }
    }
}
