//! Structured observations of sftp operations.
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject,
    Level::{Debug, Warn},
    Metadata as Meta,
};
straumr_diagnostics::events! {Event {
    /// The server refused to close a file.
    ///
    /// Every event of a session has its number, which is unique in the process and counts from
    /// one. The session says it too, and so does an error that ended one.
    SftpCloseRefused {
        /// Session that owns this operation.
        session: SessionId,
        /// Wire request number.
        request: RequestId,
        /// Status returned by the server.
        status: StatusCode,
        /// The caller had stopped waiting for the reply.
        abandoned: bool,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// Temporary upload name generation failed before any remote change.
    SftpUploadEntropyUnavailable {
        /// Session that owns this operation.
        session: SessionId,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// The caller collected a bounded change history with these omissions.
    SftpChangesForgotten {
        /// Session that owns this operation.
        session: SessionId,
        /// Number of changes.
        count: u64,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// `ssh` has taken a host key that it did not know.
    SftpHostKeyAccepted {
        /// Session that owns this operation.
        session: SessionId,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// `ssh` has warned that the connection has no post-quantum key exchange, so that whoever
    /// records it may be able to read it one day.
    ///
    /// Without this event nothing is known: an older `ssh` does not warn, and neither does one
    /// whose options or configuration choose the key exchange or turn the warning off.
    SftpKeyExchangeWarned {
        /// Session that owns this operation.
        session: SessionId,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// A driver finished opening a usable session.
    SftpStarted {
        /// Session that owns this operation.
        session: SessionId,
    } => Meta::new(Debug, Some(Subject::Session(session))),
    /// The first end of a session, including an opening that failed or was given up.
    SftpEnded {
        /// Session that owns this operation.
        session: SessionId,
        /// Reason for the end.
        reason: SessionEnd,
    } => Meta::new(Debug, Some(Subject::Session(session))),
    /// The session asked the system to kill its process. A refusal is reported separately
    /// as [`ProcessStopFailed`](straumr_host::telemetry::Event::ProcessStopFailed). The process may still be running.
    SftpProcessStopRequested {
        /// Session that owns this operation.
        session: SessionId,
        /// The number that the system gave the process.
        pid: straumr_host::process::ProcessId,
    } => Meta::new(Debug, Some(Subject::Session(session))),
    /// A child exited unsuccessfully after the server answered all requests.
    SftpUnsuccessfulExit {
        /// Session that owns this operation.
        session: SessionId,
        /// Exit code, when available.
        code: Option<i32>,
        /// Terminating signal, when available.
        signal: Option<i32>,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// A background worker went away while it still had work.
    SftpWorkerLost {
        /// Session that owns this operation.
        session: SessionId,
        /// Role of the lost worker.
        role: straumr_host::ThreadRole,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// An operation on a session pipe or its child process failed.
    SftpPipeFailed {
        /// Session that owns this operation.
        session: SessionId,
        /// Operation that failed.
        op: PipeOp,
        /// I/O category and optional system code.
        kind: straumr_base::IoCode,
    } => Meta::new(
        if op.is_transport() { Debug } else { Warn },
        Some(Subject::Session(session)),
    ),
    /// Closing a session was not finished in the time that it may take, and the session has ended
    /// all the same. Every request had its answer by then. A process that still runs is told to
    /// end.
    SftpShutdownTimedOut {
        /// Session that owns this operation.
        session: SessionId,
        /// Time allowed for shutdown.
        timeout: std::time::Duration,
    } => Meta::new(Debug, Some(Subject::Session(session))),
    /// An interrupted upload may have left its temporary file on the server.
    SftpUploadTemporaryRetained {
        /// Session that owns this operation.
        session: SessionId,
        /// Opening change of the upload.
        upload: ChangeId,
        /// The client knows the temporary file remains.
        confirmed: bool,
    } => Meta::new(Warn, Some(Subject::Session(session))),
}}
