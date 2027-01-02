//! Structured observations of sftp operations.
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject,
    Level::{Debug, Warn},
    Metadata as Meta,
};
straumr_diagnostics::events! {Event {
    /// The server refused to close a file or directory handle.
    ///
    /// Every event of a session has its number, which is unique in the process and counts from
    /// one. See [`crate::Sftp::session`] and [`crate::Error::session`] for correlation.
    SftpCloseRefused {
        /// Session that owns this operation.
        session: SessionId,
        /// Wire request number.
        request: RequestId,
        /// Status returned by the server.
        status: StatusCode,
        /// The session handled this close as cleanup without a caller ticket.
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
    /// Remote subsystem reported failure. A missing code indicates a signal.
    SftpUnsuccessfulExit {
        /// Session that owns this operation.
        session: SessionId,
        /// Exit code, when available.
        code: Option<u32>,
    } => Meta::new(Warn, Some(Subject::Session(session))),
#[cfg(any(test, straumr_sftp_peer))]
    /// A background worker went away while it still had work.
    SftpWorkerLost {
        /// Session that owns this operation.
        session: SessionId,
        /// Role of the lost worker.
        role: straumr_host::ThreadRole,
    } => Meta::new(Warn, Some(Subject::Session(session))),
#[cfg(any(test, straumr_sftp_peer))]
    /// An operation on a session pipe failed.
    SftpPipeFailed {
        /// Session that owns this operation.
        session: SessionId,
        /// Operation that failed.
        op: PipeOp,
        /// I/O category and optional system code.
        kind: straumr_base::IoCode,
    } => Meta::new(
        Debug, Some(Subject::Session(session)),
    ),
    /// A caller's sink failed while copying the retained SSH stderr tail.
    SftpDiagnosticsFailed {
        /// Session that supplied the diagnostics.
        session: SessionId,
        /// Sink error category and optional system code.
        kind: straumr_base::IoCode,
    } => Meta::new(Warn, Some(Subject::Session(session))),
    /// Closing a session was not finished in the time that it may take, and the session has ended
    /// all the same. Every request had its answer by then.
    SftpShutdownTimedOut {
        /// Session that owns this operation.
        session: SessionId,
        /// Shutdown budget capped by the session deadline, before the separate EOF cap.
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
