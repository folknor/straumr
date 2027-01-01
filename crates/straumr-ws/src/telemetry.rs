//! Structured observations of ws operations.
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject,
    Level::{Debug, Warn},
    Metadata as Meta,
};
straumr_diagnostics::events! {Event {
    /// An optional keepalive Ping could not be allocated. The connection stays open.
    WsPingAllocationFailed {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
    } => Meta::new(Warn, Some(Subject::Connection(connection))),
    /// The original failure or refusal still determines the caller's result.
    WsCleanupIncomplete {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
        /// Result of cleanup.
        outcome: WsCleanup,
    } => Meta::new(Debug, Some(Subject::Connection(connection))),
    /// A mask refill failed on a live connection.
    WsEntropyUnavailable {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
    } => Meta::new(Warn, Some(Subject::Connection(connection))),
    /// The closing handshake, or the output behind it, took longer than it may.
    ///
    /// Events of a WebSocket have the number of its connection: the one that the client dialled
    /// or the HTTP server accepted, or a new one if nobody gave it one. The connection says it
    /// too. Those that find no room in a turn are counted in `ReportsOmitted`.
    WsCloseTimeout {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
    } => Meta::new(Debug, Some(Subject::Connection(connection))),
    /// The engine failed the connection, once, even if a driver returns an
    /// earlier I/O error. Transport deadlines are reported separately.
    WsFailed {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
        /// Local endpoint role.
        role: Role,
        /// Reason for this outcome.
        cause: WsFailure,
    } => Meta::new(
        if cause == WsFailure::AllocationFailed {
            Warn
        } else {
            Debug
        },
        Some(Subject::Connection(connection)),
    ),
    /// One negative policy check, whether or not a response was sent.
    WsRefused {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
        /// Reason for this outcome.
        cause: PolicyRefusal,
    } => Meta::new(Debug, Some(Subject::Connection(connection))),
    /// The engine suppressed a Pong.
    WsPongSuppressed {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
    } => Meta::new(Debug, Some(Subject::Connection(connection))),
    /// The refusal could not be written.
    WsRefusalWriteFailed {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
        /// I/O category and optional system code.
        kind: straumr_base::IoCode,
    } => Meta::new(Debug, Some(Subject::Connection(connection))),
    /// A write deadline expired.
    WsWriteTimeout {
        /// Connection that owns the WebSocket.
        connection: ConnectionId,
    } => Meta::new(Debug, Some(Subject::Connection(connection))),
}}
