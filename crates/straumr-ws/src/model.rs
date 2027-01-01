//! Types shared by ws operations and their reports.
/// The local WebSocket endpoint. Clients mask outgoing frames and servers
/// require incoming frames to be masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The accepting end.
    Server,
    /// The connecting end.
    Client,
}

/// Why a WebSocket engine failed a live connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsFailure {
    /// Invalid framing, masking, frame sequence or Close payload structure.
    Protocol,
    /// Invalid text or Close reason.
    InvalidUtf8,
    /// A frame exceeded the local limit.
    FrameTooLarge,
    /// A message exceeded the local limit.
    MessageTooLarge,
    /// Input ended without a closing handshake.
    UnexpectedEof,
    /// A mandatory reply could not be masked.
    ReplyMaskUnavailable,
    /// A connection buffer could not grow.
    AllocationFailed,
    /// A message, frame header or control frame stayed incomplete.
    MessageTimeout,
    /// The idle deadline passed without input.
    IdleTimeout,
}

/// Why a server policy refused a valid WebSocket opening request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyRefusal {
    /// The Host was outside the allowed names (403).
    Host,
    /// The Origin or its absence was disallowed (403).
    Origin,
    /// The client offered none of the required subprotocols (400).
    ProtocolRequired,
}

/// Secondary outcomes after the primary WebSocket result has been decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsCleanup {
    /// The failure Close could not be allocated.
    CloseAllocation,
    /// The TLS refusal goodbye failed.
    Goodbye(straumr_base::IoCode),
    /// The transport failed to end its output.
    Shutdown(straumr_base::IoCode),
    /// A refusal drain read failed.
    Discard(straumr_base::IoCode),
    /// The bounded refusal drain reached its byte limit.
    DrainLimit,
    /// The deadline ended refusal cleanup.
    Expired,
    /// A usable, flushed stream failed its one close attempt during dial cancellation.
    DialClose(straumr_base::IoCode),
}
