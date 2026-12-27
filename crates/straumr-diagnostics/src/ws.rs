/// The local WebSocket endpoint. Clients mask outgoing frames and servers
/// require incoming frames to be masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WsRole {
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
pub enum WsRefusal {
    /// The Host was outside the allowed names (403).
    Host,
    /// The Origin or its absence was disallowed (403).
    Origin,
    /// The client offered none of the required subprotocols (400).
    ProtocolRequired,
}
