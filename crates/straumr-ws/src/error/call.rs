use super::*;

/// Why a WebSocket operation was refused without changing the connection.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CallRefusal {
    /// More output claimed than was available.
    OutputCount {
        /// Bytes available in the queue.
        offered: usize,
        /// Bytes the caller claimed.
        reported: usize,
    },
    /// A raw header has more than three reserved bits.
    ReservedBits,
    /// A payload length exceeds the wire range.
    InvalidLength,
    /// A control header must be final.
    FragmentedControl,
    /// Control frame payload over 125 bytes.
    ControlTooLong,
    /// Close code is reserved, unassigned or unavailable to this role.
    CloseCodeNotSendable,
    /// Close reason over 123 bytes.
    ReasonTooLong,
    /// A Close frame was already sent.
    CloseAlreadySent,
    /// The connection failed.
    ConnectionFailed,
    /// A fragmented message is being sent.
    FragmentInProgress {
        /// The kind of the message being sent.
        kind: MessageKind,
    },
    /// A fragmented message of the other type is being sent.
    OtherKindInProgress,
    /// A client masks every frame; prepared messages are for servers.
    ClientCannotSendPrepared,
    /// A prepared frame exceeds this recipient's outgoing frame limit.
    PreparedFrameTooLarge,
    /// Buffer shorter than the header.
    HeaderBufferShort,
    /// There was no memory to queue what was to be sent. Earlier output is intact.
    AllocationFailed,
}

impl fmt::Display for CallRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputCount { offered, reported } => write!(
                f,
                "reported {reported} output bytes for {offered} available"
            ),
            Self::ControlTooLong => {
                f.write_str("cannot send a control frame payload over 125 bytes")
            }
            Self::CloseCodeNotSendable => {
                f.write_str("close code may not be sent by this endpoint")
            }
            Self::FragmentedControl => f.write_str("A control header must be final."),
            Self::InvalidLength => f.write_str("A payload length exceeds the wire range."),
            Self::ReservedBits => f.write_str("A raw header has more than three reserved bits."),
            Self::ReasonTooLong => f.write_str("close reason over 123 bytes"),
            Self::CloseAlreadySent => f.write_str("a Close frame was already sent"),
            Self::ConnectionFailed => f.write_str("the connection failed"),
            Self::FragmentInProgress { kind } => {
                write!(f, "a fragmented {kind:?} message is being sent")
            }
            Self::OtherKindInProgress => {
                f.write_str("a fragmented message of the other type is being sent")
            }
            Self::ClientCannotSendPrepared => {
                f.write_str("a client masks every frame; prepared messages are for servers")
            }
            Self::PreparedFrameTooLarge => f.write_str("prepared frame exceeds the send limit"),
            Self::HeaderBufferShort => f.write_str("buffer shorter than the header"),
            Self::AllocationFailed => f.write_str("no memory to queue what was to be sent"),
        }
    }
}
