use super::*;

/// Why a send was refused without changing the connection.
/// A refusal carries no Close status.
///
/// ```compile_fail
/// let refusal = straumr_ws::Connection::server().send_ping(&[0; 126]).unwrap_err();
/// refusal.close_code();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SendRefusal {
    /// A control payload or a Close reason too long for its frame.
    Invalid(InvalidControl),
    /// The mask source failed. No frames from the send were committed.
    RandomUnavailable(EntropyError),
    /// Drain queued output or finish the pending send before retrying.
    Busy,
    /// Even an empty queue cannot hold this send.
    TooLarge {
        /// Encoded bytes, including headers and masks.
        size: usize,
        /// Configured output budget.
        limit: u64,
    },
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
    /// Only a client starts a Close with
    /// [`CloseCode::MANDATORY_EXTENSION`](crate::CloseCode::MANDATORY_EXTENSION)
    /// (1010). A server that receives one still echoes it.
    ServerCannotInitiateMandatoryExtension,
    /// A client masks every frame; prepared messages are for servers.
    ClientCannotSendPrepared,
    /// A prepared frame exceeds this recipient's outgoing frame limit.
    PreparedFrameTooLarge,
    /// There was no memory to queue what was to be sent. Earlier output is intact.
    AllocationFailed,
}

impl fmt::Display for SendRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => fmt::Display::fmt(error, f),
            Self::RandomUnavailable(_) => f.write_str("could not obtain a masking key"),
            Self::Busy => f.write_str("pending output prevents this send"),
            Self::TooLarge { size, limit } => {
                write!(f, "send needs {size} bytes with an output limit of {limit}")
            }
            Self::CloseAlreadySent => f.write_str("a Close frame was already sent"),
            Self::ConnectionFailed => f.write_str("the connection failed"),
            Self::FragmentInProgress { kind } => {
                write!(f, "a fragmented {kind:?} message is being sent")
            }
            Self::OtherKindInProgress => {
                f.write_str("a fragmented message of the other type is being sent")
            }
            Self::ServerCannotInitiateMandatoryExtension => {
                f.write_str("only a client starts a Close with code 1010")
            }
            Self::ClientCannotSendPrepared => {
                f.write_str("a client masks every frame; prepared messages are for servers")
            }
            Self::PreparedFrameTooLarge => f.write_str("prepared frame exceeds the send limit"),
            Self::AllocationFailed => f.write_str("no memory to queue what was to be sent"),
        }
    }
}

impl std::error::Error for SendRefusal
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RandomUnavailable(e) => Some(e),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for SendRefusal {}

/// A value could not be constructed or copied. No connection was changed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueError {
    /// The control payload or Close reason was too long.
    Invalid(InvalidControl),
    /// Preparing the message would exceed the caller's wire byte ceiling.
    TooLarge,
    /// No memory for the value.
    AllocationFailed,
}
impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid(error) => return error.fmt(f),
            Self::TooLarge => "encoded message exceeds the supplied ceiling",
            Self::AllocationFailed => return AllocationFailed.fmt(f),
        })
    }
}
impl std::error::Error for ValueError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ValueError {}

impl From<InvalidControl> for SendRefusal {
    fn from(error: InvalidControl) -> Self {
        Self::Invalid(error)
    }
}

/// Whether output acknowledgement was refused or the connection failed after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvanceError {
    /// Nothing was acknowledged.
    Count(straumr_base::BadCount),
    /// Bytes were acknowledged but an owed Pong could not be queued.
    Failed(WsError),
}
impl fmt::Display for AdvanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count(_) => f.write_str("invalid WebSocket output count"),
            Self::Failed(_) => f.write_str("WebSocket failed after writing output"),
        }
    }
}
impl std::error::Error for AdvanceError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Count(e) => Some(e),
            Self::Failed(e) => Some(e),
        }
    }
}
impl straumr_base::QuotesNobody for AdvanceError {}

/// A control payload or Close reason does not fit its frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidControl {
    /// A control payload exceeds 125 bytes.
    ControlTooLong,
    /// A Close reason exceeds 123 bytes.
    ReasonTooLong,
}
impl fmt::Display for InvalidControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ControlTooLong => "control frame payload over 125 bytes",
            Self::ReasonTooLong => "close reason over 123 bytes",
        })
    }
}
impl std::error::Error for InvalidControl
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidControl {}
impl From<InvalidControl> for ValueError {
    fn from(error: InvalidControl) -> Self {
        Self::Invalid(error)
    }
}

/// The allocation for a copy of an already validated value failed.
/// The original value and connection are unchanged.
///
/// ```compile_fail
/// fn copy(event: straumr_ws::Event<'_>) {
///     if let Err(error) = event.to_message() {
///         error.close_code();
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AllocationFailed;

impl fmt::Display for AllocationFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no memory for the WebSocket value")
    }
}
impl std::error::Error for AllocationFailed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for AllocationFailed {}
impl From<AllocationFailed> for ValueError {
    fn from(_: AllocationFailed) -> Self {
        Self::AllocationFailed
    }
}
