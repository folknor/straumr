use super::*;

/// A terminal WebSocket failure. Flush any queued output if the transport
/// still permits it, then close the socket. Status 1006 is never sent.
/// Sends return [`SendRefusal`]. Copying a validated event can only return [`AllocationFailed`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{CloseCode, Connection, WsError};
///
/// let mut conn = Connection::server();
/// // An unmasked frame from a client.
/// assert_eq!(conn.feed(&[0x81, 0x02, b'h', b'i']), 4);
/// let err = conn.poll().unwrap_err();
/// assert_eq!(err, WsError::UnmaskedFrame);
/// assert_eq!(err.close_code(), CloseCode::PROTOCOL_ERROR);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WsError {
    /// RSV1, RSV2, or RSV3 is set. This crate negotiates no extension, so no
    /// frame may set them (a compressed frame does). Close code 1002.
    ReservedBits,
    /// Opcode 0x3 to 0x7 or 0xB to 0xF. Close code 1002.
    ReservedOpcode,
    /// A control frame (close, ping, pong) without FIN. Close code 1002.
    FragmentedControl,
    /// A received control frame with a payload over 125 bytes. Close code
    /// 1002. Oversized local controls fail validation with [`InvalidControl::ControlTooLong`].
    ControlTooLong,
    /// A payload length not in its shortest encoding, or a 64-bit length
    /// with the most significant bit set. Close code 1002.
    InvalidLength,
    /// A server received an unmasked frame. Close code 1002.
    UnmaskedFrame,
    /// A client received a masked frame. Close code 1002.
    MaskedFrame,
    /// A continuation frame with no fragmented message in progress. Close
    /// code 1002.
    UnexpectedContinuation,
    /// A new text or binary frame while a fragmented message is in progress.
    /// Close code 1002.
    ExpectedContinuation,
    /// A text message (or close reason) that is not valid UTF-8, detected as
    /// soon as the offending byte arrives. Close code 1007.
    InvalidUtf8,
    /// A frame larger than [`Limits::max_frame`](crate::Limits::max_frame),
    /// refused from its header. Close code 1009.
    FrameTooLarge,
    /// A message larger than
    /// [`Limits::max_message`](crate::Limits::max_message), refused before
    /// the frame that would exceed it is read. Close code 1009.
    MessageTooLarge,
    /// A Close frame with a one-byte payload. Close code 1002.
    InvalidClosePayload,
    /// A received Close frame whose status code may not appear on the wire
    /// (1005, 1006, 1015, or an unassigned code). Close code 1002.
    InvalidCloseCode,
    /// The peer closed the transport without a closing handshake. No Close
    /// frame can be sent; the status is 1006 (abnormal closure).
    UnexpectedEof,
    /// A mandatory reply could not be masked. The connection failed
    /// without a Close frame (abnormal closure, 1006). Flush what was
    /// queued before, then close the transport.
    ReplyMaskUnavailable(RngError),
    /// No byte arrived for the keepalive's idle timeout. A Close with 1001
    /// (Going Away) was queued; flush it with a short write deadline, then
    /// close the transport.
    IdleTimeout,
    /// The closing handshake, a final write or transport shutdown ran out of time.
    /// Nothing more is sent (1006 is reported, never sent); close the
    /// transport.
    CloseTimeout,
    /// A data message, a frame header, or a control frame stayed incomplete
    /// past the message timeout (a slow peer holds its memory). A Close with 1008 was queued; flush it,
    /// then close the transport.
    MessageTimeout,
    /// The transport took no output for the write timeout
    /// ([`Connection::with_write_timeout`](crate::Connection::with_write_timeout)), though
    /// there was some all the time. Nothing more is sent (1006 is reported, never sent);
    /// close the transport.
    WriteTimeout,
    /// A connection buffer could not grow for input or for a reply, which ends
    /// the connection, with a 1011 Close when there is enough memory to queue it.
    /// A send that finds no memory is refused with
    /// [`SendRefusal::AllocationFailed`].
    AllocationFailed,
}

impl WsError {
    /// For a connection failure, its status code: the code of the Close
    /// frame to send if possible, or 1006 for abnormal closure (EOF,
    /// close or write timeout, or failure to obtain a mandatory reply's mask).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, WsError};
    ///
    /// assert_eq!(WsError::InvalidUtf8.close_code(), CloseCode::INVALID_PAYLOAD);
    /// assert_eq!(WsError::FrameTooLarge.close_code(), CloseCode::MESSAGE_TOO_BIG);
    /// assert_eq!(WsError::UnexpectedEof.close_code(), CloseCode::ABNORMAL);
    /// ```
    #[must_use]
    pub const fn close_code(&self) -> CloseCode {
        self.disposition().0
    }

    // Transport deadlines have their own diagnostics in the driver.
    pub(crate) const fn disposition(self) -> (CloseCode, Option<straumr_diagnostics::WsFailure>) {
        use straumr_diagnostics::WsFailure as Cause;
        let (status, cause) = match self {
            Self::ReservedBits
            | Self::ReservedOpcode
            | Self::FragmentedControl
            | Self::ControlTooLong
            | Self::InvalidLength
            | Self::UnmaskedFrame
            | Self::MaskedFrame
            | Self::UnexpectedContinuation
            | Self::ExpectedContinuation
            | Self::InvalidClosePayload
            | Self::InvalidCloseCode => (CloseCode::PROTOCOL_ERROR, Cause::Protocol),
            Self::InvalidUtf8 => (CloseCode::INVALID_PAYLOAD, Cause::InvalidUtf8),
            Self::FrameTooLarge => (CloseCode::MESSAGE_TOO_BIG, Cause::FrameTooLarge),
            Self::MessageTooLarge => (CloseCode::MESSAGE_TOO_BIG, Cause::MessageTooLarge),
            Self::UnexpectedEof => (CloseCode::ABNORMAL, Cause::UnexpectedEof),
            Self::ReplyMaskUnavailable(_) => (CloseCode::ABNORMAL, Cause::ReplyMaskUnavailable),
            Self::IdleTimeout => (CloseCode::GOING_AWAY, Cause::IdleTimeout),
            Self::MessageTimeout => (CloseCode::POLICY_VIOLATION, Cause::MessageTimeout),
            Self::AllocationFailed => (CloseCode::INTERNAL_ERROR, Cause::AllocationFailed),
            Self::CloseTimeout | Self::WriteTimeout => return (CloseCode::ABNORMAL, None),
        };
        (status, Some(cause))
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::ReservedBits => "reserved bits set, and no extension was negotiated",
            Self::ReservedOpcode => "reserved opcode",
            Self::FragmentedControl => "fragmented control frame",
            Self::ControlTooLong => "received a control frame payload over 125 bytes",
            Self::InvalidLength => "payload length not minimally encoded or over 2^63",
            Self::UnmaskedFrame => "unmasked frame from a client",
            Self::MaskedFrame => "masked frame from a server",
            Self::UnexpectedContinuation => "continuation frame without a message in progress",
            Self::ExpectedContinuation => "new data frame inside a fragmented message",
            Self::InvalidUtf8 => "text is not valid UTF-8",
            Self::FrameTooLarge => "frame exceeds the configured limit",
            Self::MessageTooLarge => "message exceeds the configured limit",
            Self::InvalidClosePayload => "close frame payload of one byte",
            Self::InvalidCloseCode => "close status code not allowed on the wire",
            Self::UnexpectedEof => "transport closed without a closing handshake",
            Self::ReplyMaskUnavailable(_) => "could not mask a mandatory reply",
            Self::IdleTimeout => "no input within the idle timeout",
            Self::CloseTimeout => "the connection did not finish closing within the close timeout",
            Self::MessageTimeout => "a message stayed incomplete past the message timeout",
            Self::WriteTimeout => "the stream took no output within the write timeout",
            Self::AllocationFailed => "memory for a connection buffer could not be allocated",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for WsError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReplyMaskUnavailable(error) => Some(error),
            _ => None,
        }
    }
}
