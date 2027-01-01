use core::fmt;

use straumr_base::entropy::EntropyError;

use crate::engine::CloseCode;

/// A terminal WebSocket failure. Flush any queued output if the transport
/// still permits it, then close the socket.
/// Sends return [`SendRefusal`](crate::SendRefusal). Copying a validated event can only return
/// [`AllocationFailed`](crate::AllocationFailed).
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
/// assert_eq!(err.close_code(), Some(CloseCode::PROTOCOL_ERROR));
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
    /// 1002. Oversized local controls fail validation with [`InvalidControl::ControlTooLong`](crate::InvalidControl::ControlTooLong).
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
    /// soon as the offending byte arrives, or as soon as the length of the final frame has
    /// no room for the rest of a character. Close code 1007.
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
    /// is sent.
    UnexpectedEof,
    /// A mandatory reply could not be masked. The connection failed
    /// without a Close frame. Flush what was
    /// queued before, then close the transport.
    ReplyMaskUnavailable(EntropyError),
    /// No byte arrived for the keepalive's idle timeout. A Close with 1001
    /// (Going Away) was queued; flush it with a short write deadline, then
    /// close the transport.
    IdleTimeout,
    /// The closing handshake, a final write or transport shutdown ran out of time.
    /// Nothing more is sent; close the transport.
    CloseTimeout,
    /// A data message, a frame header, or a control frame stayed incomplete
    /// past the message timeout (a slow peer holds its memory). A Close with 1008 was queued; flush it,
    /// then close the transport.
    MessageTimeout,
    /// The transport took no output for the write timeout
    /// ([`ConnectionOptions::with_write_timeout`](crate::ConnectionOptions::with_write_timeout)), though
    /// there was some all the time. Nothing more is sent;
    /// close the transport.
    WriteTimeout,
    /// A connection buffer could not grow for input or for a reply, which ends
    /// the connection, with a 1011 Close when there is enough memory to queue it.
    /// A send that finds no memory is refused with
    /// [`SendRefusal::AllocationFailed`](crate::SendRefusal::AllocationFailed).
    AllocationFailed,
}

/// What a failure calls for. The two are independent: transport deadlines
/// have their own diagnostics in the driver.
pub(super) struct Disposition {
    /// The status of the Close to send, or `None` to send no Close at all.
    pub(super) close: Option<CloseCode>,
    pub(super) cause: Option<crate::model::WsFailure>,
}

impl WsError {
    /// The status code of the Close that this failure calls for, if one can
    /// still be sent. `None` if it calls for none: the transport ended or no
    /// longer takes output, or the reply that failed could not be masked.
    /// Other APIs report 1006 for these.
    ///
    /// It does not say whether a Close was queued: one may have been sent
    /// before the failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, WsError};
    ///
    /// assert_eq!(WsError::InvalidUtf8.close_code(), Some(CloseCode::INVALID_PAYLOAD));
    /// assert_eq!(WsError::FrameTooLarge.close_code(), Some(CloseCode::MESSAGE_TOO_BIG));
    /// assert_eq!(WsError::UnexpectedEof.close_code(), None);
    /// ```
    #[must_use]
    pub const fn close_code(&self) -> Option<CloseCode> {
        self.disposition().close
    }

    pub(super) const fn disposition(self) -> Disposition {
        use crate::model::WsFailure as Cause;
        let (close, cause) = match self {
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
            | Self::InvalidCloseCode => (Some(CloseCode::PROTOCOL_ERROR), Some(Cause::Protocol)),
            Self::InvalidUtf8 => (Some(CloseCode::INVALID_PAYLOAD), Some(Cause::InvalidUtf8)),
            Self::FrameTooLarge => (Some(CloseCode::MESSAGE_TOO_BIG), Some(Cause::FrameTooLarge)),
            Self::MessageTooLarge => (
                Some(CloseCode::MESSAGE_TOO_BIG),
                Some(Cause::MessageTooLarge),
            ),
            Self::IdleTimeout => (Some(CloseCode::GOING_AWAY), Some(Cause::IdleTimeout)),
            Self::MessageTimeout => (
                Some(CloseCode::POLICY_VIOLATION),
                Some(Cause::MessageTimeout),
            ),
            Self::AllocationFailed => (
                Some(CloseCode::INTERNAL_ERROR),
                Some(Cause::AllocationFailed),
            ),
            Self::UnexpectedEof => (None, Some(Cause::UnexpectedEof)),
            Self::ReplyMaskUnavailable(_) => (None, Some(Cause::ReplyMaskUnavailable)),
            Self::CloseTimeout | Self::WriteTimeout => (None, None),
        };
        Disposition { close, cause }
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReplyMaskUnavailable(error) => Some(error),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for WsError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_error_protocol_errors_map_to_close_codes() {
        assert_eq!(
            WsError::ReservedOpcode.close_code(),
            Some(CloseCode::PROTOCOL_ERROR)
        );
        assert_eq!(
            WsError::MessageTooLarge.close_code(),
            Some(CloseCode::MESSAGE_TOO_BIG)
        );
        for error in [
            WsError::UnexpectedEof,
            WsError::CloseTimeout,
            WsError::WriteTimeout,
        ] {
            assert_eq!(error.close_code(), None);
        }
    }
}
