//! Error types: protocol and usage errors on an open connection
//! ([`WsError`]) and opening-handshake refusals ([`RequestRefusal`]).

use std::{fmt, io, sync::Arc};

use straumr_base::{Known, Shown};
use straumr_crypto::rng::RngError;

use crate::{PolicyRefusal, close::CloseCode, message::MessageKind};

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

/// Why a connection failed, or why a call was refused.
///
/// Two kinds, told apart by [`close_code`](WsError::close_code):
///
/// - **Connection failures** (`Some(code)`): the peer broke the protocol, a
///   budget was exceeded, or the transport ended early. The connection fails
///   as RFC 6455 section 7.1.7 requires: it queues a Close frame with that
///   code (except for 1006, which is never sent), stops reading, and reports
///   the error once. Flush the output, then close the socket.
/// - **Refused calls** (`None`): the call did nothing and the connection is unchanged.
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
    /// 1002. Encoding an oversized control returns [`CallRefusal::ControlTooLong`].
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
    /// A call was refused without changing the connection.
    Refused(CallRefusal),
    /// The random source failed during opening, setup or a send. The
    /// operation queued nothing.
    RandomUnavailable(RngError),
    /// A mandatory reply could not be masked. The connection failed
    /// without a Close frame (abnormal closure, 1006). Flush what was
    /// queued before, then close the transport.
    ReplyMaskUnavailable(RngError),
    /// Refused: the send would take the pending output over
    /// [`Limits::max_output`](crate::Limits::max_output). Nothing was
    /// queued. Write the output and retry once
    /// [`buffered_output`](crate::Connection::buffered_output) has fallen,
    /// or close by policy (1008, or 1013 Try Again Later): the peer is not
    /// reading.
    OutputFull,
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
    /// [`CallRefusal::AllocationFailed`].
    AllocationFailed,
}

impl WsError {
    /// For a connection failure, its status code: the code of the Close
    /// frame to send if possible, or 1006 for abnormal closure (EOF,
    /// close or write timeout, or failure to obtain a mandatory reply's mask).
    /// `None` for a refused call, which leaves the connection unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, WsError};
    ///
    /// assert_eq!(WsError::InvalidUtf8.close_code(), Some(CloseCode::INVALID_PAYLOAD));
    /// assert_eq!(WsError::FrameTooLarge.close_code(), Some(CloseCode::MESSAGE_TOO_BIG));
    /// assert_eq!(WsError::UnexpectedEof.close_code(), Some(CloseCode::ABNORMAL));
    /// assert_eq!(WsError::Refused(straumr_ws::CallRefusal::ReasonTooLong).close_code(), None);
    /// ```
    #[must_use]
    pub const fn close_code(&self) -> Option<CloseCode> {
        match self {
            Self::CloseTimeout | Self::WriteTimeout => Some(CloseCode::ABNORMAL),
            other => match other.engine_failure() {
                Some(failure) => Some(failure.status),
                None => None,
            },
        }
    }

    pub(crate) const fn engine_failure(self) -> Option<EngineFailure> {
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
            Self::CloseTimeout
            | Self::WriteTimeout
            | Self::Refused(_)
            | Self::RandomUnavailable(_)
            | Self::OutputFull => return None,
        };
        Some(EngineFailure {
            error: self,
            status,
            cause,
        })
    }
}

/// Only the exhaustive disposition above can authorize a terminal engine transition.
pub(crate) struct EngineFailure {
    pub(crate) error: WsError,
    status: CloseCode,
    pub(crate) cause: straumr_diagnostics::WsFailure,
}

impl EngineFailure {
    pub(crate) fn reply(&self) -> Option<CloseCode> {
        self.status.is_sendable().then_some(self.status)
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
            Self::Refused(reason) => return fmt::Display::fmt(reason, f),
            Self::RandomUnavailable(_) => {
                "could not obtain random bytes for a nonce or masking key"
            }
            Self::ReplyMaskUnavailable(_) => "could not mask a mandatory reply",
            Self::OutputFull => "the send would exceed the output budget",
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
            Self::RandomUnavailable(error) | Self::ReplyMaskUnavailable(error) => Some(error),
            _ => None,
        }
    }
}

/// Why an opening handshake was refused.
///
/// On the server, answer with [`write_response`](RequestRefusal::write_response)
/// (or, behind an HTTP layer, with [`status`](RequestRefusal::status) and
/// [`response_fields`](RequestRefusal::response_fields)), then
/// close the connection.
///
/// # Ending the connection
///
/// Do not just close the socket behind the response. If input is left in it, as behind a head that
/// was too large, or if some still comes, the system answers with a reset, and the client may not
/// get to read the refusal. Shut the write side down once the response is out, with the
/// close_notify of TLS before that, and then read and throw away until the client closes too, for
/// a limited time and number of bytes. The drivers of this crate do so, and so does straumr-server
/// where it finds input unread.
///
/// # Examples
///
/// ```
/// use straumr_ws::{RequestRefusal, ServerHandshake};
///
/// let headers = [("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
///                ("Sec-WebSocket-Version", b"8"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ==")];
/// let err = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", headers).unwrap_err();
/// assert_eq!(err, RequestRefusal::UnsupportedVersion);
/// assert_eq!(err.status(), 426);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestRefusal {
    /// The server could not retain the request.
    AllocationFailed,
    /// The request method is not `GET`.
    NotGet,
    /// The HTTP version, target form or extension offer violates opening rules.
    MalformedHead,
    /// HTTP parsing failed before the WebSocket rules could be checked.
    HttpHead(straumr_http_core::PeerError),
    /// The head has more bytes than whoever read it here allows: the
    /// [`AcceptPolicy::max_request_head`](crate::AcceptPolicy::max_request_head) of a raw one, or
    /// the ceiling of straumr-http-core for one that
    /// [`ServerHandshake::from_request`](crate::ServerHandshake::from_request) puts together.
    /// Answered with 431.
    HeadTooLarge(straumr_http_core::OverLimit),
    /// Missing, repeated or invalid `Host` authority.
    InvalidHost,
    /// More than one `Origin` field, or one that is not visible ASCII.
    InvalidOrigin,
    /// No `Upgrade` field listing `websocket`.
    MissingUpgrade,
    /// No `Connection` field listing `upgrade`.
    MissingConnectionUpgrade,
    /// No `Sec-WebSocket-Key` field, or more than one.
    MissingKey,
    /// `Sec-WebSocket-Key` is not the base64 encoding of 16 bytes.
    InvalidKey,
    /// `Sec-WebSocket-Version` is missing, repeated, or not `13`.
    UnsupportedVersion,
    /// A `Sec-WebSocket-Protocol` offer is invalid or exceeds the limit.
    InvalidProtocol,
    /// The upgrade request declares or expects a body or has invalid framing. The bytes after the head must be
    /// WebSocket frames only, or a front proxy that reads the body would
    /// disagree with this end about where the frames start (request
    /// smuggling). Answer `400`.
    UnexpectedBody,
    /// The request was valid but the server policy refused it.
    Policy(PolicyRefusal),
}

impl fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotGet => f.write_str("the opening handshake must be a GET request"),
            Self::AllocationFailed => f.write_str("cannot allocate opening storage"),
            Self::HttpHead(error) => error.fmt(f),
            Self::MalformedHead => {
                f.write_str("the HTTP version, target form or extension offer is not acceptable")
            }
            Self::HeadTooLarge(limit) => limit.fmt(f),
            Self::InvalidHost => f.write_str("missing, repeated, or invalid Host"),
            Self::InvalidOrigin => f.write_str("repeated or invalid Origin"),
            Self::MissingUpgrade => f.write_str("missing `Upgrade: websocket`"),
            Self::MissingConnectionUpgrade => f.write_str("missing `Connection: upgrade`"),
            Self::MissingKey => write!(f, "missing or repeated {}", crate::fields::KEY_FIELD),
            Self::InvalidKey => write!(
                f,
                "{} is not 16 base64-encoded bytes",
                crate::fields::KEY_FIELD
            ),
            Self::UnsupportedVersion => write!(
                f,
                "{} must be {}",
                crate::fields::VERSION_FIELD,
                crate::fields::VERSION
            ),
            Self::InvalidProtocol => {
                f.write_str("invalid, repeated, or excessive subprotocol offer")
            }
            Self::UnexpectedBody => {
                f.write_str("the upgrade request declares a body or has invalid framing")
            }
            Self::Policy(PolicyRefusal::Origin) => {
                f.write_str("the Origin is not allowed to connect")
            }
            Self::Policy(PolicyRefusal::ProtocolRequired) => {
                f.write_str("none of the server's subprotocols was offered")
            }
            Self::Policy(PolicyRefusal::Host) => {
                f.write_str("the Host is not one of this server's names")
            }
        }
    }
}

/// `HttpHead` prints the rule itself, so it is no source as well: whoever prints
/// the whole chain would read it twice.
impl core::error::Error for RequestRefusal where Self: Send + Sync + 'static {}

impl RequestRefusal {
    /// The HTTP status a server should answer a refused request with: 426
    /// for an unsupported version, 431 for an oversized head, 403 for a
    /// refused Origin or Host, 400 otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::RequestRefusal::InvalidKey.status(), 400);
    /// assert_eq!(straumr_ws::RequestRefusal::UnsupportedVersion.status(), 426);
    /// assert_eq!(straumr_ws::RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin).status(), 403);
    /// ```
    #[must_use]
    pub const fn status(&self) -> straumr_http_core::RefusalStatus {
        match self {
            Self::AllocationFailed => straumr_http_core::RefusalStatus::SERVICE_UNAVAILABLE,
            Self::UnsupportedVersion => straumr_http_core::RefusalStatus::UPGRADE_REQUIRED,
            Self::HttpHead(error) if crate::head::exceeds_budget(*error) => {
                straumr_http_core::RefusalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            Self::HeadTooLarge(_) => {
                straumr_http_core::RefusalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            Self::Policy(PolicyRefusal::Origin | PolicyRefusal::Host) => {
                straumr_http_core::RefusalStatus::FORBIDDEN
            }
            Self::NotGet
            | Self::HttpHead(_)
            | Self::MalformedHead
            | Self::InvalidHost
            | Self::InvalidOrigin
            | Self::MissingUpgrade
            | Self::MissingConnectionUpgrade
            | Self::MissingKey
            | Self::InvalidKey
            | Self::InvalidProtocol
            | Self::UnexpectedBody
            | Self::Policy(PolicyRefusal::ProtocolRequired) => {
                straumr_http_core::RefusalStatus::BAD_REQUEST
            }
        }
    }

    /// Additional handshake fields for an HTTP layer supplying its own
    /// status line, empty body framing and Connection: close.
    pub fn response_fields(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        crate::fields::refusal_fields(self.status())
    }

    /// Appends the complete HTTP response refusing the request: the
    /// [`status`](Self::status) line, upgrade and supported version for an
    /// unsupported version, an empty body, and `connection: close`.
    /// [End the connection](Self#ending-the-connection) after writing it.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut out = Vec::new();
    /// straumr_ws::RequestRefusal::MissingUpgrade.write_response(&mut out);
    /// assert_eq!(out, b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    /// ```
    pub fn write_response(&self, out: &mut Vec<u8>) {
        crate::write_refusal(self.status(), None, out);
    }
}

/// Why the client could not verify an opening response.
///
/// ```compile_fail
/// straumr_ws::ResponseRejected::AcceptMismatch.status();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseRejected {
    /// The client could not retain the answer.
    AllocationFailed,
    /// The response version is not exactly HTTP/1.1.
    MalformedHead,
    /// HTTP parsing failed before the WebSocket rules could be checked.
    HttpHead(straumr_http_core::PeerError),
    /// The response heads have more bytes than
    /// [`ClientHandshake::max_response_head`](crate::ClientHandshake::max_response_head), or one that
    /// [`ClientHandshake::verify`](crate::ClientHandshake::verify) puts together has more than
    /// straumr-http-core allows. Too many fields are an [`HttpHead`](Self::HttpHead).
    HeadTooLarge(straumr_http_core::OverLimit),
    /// The combined `Upgrade` value is not exactly `websocket` (ignoring case).
    MissingUpgrade,
    /// No `Connection` field listing `upgrade`.
    MissingConnectionUpgrade,
    /// `Sec-WebSocket-Accept` is missing or does not match
    /// the key that was sent.
    AcceptMismatch,
    /// The server accepted an extension that was not
    /// offered: this client offers none, so any `Sec-WebSocket-Extensions`.
    UnexpectedExtension,
    /// Invalid, repeated, or unoffered subprotocol.
    InvalidProtocol,
}

impl fmt::Display for ResponseRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailed => f.write_str("cannot allocate opening storage"),
            Self::HttpHead(error) => error.fmt(f),
            Self::MalformedHead => f.write_str("the response is not HTTP/1.1"),
            Self::HeadTooLarge(limit) => limit.fmt(f),
            Self::MissingUpgrade => f.write_str("missing `Upgrade: websocket`"),
            Self::MissingConnectionUpgrade => f.write_str("missing `Connection: upgrade`"),
            Self::AcceptMismatch => {
                write!(f, "{} does not match the key", crate::fields::ACCEPT_FIELD)
            }
            Self::UnexpectedExtension => {
                f.write_str("server accepted an extension that was not offered")
            }
            Self::InvalidProtocol => f.write_str("invalid or unoffered subprotocol"),
        }
    }
}

/// As for [`RequestRefusal`], the rule in `HttpHead` is the message, not a source.
impl core::error::Error for ResponseRejected where Self: Send + Sync + 'static {}

/// Invalid handshake options or response writer arguments.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigError {
    /// Request budget outside the supported interval.
    Limit(crate::InvalidLimit),
    /// Invalid request host, or empty Host allowlist.
    InvalidHost,
    /// Invalid Origin header.
    InvalidOrigin,
    /// The request target is not a path and optional query.
    InvalidTarget,
    /// The serialized opening request is more than
    /// [`ClientHandshake::max_request_head`](crate::ClientHandshake::max_request_head).
    RequestTooLarge {
        /// Serialized length.
        bytes: usize,
        /// Configured byte ceiling.
        limit: usize,
    },
    /// The response including extra headers exceeds its budget.
    ResponseTooLarge {
        /// Serialized length.
        bytes: usize,
        /// Configured byte ceiling.
        limit: usize,
    },
    /// The required protocol list is empty.
    EmptyProtocols,
    /// Zero-based index of a malformed protocol token.
    InvalidProtocol(usize),
    /// Zero-based index of the first repeated token.
    DuplicateProtocol(usize),
    /// Number of protocols offered and maximum accepted.
    TooManyProtocols {
        /// Entries supplied.
        count: usize,
        /// Supported maximum.
        limit: usize,
    },
    /// Zero-based index of a bad Host allowlist entry.
    HostEntry(usize),
    /// Zero-based index of a bad Origin allowlist entry.
    OriginEntry(usize),
    /// An extra header would override a managed field.
    ReservedHeader,
    /// An extra handshake header has invalid syntax.
    InvalidExtraHeader,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(limit) => limit.fmt(f),
            Self::RequestTooLarge { bytes, limit } => {
                write!(f, "opening request of {bytes} bytes exceeds {limit}")
            }
            Self::ResponseTooLarge { bytes, limit } => {
                write!(f, "opening response of {bytes} bytes exceeds {limit}")
            }
            Self::InvalidHost => f.write_str("invalid configured host"),
            Self::InvalidOrigin => f.write_str("invalid configured origin"),
            Self::InvalidTarget => f.write_str("invalid request target"),
            Self::EmptyProtocols => f.write_str("required subprotocol list is empty"),
            Self::InvalidProtocol(i) => write!(f, "invalid subprotocol token at index {i}"),
            Self::DuplicateProtocol(i) => write!(f, "duplicate subprotocol at index {i}"),
            Self::TooManyProtocols { count, limit } => {
                write!(f, "offered {count} subprotocols, maximum {limit}")
            }
            Self::HostEntry(i) => write!(f, "invalid host at index {i}"),
            Self::OriginEntry(i) => write!(f, "invalid origin at index {i}"),
            Self::ReservedHeader => f.write_str("reserved handshake header"),
            Self::InvalidExtraHeader => f.write_str("malformed extra handshake header"),
        }
    }
}

impl core::error::Error for ConfigError where Self: Send + Sync + 'static {}

/// Why a WebSocket URL could not be used.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UrlError {
    /// URL scheme must be ws or wss.
    InvalidScheme,
    /// Expected `://` after the WebSocket scheme.
    MissingSeparator,
    /// Invalid characters in the WebSocket scheme.
    MalformedScheme,
    /// Percent-encode spaces, controls and non-ASCII bytes.
    NonVisible,
    /// WebSocket URLs cannot contain a fragment.
    Fragment,
    /// Send credentials in a request header instead of URL userinfo.
    UserInfo,
    /// WebSocket URL requires a host.
    MissingHost,
    /// Invalid host or IP literal.
    InvalidAuthority,
    /// A nonempty port must be decimal and fit in 16 bits.
    InvalidPort,
    /// Invalid WebSocket path or query.
    InvalidTarget,
    /// Expected two hexadecimal digits after %.
    InvalidEscape,
    /// Could not construct the HTTP connector URL.
    Connector,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScheme => f.write_str("URL scheme must be ws or wss"),
            Self::MissingSeparator => f.write_str("expected :// after the WebSocket scheme"),
            Self::MalformedScheme => f.write_str("invalid characters in the WebSocket scheme"),
            Self::NonVisible => f.write_str("percent-encode spaces, controls and non-ASCII bytes"),
            Self::Fragment => f.write_str("WebSocket URLs cannot contain a fragment"),
            Self::UserInfo => {
                f.write_str("send credentials in a request header instead of URL userinfo")
            }
            Self::MissingHost => f.write_str("WebSocket URL requires a host"),
            Self::InvalidAuthority => f.write_str("invalid WebSocket host or IP literal"),
            Self::InvalidPort => f.write_str("expected a decimal port from 0 to 65535"),
            Self::InvalidTarget => f.write_str("invalid WebSocket path or query"),
            Self::InvalidEscape => f.write_str("expected two hexadecimal digits after %"),
            Self::Connector => f.write_str("could not construct the HTTP connector URL"),
        }
    }
}

impl core::error::Error for UrlError where Self: Send + Sync + 'static {}

/// An incremental reader needs a growing buffer. Only a rejected head
/// carries a request refusal or a response verification failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeadReadError<E> {
    /// This acceptor has already produced its connection.
    Accepted,
    /// The caller shortened the buffer between reads.
    BufferShrank,
    /// The handshake failed.
    Rejected(E),
}

impl<E> fmt::Display for HeadReadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted => f.write_str("opening already accepted"),
            Self::BufferShrank => {
                f.write_str("handshake buffer is shorter than the bytes already scanned")
            }
            Self::Rejected(_) => f.write_str("the handshake was rejected"),
        }
    }
}

// bounds proved: below. In a `where` clause they would take the impl away from an `E`
// without them, and from every `E` if a variant came to lack them.
impl<E: core::error::Error + 'static> core::error::Error for HeadReadError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Rejected(e) => Some(e),
            Self::Accepted | Self::BufferShrank => None,
        }
    }
}
/// It crosses threads whenever `E` does, and is an error whenever `E` is.
const _: () = {
    const fn shared<T: Send + Sync + 'static>() {}
    const fn error<T: core::error::Error + 'static>() {}
    const fn if_shared<E: Send + Sync + 'static>() {
        shared::<HeadReadError<E>>();
    }
    const fn if_error<E: core::error::Error + 'static>() {
        error::<HeadReadError<E>>();
    }
    if_shared::<RequestRefusal>();
    if_error::<RequestRefusal>();
};

/// Why a Tokio driver retired after a panic. This is the inner error of
/// the I/O error delivered to the surviving half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverAborted {
    /// A poll unwound while the driver held the connection.
    Poll,
    /// The clock panicked during a keepalive change.
    KeepaliveClock,
}

impl fmt::Display for DriverAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Poll => "a poll of the connection panicked",
            Self::KeepaliveClock => "the clock panicked during a keepalive change",
        })
    }
}

impl std::error::Error for DriverAborted {}

/// Why a driver call ([`blocking`](crate::blocking) or `tokio`) failed.
///
/// # Examples
///
/// ```
/// use std::error::Error as _;
/// use straumr_ws::{Error, RequestRefusal, WsError};
///
/// let e = Error::from(WsError::InvalidUtf8);
/// assert_eq!(e.to_string(), "the WebSocket connection failed");
/// assert_eq!(e.source().unwrap().to_string(), "text is not valid UTF-8");
/// assert!(matches!(Error::from(RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin)), Error::Request(_)));
/// assert!(Error::from(std::io::Error::from(std::io::ErrorKind::TimedOut)).is_timeout());
/// ```
///
/// `Debug` shows of a stream's error only the [`io::ErrorKind`] if it was made
/// around some other error, since what that quotes is not known here. It is all
/// there in `source()`.
#[non_exhaustive]
pub enum Error {
    /// The stream failed. Every report of one failure holds the same error,
    /// so its cause is there each time. For one of `straumr_tls::TlsStream` ask
    /// `tls::Error::of`, or with the `dial` feature `Error::tls`.
    Io(IoFailure),
    /// The connection failed, with its Close frame sent if one could be; or
    /// a call was refused.
    Protocol(WsError),
    /// The server refused the request and attempted to write the refusal.
    Request(RequestRefusal),
    /// The client could not verify the server's response.
    Response(ResponseRejected),
    /// Invalid local handshake options.
    Config(ConfigError),
    /// The server sent a final HTTP response declining the upgrade.
    Refused(crate::Refusal),
    /// The connection is closed, or closing after this end's Close: nothing
    /// more can be sent, or, from a receive, nothing more will arrive.
    Closed,
}

impl Error {
    /// The error of a send the engine refused.
    pub(crate) fn refused(e: WsError) -> Self {
        match e {
            WsError::Refused(reason) => match reason {
                CallRefusal::CloseAlreadySent | CallRefusal::ConnectionFailed => Self::Closed,
                CallRefusal::OutputCount { .. }
                | CallRefusal::ControlTooLong
                | CallRefusal::CloseCodeNotSendable
                | CallRefusal::FragmentedControl
                | CallRefusal::InvalidLength
                | CallRefusal::ReservedBits
                | CallRefusal::ReasonTooLong
                | CallRefusal::FragmentInProgress { .. }
                | CallRefusal::OtherKindInProgress
                | CallRefusal::ClientCannotSendPrepared
                | CallRefusal::PreparedFrameTooLarge
                | CallRefusal::HeaderBufferShort
                | CallRefusal::AllocationFailed => Self::Protocol(e),
            },
            e => Self::Protocol(e),
        }
    }

    /// Whether the driver retired after a panic, and where it happened.
    #[must_use]
    pub fn aborted(&self) -> Option<DriverAborted> {
        match self {
            Self::Io(e) => e.get_ref()?.downcast_ref::<DriverAborted>().copied(),
            _ => None,
        }
    }

    /// The TLS error that the stream itself reported, for a stream that runs TLS.
    /// Whose TLS that is only the stream knows: a dialled one says so in
    /// `tls_peer`, such as the proxy's for `ws` through an `https` proxy.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(&self) -> Option<&straumr_tls::tls::Error> {
        match self {
            Self::Io(e) => straumr_tls::tls::Error::of(e),
            _ => None,
        }
    }

    /// Whether the stream timed out or would have blocked. The blocking driver
    /// can go on then: call a read, a flush or a finish again. A message being
    /// sent was accepted, so go on with
    /// [`flush`](crate::blocking::WebSocket::flush), since a second send can be
    /// a second message. See the [module](crate::blocking#timeouts).
    ///
    /// A timeout that ended an open connection is not one of these. It is
    /// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted), with the
    /// timeout as its source. An opening that ran out of time answers true, and
    /// nothing is left to go on with.
    ///
    /// # Examples
    ///
    /// See [`Error`].
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Io(e) if is_timeout(e))
    }
}

/// The errors of this crate and of those below it, for [`Shown`].
///
/// A [`HeadReadError`] can hold anything. Those of the two handshakes here hold a rule.
fn known<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<Known<'a>> {
    let known = straumr_base::plain!(error;
        Error,
        WsError,
        RequestRefusal,
        ResponseRejected,
        ConfigError,
        UrlError,
        HeadReadError<RequestRefusal>,
        HeadReadError<ResponseRejected>,
        crate::InvalidLimit,
        #[cfg(feature = "dial")]
        crate::DialError,
    );
    // The dialler includes the high-level HTTP client (HTTP core and TLS).
    // TLS itself visits crypto and time. Visit each family once.
    #[cfg(feature = "dial")]
    let known = known.or_else(|| straumr_http::known(error));
    #[cfg(not(feature = "dial"))]
    let known = known.or_else(|| straumr_http_core::known(error));
    #[cfg(all(feature = "tls", not(feature = "dial")))]
    let known = known.or_else(|| straumr_tls::known(error));
    #[cfg(not(feature = "tls"))]
    let known = known
        .or_else(|| straumr_crypto::known(error))
        .or_else(|| straumr_time::known(error));
    known
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.debug_tuple("Io").field(&Shown::new(&**e, known)).finish(),
            Self::Protocol(e) => f.debug_tuple("Protocol").field(e).finish(),
            Self::Request(e) => f.debug_tuple("Request").field(e).finish(),
            Self::Response(e) => f.debug_tuple("Response").field(e).finish(),
            Self::Config(e) => f.debug_tuple("Config").field(e).finish(),
            Self::Refused(e) => f.debug_tuple("Refused").field(e).finish(),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

/// Whether `e` says "not now" rather than "broken". A socket's read timeout
/// is `WouldBlock` on Unix and `TimedOut` on Windows.
pub(crate) fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Whether the stream says that the peer gave the reason, as a `TlsStream` does of an alert. That
/// explains a failed write, and is told in its place.
/// It is asked without naming its type, since anybody may bring one, whatever features this
/// crate has. The payload itself has to say so. A cause below it can be about another connection.
pub(crate) fn peer_explained(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|payload| straumr_base::SaidByPeer::marks(payload))
}

pub(crate) fn explanation(error: Error) -> Option<Error> {
    if let Error::Io(e) = &error
        && peer_explained(e)
    {
        Some(error)
    } else {
        straumr_time::discard_foreign(error);
        None
    }
}

/// What a client says of an answer that it could not verify. The peer is not to blame for a limit
/// or allocation failure at this end.
pub(crate) fn unverified(why: &ResponseRejected) -> &'static str {
    match why {
        ResponseRejected::AllocationFailed => "cannot allocate opening storage",
        ResponseRejected::HeadTooLarge(_) => TOO_LARGE,
        ResponseRejected::HttpHead(error) if crate::head::exceeds_budget(*error) => TOO_LARGE,
        _ => "the server's answer breaks the rules",
    }
}

const TOO_LARGE: &str = "the server's answer is larger than this client reads";

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.write_str(match e.operation {
                IoOperation::Read => "reading the WebSocket stream failed",
                IoOperation::Write => "writing the WebSocket stream failed",
                IoOperation::Flush => "flushing the WebSocket stream failed",
                IoOperation::Shutdown => "ending WebSocket output failed",
                IoOperation::Opening => "opening the WebSocket stream failed",
                IoOperation::Other => "the stream of the WebSocket failed",
            }),
            Self::Protocol(e) if e.close_code().is_none() => {
                f.write_str("the WebSocket refused the call")
            }
            Self::Protocol(_) => f.write_str("the WebSocket connection failed"),
            Self::Request(_) => f.write_str("the opening request was refused"),
            Self::Response(e) => f.write_str(unverified(e)),
            Self::Config(_) => f.write_str("the handshake cannot be sent as configured"),
            Self::Refused(r) => core::fmt::Display::fmt(r, f),
            Self::Closed => f.write_str("the connection is closed"),
        }
    }
}

impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(&**e),
            Self::Protocol(e) => Some(e),
            Self::Request(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Closed | Self::Refused(_) => None,
        }
    }
}

/// The stream operation that reported a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoOperation {
    /// Reading frames or an opening head.
    Read,
    /// Writing bytes.
    Write,
    /// Flushing accepted bytes.
    Flush,
    /// Ending the output side.
    Shutdown,
    /// Opening deadline or setup outside a stream call.
    Opening,
    /// No stream call is known, for example a driver panic.
    Other,
}

/// How to continue after an interrupted operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interruption {
    /// Retry the read. A recalled read supplies no evidence of silence.
    RetryRead,
    /// Output was accepted. Flush it without submitting the message again.
    FlushAccepted,
    /// Continue the same finish or shutdown call.
    ResumeTeardown,
    /// The opening ended without a socket. A new connection is required.
    OpeningExpired,
}

/// A shared transport failure. Dereferencing borrows the original I/O error.
#[derive(Clone)]
pub struct IoFailure {
    /// Which operation failed.
    pub operation: IoOperation,
    /// The original error including any TLS or transport payload.
    pub source: Arc<io::Error>,
    resume: Option<Interruption>,
}
impl std::ops::Deref for IoFailure {
    type Target = io::Error;
    fn deref(&self) -> &io::Error {
        &self.source
    }
}
impl fmt::Debug for IoFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoFailure")
            .field("operation", &self.operation)
            .field("cause", &Shown::new(&**self, known))
            .finish()
    }
}
impl IoFailure {
    pub(crate) fn new(operation: IoOperation, e: io::Error) -> Self {
        // budget: fixed: share one cause across all observers
        Self {
            operation,
            source: Arc::new(e),
            resume: None,
        }
    }
}
impl Error {
    pub(crate) fn opening(operation: IoOperation, e: io::Error) -> Self {
        let resume = is_timeout(&e).then_some(Interruption::OpeningExpired);
        let mut failure = IoFailure::new(operation, e);
        failure.resume = resume;
        Self::Io(failure)
    }
    pub(crate) fn transport(operation: IoOperation, e: io::Error) -> Self {
        Self::Io(IoFailure::new(operation, e))
    }
    pub(crate) fn interrupted(operation: IoOperation, e: io::Error, resume: Interruption) -> Self {
        let mut failure = IoFailure::new(operation, e);
        failure.resume = Some(resume);
        Self::Io(failure)
    }
    /// How to resume an interrupted blocking call. Protocol deadlines are terminal.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Error,Interruption};
    /// fn resume_output(error:&Error)->bool{
    ///  error.interruption()==Some(Interruption::FlushAccepted)
    /// }
    /// ```
    #[must_use]
    pub fn interruption(&self) -> Option<Interruption> {
        match self {
            Self::Io(e) => e.resume,
            _ => None,
        }
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        // budget: fixed: one error
        Self::transport(IoOperation::Other, e)
    }
}

impl From<WsError> for Error {
    fn from(e: WsError) -> Self {
        Self::Protocol(e)
    }
}

impl From<RequestRefusal> for Error {
    fn from(e: RequestRefusal) -> Self {
        Self::Request(e)
    }
}

impl From<ResponseRejected> for Error {
    fn from(e: ResponseRejected) -> Self {
        Self::Response(e)
    }
}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString;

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
        assert_eq!(
            WsError::UnexpectedEof.close_code(),
            Some(CloseCode::ABNORMAL)
        );
        assert_eq!(
            WsError::Refused(CallRefusal::ReasonTooLong).close_code(),
            None
        );
    }

    #[test]
    fn what_a_stream_quotes_is_in_no_debug() {
        let error = Error::from(io::Error::new(io::ErrorKind::BrokenPipe, "hunter2"));
        assert_eq!(
            std::format!("{error:?}"),
            "Io(Custom { kind: BrokenPipe, .. })"
        );
        let error = Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(std::format!("{error:?}"), "Io(Kind(BrokenPipe))");
    }

    /// What a message leaves out is its source, and whoever prints both reads
    /// nothing twice.
    #[test]
    fn a_message_does_not_repeat_its_source() {
        for error in [
            Error::from(io::Error::from(io::ErrorKind::BrokenPipe)),
            Error::from(WsError::InvalidUtf8),
            Error::from(WsError::OutputFull),
            Error::from(RequestRefusal::NotGet),
            Error::from(ResponseRejected::AcceptMismatch),
            Error::from(ResponseRejected::HeadTooLarge(crate::head::test_limit())),
            Error::from(ConfigError::InvalidHost),
        ] {
            let source = std::error::Error::source(&error).unwrap().to_string();
            assert!(!error.to_string().contains(&source), "{error} / {source}");
        }
    }

    #[test]
    fn a_limit_of_this_end_is_no_fault_of_the_server() {
        use straumr_http_core::PeerError;
        let says = |why| Error::from(why).to_string();
        assert_eq!(
            says(ResponseRejected::HeadTooLarge(crate::head::test_limit())),
            TOO_LARGE
        );
        let mut scan = straumr_http_core::UpgradeHeadScan::default();
        let many = [&b"GET / HTTP/1.1\r\n"[..], &b"a:\r\n".repeat(1 << 17)].concat();
        let many = scan.request(&many, many.len() + 1).unwrap_err();
        assert_eq!(many.limit(), Some(straumr_http_core::LimitKind::Headers));
        assert_eq!(says(ResponseRejected::HttpHead(many)), TOO_LARGE);
        let broken = says(ResponseRejected::HttpHead(PeerError::InvalidStatus));
        assert_eq!(broken, says(ResponseRejected::AcceptMismatch));
        assert_ne!(broken, TOO_LARGE);
    }

    #[test]
    fn driver_preserves_fragment_refusal() {
        let reason = CallRefusal::FragmentInProgress {
            kind: MessageKind::Text,
        };
        assert!(matches!(
            Error::refused(WsError::Refused(reason)),
            Error::Protocol(WsError::Refused(actual)) if actual == reason
        ));
        for reason in [CallRefusal::CloseAlreadySent, CallRefusal::ConnectionFailed] {
            assert!(matches!(
                Error::refused(WsError::Refused(reason)),
                Error::Closed
            ));
        }
    }

    #[test]
    fn test_errors_display_states_rule() {
        assert_eq!(
            WsError::Refused(CallRefusal::ConnectionFailed).to_string(),
            "the connection failed"
        );
        assert_eq!(
            WsError::Refused(CallRefusal::ReasonTooLong).to_string(),
            "close reason over 123 bytes"
        );
        assert!(
            Error::Refused(
                crate::Refusal::new(straumr_http_core::status::NOT_FOUND, [].into_iter()).unwrap()
            )
            .to_string()
            .contains("404")
        );
        assert_eq!(RequestRefusal::UnsupportedVersion.status(), 426);
    }
}

#[cfg(test)]
#[test]
fn subprotocol_errors_identify_the_handshake_stage() {
    let offer = RequestRefusal::InvalidProtocol.to_string();
    let selection = ResponseRejected::InvalidProtocol.to_string();
    let config = ConfigError::InvalidProtocol(0).to_string();
    assert_ne!(offer, selection);
    assert_ne!(offer, config);
    assert_ne!(selection, config);
}
