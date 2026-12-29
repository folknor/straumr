//! What the connection refuses: connection errors, requests it rejects on
//! its own, and calls the application makes out of turn.

use std::fmt;

use crate::h2::error::{ErrorCode, FrameError};
use crate::h2::frame::{FrameType, StreamId};
use crate::h2::hpack::HpackError;

/// The local budget exhausted by the peer, with the effective settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionBudget {
    BlockBytes {
        limit: u32,
        stream: Option<StreamId>,
    },
    Continuations {
        limit: u32,
        stream: Option<StreamId>,
    },
    Control(super::ControlBudget),
    UnreadAnswers {
        queued: usize,
        limit: u32,
    },
}

/// The connection ended, through a fault of the peer or because this side
/// closed it ([`ConnErrorKind::Closed`]). A `GOAWAY` carrying
/// [`code`](Self::code) has been written to the output; flush it and close the
/// socket.
///
/// [`is_abuse`](Self::is_abuse) says whether a budget was crossed (a
/// `CONTINUATION` flood, a control frame flood or too many queued answers).
/// A backlog can also reflect local scheduling or a stalled transport. Every other refusal but `Closed` is a protocol violation, which no
/// correct peer commits either; a gate may count those too. Too many resets are
/// no error, since a correct peer can get there: see
/// [`Event::ResetsSpent`](super::Event::ResetsSpent).
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::ErrorCode;
/// use straumr_http_core::h2::conn::{Config, ConnErrorKind, ServerConn};
///
/// let mut conn = ServerConn::new(Config::new());
/// let _ = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
/// let error = conn.poll().unwrap_err();
/// assert_eq!(*error.kind(), ConnErrorKind::Preface);
/// assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
/// assert!(!error.is_abuse());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnError {
    kind: ConnErrorKind,
    budget: Option<ConnectionBudget>,
}

impl ConnError {
    #[cfg(test)]
    pub(crate) fn new(kind: ConnErrorKind) -> Self {
        Self::with_config(kind, &super::Config::new(), None)
    }
    pub(super) fn with_config(
        kind: ConnErrorKind,
        config: &super::Config,
        stream: Option<StreamId>,
    ) -> Self {
        let budget = match kind {
            ConnErrorKind::ContinuationFlood => Some(ConnectionBudget::Continuations {
                limit: config.get_max_continuations(),
                stream,
            }),
            ConnErrorKind::HeaderBlockTooLarge => Some(ConnectionBudget::BlockBytes {
                limit: config.get_max_header_block(),
                stream,
            }),
            ConnErrorKind::ControlFlood => {
                Some(ConnectionBudget::Control(config.get_control_budget()))
            }
            ConnErrorKind::OutputBacklog { queued, limit } => {
                Some(ConnectionBudget::UnreadAnswers { queued, limit })
            }
            ConnErrorKind::Frame(_)
            | ConnErrorKind::Hpack(_)
            | ConnErrorKind::Preface
            | ConnErrorKind::Protocol(_)
            | ConnErrorKind::FlowControl
            | ConnErrorKind::StreamClosed { .. }
            | ConnErrorKind::Closed { .. } => None,
        };
        Self { kind, budget }
    }
    /// The exhausted budget, independent of the wire error code.
    #[must_use]
    pub const fn budget(&self) -> Option<ConnectionBudget> {
        self.budget
    }

    /// What went wrong.
    #[must_use]
    pub const fn kind(&self) -> &ConnErrorKind {
        &self.kind
    }

    /// The error code sent in the `GOAWAY`.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match &self.kind {
            ConnErrorKind::Frame(e) => e.code(),
            ConnErrorKind::Hpack(e) => e.code(),
            ConnErrorKind::FlowControl => ErrorCode::FLOW_CONTROL_ERROR,
            ConnErrorKind::StreamClosed { .. } => ErrorCode::STREAM_CLOSED,
            ConnErrorKind::ContinuationFlood
            | ConnErrorKind::HeaderBlockTooLarge
            | ConnErrorKind::ControlFlood
            | ConnErrorKind::OutputBacklog { .. } => ErrorCode::ENHANCE_YOUR_CALM,
            ConnErrorKind::Closed { code } => *code,
            ConnErrorKind::Preface | ConnErrorKind::Protocol(_) => ErrorCode::PROTOCOL_ERROR,
        }
    }

    /// Whether a budget was crossed.
    #[must_use]
    pub const fn is_abuse(&self) -> bool {
        self.budget.is_some()
    }
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ConnErrorKind::Preface => f.write_str("the client did not send the HTTP/2 preface"),
            ConnErrorKind::Frame(_) => f.write_str("the peer sent a frame that is not allowed"),
            ConnErrorKind::Hpack(_) => {
                f.write_str("the peer sent a field block that cannot be decoded")
            }
            ConnErrorKind::Protocol(v) => fmt::Display::fmt(v, f),
            ConnErrorKind::FlowControl => f.write_str("the peer broke flow control"),
            ConnErrorKind::StreamClosed { stream } => {
                write!(f, "a frame on closed stream {}", stream.value())
            }
            ConnErrorKind::ContinuationFlood => {
                f.write_str("too many CONTINUATION frames in one block")
            }
            ConnErrorKind::HeaderBlockTooLarge => f.write_str("field block over its byte budget"),
            ConnErrorKind::ControlFlood => f.write_str("too many control frames for the work done"),
            ConnErrorKind::OutputBacklog { queued, limit } => {
                write!(f, "{queued} answers pending in the output (limit {limit})")
            }
            ConnErrorKind::Closed { code } => write!(f, "closed by the application ({code})"),
        }
    }
}

impl std::error::Error for ConnError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ConnErrorKind::Frame(e) => Some(e),
            ConnErrorKind::Hpack(e) => Some(e),
            _ => None,
        }
    }
}

/// Why the connection ended. `#[non_exhaustive]`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnErrorKind {
    /// The first 24 bytes were not the client preface.
    Preface,
    /// A frame the frame layer refused.
    Frame(FrameError),
    /// A field block the HPACK decoder refused.
    Hpack(HpackError),
    /// A frame not allowed where it arrived.
    Protocol(Violation),
    /// A flow-control window went below zero or over 2^31 - 1.
    FlowControl,
    /// `DATA` or `HEADERS` on a stream that had closed, also because a later
    /// one was opened first (RFC 9113 section 5.1.1).
    StreamClosed {
        /// The stream.
        stream: StreamId,
    },
    /// Budget: more `CONTINUATION` frames in one field block than allowed.
    ContinuationFlood,
    /// Budget: a field block's bytes over the block budget.
    HeaderBlockTooLarge,
    /// Budget: a `SETTINGS`, `PING`, priority, empty `DATA`, unknown, or similar
    /// frame with no credit for control frames left. See
    /// [`Config::control_budget`](super::Config::control_budget).
    ControlFlood,
    /// Budget: answers to the peer's frames (`PING` and `SETTINGS`
    /// acknowledgments, resets, window updates, and responses to requests it
    /// has reset) piled up unread in the output.
    OutputBacklog {
        /// Answers still awaiting output consumption.
        queued: usize,
        /// Maximum configured pending answers.
        limit: u32,
    },
    /// The application closed the connection with this code.
    Closed {
        /// The code sent.
        code: ErrorCode,
    },
}

/// A frame that is valid by itself but not where it arrived.
/// `#[non_exhaustive]`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The first frame was not `SETTINGS`.
    SettingsFirst,
    /// A frame other than `CONTINUATION` for the same stream inside a field
    /// block.
    ContinuationExpected,
    /// A `CONTINUATION` outside a field block.
    UnexpectedContinuation,
    /// A frame that needs an open stream, on a stream that was never opened.
    IdleStream {
        /// The frame's type.
        kind: FrameType,
        /// The stream.
        stream: StreamId,
    },
    /// A client opened, or gave a priority to, a stream with an even
    /// identifier.
    BadStreamId {
        /// The stream.
        stream: StreamId,
    },
    /// A server explicitly enabled push (RFC 9113 section 6.5.2).
    ServerEnabledPush,
    /// Extended CONNECT was disabled after being enabled (RFC 8441 section 3).
    ConnectDisabled,
    /// The legacy priority setting changed after the first SETTINGS (RFC 9218 section 2.1).
    PrioritiesChanged,
    /// A peer sent `PUSH_PROMISE` when push is disabled.
    PushPromise,
    /// A `SETTINGS` acknowledgment with none outstanding.
    UnsolicitedSettingsAck,
    /// A server sent `PRIORITY_UPDATE` (RFC 9218 section 7.1).
    PriorityUpdate,
    /// A `GOAWAY` named a later stream than the one before it (RFC 9113
    /// section 6.8).
    GoAwayRaised,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingsFirst => f.write_str("the first frame was not SETTINGS"),
            Self::ContinuationExpected => f.write_str("a field block was interrupted"),
            Self::UnexpectedContinuation => f.write_str("CONTINUATION outside a field block"),
            Self::IdleStream { kind, stream } => {
                write!(f, "{kind} on idle stream {}", stream.value())
            }
            Self::BadStreamId { stream } => {
                write!(
                    f,
                    "stream {} cannot be opened by the client",
                    stream.value()
                )
            }
            Self::ServerEnabledPush => f.write_str("a server enabled push"),
            Self::ConnectDisabled => f.write_str("extended CONNECT was disabled after negotiation"),
            Self::PrioritiesChanged => {
                f.write_str("the priority setting changed after negotiation")
            }
            Self::PushPromise => f.write_str("the peer sent PUSH_PROMISE when push is disabled"),
            Self::UnsolicitedSettingsAck => f.write_str("SETTINGS acknowledged without being sent"),
            Self::PriorityUpdate => f.write_str("a server sent PRIORITY_UPDATE"),
            Self::GoAwayRaised => f.write_str("a GOAWAY took back what an earlier one said"),
        }
    }
}

/// A field section the connection refused, without the application: see
/// [`Event::Rejected`](super::Event::Rejected).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The message was malformed (RFC 9113 section 8.1.1): reset with
    /// `PROTOCOL_ERROR`.
    Malformed(Malformed),
    /// A section was over a limit of this side. On both sides that can be
    /// [`max_header_list_size`](super::Config::try_max_header_list_size). On a client it can
    /// be [`max_interim`](super::Config::max_interim), for which the stream is reset with
    /// `CANCEL`. On a server it can be one of the
    /// [`request_limits`](super::Config::request_limits) for the section written as
    /// HTTP/1.1, and is what the same request gets there. For a request head see
    /// [`OversizedHead`](super::OversizedHead). Otherwise the stream is reset with
    /// `PROTOCOL_ERROR`.
    OverLimit(crate::OverLimit),
    /// Server: over `SETTINGS_MAX_CONCURRENT_STREAMS`, reset with
    /// `REFUSED_STREAM`.
    TooManyStreams,
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed(_) => "the peer sent a malformed message",
            Self::OverLimit(_) => "a field section is over a limit of this side",
            Self::TooManyStreams => "the peer opened more streams than this side allows",
        })
    }
}

impl std::error::Error for Rejection
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Malformed(rule) => Some(rule),
            Self::OverLimit(error) => Some(error),
            _ => None,
        }
    }
}

/// What made a message malformed. `#[non_exhaustive]`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// A field name with an uppercase letter or a byte that is not a token
    /// character.
    FieldName,
    /// A field value with a control byte other than a tab
    /// ([`is_field_value`](crate::grammar::is_field_value)), or with
    /// whitespace at either end.
    FieldValue,
    /// `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`,
    /// or `upgrade`.
    ConnectionSpecific,
    /// `te` outside a request head or with a value other than `trailers`.
    Te,
    /// A TRACE request would expose credentials in the response.
    TraceCredential,
    /// A pseudo-header this crate does not accept (`:protocol` included,
    /// unless [`Config::connect_protocol`](super::Config::connect_protocol)
    /// is on).
    UnknownPseudo,
    /// A pseudo-header after a regular field, or repeated.
    PseudoOrder,
    /// `:method`, or for a request other than `CONNECT` `:scheme` or
    /// `:path`, is missing; or `CONNECT` carries `:scheme` or `:path`; or
    /// an extended `CONNECT` (RFC 8441) lacks `:scheme`, `:path`, or
    /// `:authority`.
    MissingPseudo,
    /// A `:scheme` other than `http` or `https`.
    Scheme,
    /// A `:path` that is empty or does not start with `/` (`*` is allowed
    /// for `OPTIONS`).
    Path,
    /// An `:authority` or `host` that is empty or has userinfo, or a `host`
    /// that names another authority.
    Authority,
    /// Pseudo-headers in trailers.
    PseudoInTrailers,
    /// A field to send that trailers may not hold
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)).
    /// Received trailers are never refused for this.
    ForbiddenTrailer,
    /// A second field section without `END_STREAM`.
    TrailersWithoutEnd,
    /// HEADERS on a connected tunnel (RFC 9113 section 8.5).
    TunnelHeaders,
    /// `content-length` is forbidden, invalid, repeated or inconsistent with the body.
    ContentLength,
    /// The head, written as HTTP/1.1, was refused by
    /// [`parse_request_head`](crate::parse_request_head).
    Http(crate::PeerError),
    /// A response without one `:status` of three digits, `101`, or an
    /// informational head that ends the stream.
    Status,
    /// A `:protocol` (RFC 8441) on a request other than `CONNECT`, or one
    /// that is not a token.
    Protocol,
}

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::FieldName => "a field name is not a lowercase token",
            Self::FieldValue => "a field value has a byte or whitespace that is not allowed",
            Self::ConnectionSpecific => "a field belongs to one HTTP/1.1 connection",
            Self::TraceCredential => "a TRACE request cannot carry credentials",
            Self::Te => "a te field other than trailers in a request",
            Self::UnknownPseudo => "a pseudo-field is not known",
            Self::PseudoOrder => "a pseudo-field is repeated or follows a regular field",
            Self::MissingPseudo => "the pseudo-fields do not fit the method",
            Self::Scheme => "the scheme is not http or https",
            Self::Path => "the path is not a valid target",
            Self::Authority => "the authority is malformed or named twice differently",
            Self::PseudoInTrailers => "a pseudo-field in trailers",
            Self::ForbiddenTrailer => "a field that trailers cannot carry",
            Self::TunnelHeaders => "headers on a connected tunnel",
            Self::TrailersWithoutEnd => "a second field section that does not end the stream",
            Self::ContentLength => "the content-length is invalid or does not match the body",
            Self::Http(_) => "the head is not a valid HTTP request",
            Self::Status => "the status is missing or not allowed there",
            Self::Protocol => "the protocol of an extended CONNECT is not allowed there",
        })
    }
}

impl std::error::Error for Malformed
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http(e) => Some(e),
            _ => None,
        }
    }
}

/// The latest `GOAWAY` of the peer: see
/// [`Connection::peer_goaway`](super::Connection::peer_goaway). It says why the
/// peer ends the connection, also to the streams that it did not leave out.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerGoAway {
    /// The code it sent.
    pub code: ErrorCode,
    /// The highest stream the peer may have acted on.
    pub last_stream: StreamId,
}

impl fmt::Display for PeerGoAway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the peer had sent GOAWAY ({})", self.code)
    }
}

impl std::error::Error for PeerGoAway where Self: Send + Sync + 'static {}

/// Why this side reset an open stream for a fault of its peer.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// A frame refused by the frame layer.
    Frame(FrameError),
    /// A head or trailers that broke a rule or exceeded a limit.
    Fields(Rejection),
    /// DATA before the final response.
    DataBeforeResponse,
    /// The body did not fit the framing of the message.
    LengthExceeded,
    /// The peer ended the body short of its declared length.
    PrematureEnd,
    /// DATA or HEADERS after the peer ended its side.
    StreamClosed,
    /// A window update would overflow the stream window.
    FlowControl,
}

impl StreamError {
    /// The code sent in RST_STREAM.
    #[must_use]
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::Frame(error) => error.code(),
            Self::Fields(Rejection::TooManyStreams) => ErrorCode::REFUSED_STREAM,
            Self::Fields(Rejection::OverLimit(over))
                if matches!(over.limit(), crate::LimitKind::Interim) =>
            {
                ErrorCode::CANCEL
            }
            Self::Fields(_)
            | Self::DataBeforeResponse
            | Self::LengthExceeded
            | Self::PrematureEnd => ErrorCode::PROTOCOL_ERROR,
            Self::StreamClosed => ErrorCode::STREAM_CLOSED,
            Self::FlowControl => ErrorCode::FLOW_CONTROL_ERROR,
        }
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Frame(_) => "the peer sent an invalid frame on the stream",
            Self::Fields(_) => "a field section was refused",
            Self::DataBeforeResponse => "DATA arrived before the final response",
            Self::LengthExceeded => "content exceeds the declared length",
            Self::PrematureEnd => "content ended before the declared length",
            Self::StreamClosed => "the peer sent more after ending the stream",
            Self::FlowControl => "a window update overflowed the stream window",
        })
    }
}

impl std::error::Error for StreamError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Fields(error) => Some(error),
            _ => None,
        }
    }
}
