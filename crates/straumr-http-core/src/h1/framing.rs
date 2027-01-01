//! How a body ends on the wire, and what becomes of the connection behind it.

use crate::{BodySize, HandOff};

/// How a message's body is delimited.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{BodyFraming, ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc");
/// match conn.poll().unwrap() {
///     ServerEvent::Request(req) => assert_eq!(req.framing(), BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap())),
///     other => panic!("{other:?}"),
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyFraming {
    /// No body.
    None,
    /// Exactly this many bytes (`Content-Length`).
    Length(std::num::NonZeroU64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// The body runs until the peer closes the connection (responses only).
    UntilClose,
}

impl From<BodyFraming> for BodySize {
    fn from(framing: BodyFraming) -> Self {
        match framing {
            BodyFraming::None => Self::Empty,
            BodyFraming::Length(n) => Self::Length(n),
            BodyFraming::Chunked | BodyFraming::UntilClose => Self::Unmeasured,
        }
    }
}

/// What happens to the connection once the message is complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Persistence {
    /// Another HTTP request may follow.
    KeepAlive,
    /// Close after the message.
    CloseAfter(CloseReason),
    /// The next bytes belong to a different protocol.
    HandOff(HandOff),
}

/// Why another HTTP request cannot follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// A Connection field explicitly requested closure.
    Connection,
    /// A legacy Proxy-Connection field requested closure.
    ProxyConnection,
    /// HTTP/1.0 without an explicit keep-alive.
    Http10,
    /// The end of the connection delimits the body. In a reply that a
    /// [`ServerConn`](crate::h1::ServerConn) writes this comes before every other
    /// reason: the reply is not whole until the connection has ended.
    UntilClose,
    /// The local driver disabled reuse.
    Disabled,
    /// The server answered before reading the entire request.
    UnreadBody,
    /// The connection failed parsing a message.
    Failed,
    /// The peer closed the connection between requests.
    Eof,
}

impl Persistence {
    /// Whether this message allows another HTTP exchange.
    #[must_use]
    pub const fn is_keep_alive(self) -> bool {
        matches!(self, Self::KeepAlive)
    }

    /// The protocol transition, if this response leaves HTTP/1.
    #[must_use]
    pub const fn hand_off(self) -> Option<HandOff> {
        match self {
            Self::HandOff(kind) => Some(kind),
            _ => None,
        }
    }

    /// A local restriction can prevent reuse, never restore it or undo
    /// a protocol switch.
    pub(crate) fn restrict(self, reason: CloseReason) -> Self {
        if self.is_keep_alive() {
            Self::CloseAfter(reason)
        } else {
            self
        }
    }
}
