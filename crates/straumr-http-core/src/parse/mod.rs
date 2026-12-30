//! HTTP/1 head scanning, interpretation and borrowed views.

pub(crate) mod interpret;
pub(crate) mod parts;
pub(crate) mod request;
#[cfg(feature = "client")]
pub(crate) mod response;
pub(crate) mod scanner;

use crate::{HandOff, method::Kind};

/// The HTTP version of a message.
///
/// # Examples
///
/// ```
/// use straumr_http_core::Version;
///
/// assert_eq!(Version::Http11.as_str(), "HTTP/1.1");
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// HTTP/1.0: no chunked encoding, keep-alive only when asked for.
    Http10,
    /// HTTP/1.1 (also used for HTTP/1.2 through 1.9, which RFC 9110 section
    /// 2.5 says to process as the highest implemented minor version).
    Http11,
}

impl Version {
    /// The version's wire text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Version::Http10.as_str(), "HTTP/1.0");
    /// ```
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

/// How a message's body is delimited.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{BodyFraming, ServerConn, ServerEvent};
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

/// The form of a request target (RFC 9112 section 3.2).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent, TargetForm};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// assert_eq!(req.target_form(), TargetForm::Asterisk);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetForm {
    /// `/path?query`: the usual form for requests to an origin server.
    Origin,
    /// `scheme://authority/path?query`: requests to a proxy (and, per RFC
    /// 9112 section 3.2.2, acceptable to origin servers too).
    Absolute,
    /// `host:port`: only with `CONNECT`.
    Authority,
    /// `*`: only with `OPTIONS`, for the server as a whole.
    Asterisk,
}

impl TargetForm {
    /// A route rewrite can replace the path of these forms.
    #[must_use]
    pub const fn has_path(self) -> bool {
        matches!(self, Self::Origin | Self::Absolute)
    }
    pub(crate) fn allows_path(method: Kind, bytes: &[u8]) -> bool {
        bytes.starts_with(b"/") || (method == Kind::Options && bytes == b"*")
    }
    /// Pick the grammar for a target. A star in a host is a sub-delimiter.
    pub(crate) fn classify(method: Kind, target: &[u8]) -> Self {
        match target {
            b"*" => Self::Asterisk,
            _ if method == Kind::Connect => Self::Authority,
            [b'/', ..] => Self::Origin,
            _ => Self::Absolute,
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
    /// [`ServerConn`](crate::ServerConn) writes this comes before every other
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
