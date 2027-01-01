use super::*;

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
    HttpHead(straumr_http_core::HttpRule),
    /// The head has more bytes than whoever read it here allows: the
    /// [`AcceptPolicy::max_request_head`](crate::AcceptPolicy::max_request_head) of a raw one, or
    /// the ceiling of straumr-http-core for one that
    /// [`ServerHandshake::from_request`](crate::ServerHandshake::from_request) puts together.
    /// The HTTP limit determines the status (414 for a start line, 431 for the whole head).
    HeadTooLarge(straumr_http_core::OverLimit),
    /// Missing, repeated or invalid `Host` authority. An empty port, port zero and a name
    /// with more than one dot at its end are invalid too, whatever the policy.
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
    /// The upgrade request declares or expects a body. Invalid HTTP framing is
    /// reported by [`HttpHead`](Self::HttpHead). The bytes after the head must be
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
            Self::UnexpectedBody => f.write_str("the upgrade request declares or expects a body"),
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
impl core::error::Error for RequestRefusal
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for RequestRefusal {}

impl RequestRefusal {
    /// HTTP parse and limit errors carry the status chosen by the HTTP layer.
    /// An unsupported WebSocket version gets 426, a refused Origin or Host
    /// gets 403, allocation failure gets 503 and other opening errors get 400.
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
            Self::HttpHead(error) => crate::RefusalStatus::for_request(*error),
            Self::HeadTooLarge(limit) => limit.status(),
            Self::Policy(PolicyRefusal::Origin | PolicyRefusal::Host) => {
                straumr_http_core::RefusalStatus::FORBIDDEN
            }
            Self::NotGet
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
    HttpHead(straumr_http_core::HttpRule),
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
impl core::error::Error for ResponseRejected
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ResponseRejected {}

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
    /// An Origin allowlist needs at least one entry.
    EmptyOrigins,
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
            Self::EmptyOrigins => f.write_str("the origin allowlist is empty"),
            Self::OriginEntry(i) => write!(f, "invalid origin at index {i}"),
            Self::ReservedHeader => f.write_str("reserved handshake header"),
            Self::InvalidExtraHeader => f.write_str("malformed extra handshake header"),
        }
    }
}

impl core::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ConfigError {}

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
    /// A nonempty port must be decimal, not zero, and fit in 16 bits.
    InvalidPort,
    /// Invalid WebSocket path or query.
    InvalidTarget,
    /// Expected two hexadecimal digits after %.
    InvalidEscape,
    /// The URL cannot be put to a connector, which takes an `http` or `https` one: the URL
    /// standard refuses the host, such as `xn--a`, or makes another one of it. Only dialing
    /// asks for that.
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
            Self::InvalidPort => f.write_str("expected a decimal port from 1 to 65535"),
            Self::InvalidTarget => f.write_str("invalid WebSocket path or query"),
            Self::InvalidEscape => f.write_str("expected two hexadecimal digits after %"),
            Self::Connector => f.write_str("could not construct the HTTP connector URL"),
        }
    }
}

impl core::error::Error for UrlError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for UrlError {}

/// An incremental reader needs a growing buffer. Only a rejected head
/// carries a request refusal or a response verification failure.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeadReadError<E> {
    /// This acceptor has already produced its connection.
    Accepted,
    /// The caller shortened the buffer between reads.
    BufferShrank,
    /// The handshake failed.
    Rejected(E),
}

/// It can hold an error of anybody's, which is shown by its own promise.
impl<E: core::error::Error + 'static> fmt::Debug for HeadReadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted => f.write_str("Accepted"),
            Self::BufferShrank => f.write_str("BufferShrank"),
            Self::Rejected(e) => f
                .debug_tuple("Rejected")
                .field(&straumr_base::Shown::new(e))
                .finish(),
        }
    }
}
impl<E: core::error::Error + 'static> straumr_base::QuotesNobody for HeadReadError<E> {}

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
    straumr_base::quotes_nobody!();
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
