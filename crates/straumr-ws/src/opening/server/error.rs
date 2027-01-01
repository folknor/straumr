//! What a server refuses, and how it says so.

use std::fmt;

use straumr_http_core::{HttpRule, OverLimit, RefusalStatus, Response, h1::UpgradeAnswer};

use crate::model::PolicyRefusal;
use crate::opening::{SubprotocolFault, fields};

/// Why an opening handshake was refused.
///
/// On the server, answer with [`head`](RequestRefusal::head)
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
    /// The HTTP version lacks HTTP/1.1 semantics.
    UnsupportedHttpVersion,
    /// The target is not a path and optional query, or it begins with two slashes, which could
    /// be taken for a host.
    UnsupportedTarget,
    /// A `Sec-WebSocket-Extensions` field is malformed or has no offer. A valid one is declined.
    InvalidExtension,
    /// HTTP parsing failed before the WebSocket rules could be checked.
    HttpHead(HttpRule),
    /// The head has more bytes than whoever read it here allows: the
    /// [`ServerOpening::max_request_head`](crate::ServerOpening::max_request_head) of a raw one, or
    /// the ceiling of straumr-http-core for one that
    /// [`ServerHandshake::from_request`](crate::ServerHandshake::from_request) puts together.
    /// The HTTP limit determines the status (414 for a start line, 431 for the whole head).
    HeadTooLarge(OverLimit),
    /// No `Host` field.
    MissingHost,
    /// Repeated or invalid `Host` authority. An empty port, port zero and a name
    /// with more than one dot at its end are invalid too, whatever the policy.
    InvalidHost,
    /// More than one `Origin` field.
    RepeatedOrigin,
    /// An `Origin` that is not visible ASCII.
    InvalidOrigin,
    /// No `Upgrade` field listing `websocket`.
    MissingUpgrade,
    /// An `Upgrade` field that is no list of protocols, whatever else it has.
    InvalidUpgrade,
    /// No `Connection` field listing `upgrade`.
    MissingConnectionUpgrade,
    /// A `Connection` field that is no list of tokens, whatever else it has.
    InvalidConnection,
    /// No `Sec-WebSocket-Key` field.
    MissingKey,
    /// More than one `Sec-WebSocket-Key` field.
    RepeatedKey,
    /// `Sec-WebSocket-Key` is not the base64 encoding of 16 bytes.
    InvalidKey,
    /// No `Sec-WebSocket-Version` field.
    MissingVersion,
    /// More than one `Sec-WebSocket-Version` field.
    RepeatedVersion,
    /// `Sec-WebSocket-Version` is not `13`.
    UnsupportedVersion,
    /// The `Sec-WebSocket-Protocol` offer, over all its fields.
    InvalidProtocol(SubprotocolFault),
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
            Self::UnsupportedHttpVersion => f.write_str("the request is not HTTP/1.1"),
            Self::UnsupportedTarget => {
                f.write_str("the request target is not a path with an optional query")
            }
            Self::InvalidExtension => write!(f, "malformed {}", fields::EXTENSIONS_FIELD),
            Self::HeadTooLarge(limit) => limit.fmt(f),
            Self::MissingHost => f.write_str("missing Host"),
            Self::InvalidHost => f.write_str("repeated or invalid Host"),
            Self::RepeatedOrigin => f.write_str("repeated Origin"),
            Self::InvalidOrigin => f.write_str("invalid Origin"),
            Self::MissingUpgrade => f.write_str("missing `Upgrade: websocket`"),
            Self::InvalidUpgrade => f.write_str("malformed Upgrade"),
            Self::MissingConnectionUpgrade => f.write_str("missing `Connection: upgrade`"),
            Self::InvalidConnection => f.write_str("malformed Connection"),
            Self::MissingKey => write!(f, "missing {}", fields::KEY_FIELD),
            Self::RepeatedKey => write!(f, "repeated {}", fields::KEY_FIELD),
            Self::InvalidKey => write!(f, "{} is not 16 base64-encoded bytes", fields::KEY_FIELD),
            Self::MissingVersion => write!(f, "missing {}", fields::VERSION_FIELD),
            Self::RepeatedVersion => write!(f, "repeated {}", fields::VERSION_FIELD),
            Self::UnsupportedVersion => {
                write!(f, "{} must be {}", fields::VERSION_FIELD, fields::VERSION)
            }
            Self::InvalidProtocol(_) => f.write_str("invalid subprotocol offer"),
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
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidProtocol(fault) => Some(fault),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for RequestRefusal {}

impl RequestRefusal {
    /// HTTP parse and limit errors carry the status chosen by the HTTP layer.
    /// A missing, repeated or unsupported WebSocket version gets 426, a refused Origin or Host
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
    pub const fn status(&self) -> RefusalStatus {
        match self {
            Self::AllocationFailed => RefusalStatus::SERVICE_UNAVAILABLE,
            Self::MissingVersion | Self::RepeatedVersion | Self::UnsupportedVersion => {
                RefusalStatus::UPGRADE_REQUIRED
            }
            Self::HttpHead(error) => RefusalStatus::for_request(*error),
            Self::HeadTooLarge(limit) => limit.status(),
            Self::Policy(PolicyRefusal::Origin | PolicyRefusal::Host) => RefusalStatus::FORBIDDEN,
            Self::NotGet
            | Self::UnsupportedHttpVersion
            | Self::UnsupportedTarget
            | Self::InvalidExtension
            | Self::MissingHost
            | Self::InvalidHost
            | Self::RepeatedOrigin
            | Self::InvalidOrigin
            | Self::MissingUpgrade
            | Self::InvalidUpgrade
            | Self::MissingConnectionUpgrade
            | Self::InvalidConnection
            | Self::MissingKey
            | Self::RepeatedKey
            | Self::InvalidKey
            | Self::InvalidProtocol(_)
            | Self::UnexpectedBody
            | Self::Policy(PolicyRefusal::ProtocolRequired) => RefusalStatus::BAD_REQUEST,
        }
    }

    /// Additional handshake fields for an HTTP layer supplying its own
    /// status line, empty body framing and Connection: close.
    pub fn response_fields(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        Refusal::new(self.status(), None).handshake()
    }

    /// The complete refusal, ready to send even when allocation failed.
    /// [End the connection](Self#ending-the-connection) after writing it.
    ///
    /// ```
    /// let head = straumr_ws::RequestRefusal::MissingUpgrade.head();
    /// assert_eq!(head.as_slice(), b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    /// ```
    #[must_use]
    pub fn head(&self) -> RefusalHead {
        RefusalHead::new(self.status(), None)
    }
}

/// A complete HTTP/1.1 refusal held inline. A 426 advertises the WebSocket
/// upgrade and supported version. [Close](RequestRefusal#ending-the-connection)
/// after sending the bytes.
///
/// ```
/// let head = straumr_ws::RefusalHead::new(straumr_http_core::RefusalStatus::SERVICE_UNAVAILABLE, Some(30));
/// assert_eq!(head.as_slice(), b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\
///     connection: close\r\nretry-after: 30\r\n\r\n");
/// assert!(straumr_http_core::RefusalStatus::new(200).is_none());
/// ```
pub struct RefusalHead {
    // The longest is a 426 with a ten-digit delay. Tests cover all statuses.
    bytes: [u8; 192],
    len: usize,
}
impl RefusalHead {
    /// Refuse with the given status and optional Retry-After in seconds.
    #[must_use]
    pub fn new(status: RefusalStatus, retry_after_seconds: Option<u32>) -> Self {
        let mut digits = [0; 10];
        let delay = retry_after_seconds.map(|mut seconds| {
            let mut start = digits.len();
            loop {
                start -= 1;
                digits[start] = b'0' + u8::try_from(seconds % 10).expect("decimal digit");
                seconds /= 10;
                if seconds == 0 {
                    break &digits[start..];
                }
            }
        });
        Refusal::new(status, delay).render()
    }
    /// The status line, fields and final blank line.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
impl fmt::Debug for RefusalHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefusalHead")
            .field("bytes", &self.len)
            .finish()
    }
}

// Keep the output capability private. A caller cannot append arbitrary bytes.
struct Inline(RefusalHead);
impl straumr_http_core::Output for Inline {
    fn put(&mut self, bytes: &[u8]) {
        let head = &mut self.0;
        let end = head.len + bytes.len();
        head.bytes[head.len..end].copy_from_slice(bytes);
        head.len = end;
    }
}

struct Refusal<'a> {
    status: RefusalStatus,
    product: Option<&'static str>,
    delay: Option<&'a [u8]>,
}
impl<'a> Refusal<'a> {
    fn new(status: RefusalStatus, delay: Option<&'a [u8]>) -> Self {
        Self {
            status,
            product: (status == RefusalStatus::UPGRADE_REQUIRED).then_some(fields::WEBSOCKET),
            delay,
        }
    }
    fn handshake(&self) -> impl Iterator<Item = (&'static str, &'static str)> + use<> {
        self.product
            .into_iter()
            .flat_map(fields::switch)
            .chain(self.version())
    }
    fn version(&self) -> Option<(&'static str, &'static str)> {
        self.product
            .map(|_| (fields::VERSION_FIELD, fields::VERSION))
    }
    fn fields(&self) -> impl Iterator<Item = (&'static str, &[u8])> {
        self.version()
            .into_iter()
            .map(|(name, value)| (name, value.as_bytes()))
            .chain(self.delay.map(|delay| ("retry-after", delay)))
    }
    fn render(&self) -> RefusalHead {
        let mut own = [("", &b""[..]); 2];
        let mut len = 0;
        for field in self.fields() {
            own[len] = field;
            len += 1;
        }
        let answer = UpgradeAnswer::refusal(self.status, self.product, &own[..len])
            .expect("fixed fields, a decimal delay, and a protocol for 426 alone");
        let mut out = Inline(RefusalHead {
            bytes: [0; 192],
            len: 0,
        });
        answer.write(&mut out);
        out.0
    }
    fn response(&self) -> Response {
        let mut response = match self.product {
            Some(product) => Response::upgrade_required(product),
            None => Response::new(self.status.into()),
        }
        .close();
        for (name, value) in self.fields() {
            response = response.header(name, value);
        }
        response
    }
}

impl RequestRefusal {
    /// An empty closing HTTP response. A 426 names the protocol and the
    /// version that would be accepted (RFC 9110 section 15.5.22).
    ///
    /// # Examples
    ///
    /// ```
    /// let response = straumr_ws::RequestRefusal::UnsupportedVersion.response();
    /// assert_eq!(response.status(), 426);
    /// assert_eq!(response.header_value("sec-websocket-version"), Some(&b"13"[..]));
    /// ```
    #[must_use]
    pub fn response(&self) -> Response {
        Refusal::new(self.status(), None).response()
    }
}
