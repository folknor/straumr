//! HTTP rules and errors reported by parsers and writers.
#[cfg(feature = "h2")]
use crate::h2::{
    FrameError,
    conn::{ConnError, Malformed, PeerGoAway, Rejection, ResetCause, SendError, StreamError},
    hpack::HpackError,
};
use crate::{HeaderMapError, InvalidLimit, LimitKind, OverLimit, fields::ReservedHeader};
use std::{error::Error, fmt};
use straumr_base::Known;

/// The errors of this crate, for the [`Shown`](straumr_base::Shown) of those above it. All that
/// is in them is numbers and names of our own.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    #[cfg(feature = "h2")]
    if let Some(known) = straumr_base::plain!(error;
        ConnError, Malformed, PeerGoAway, Rejection, ResetCause, SendError, StreamError,
        FrameError, HpackError,
    ) {
        return Some(known);
    }
    straumr_base::plain!(error;
        HttpRule, OverLimit, ParseError, FieldRule, UsageError, ReservedHeader, HeaderMapError, InvalidLimit,
    )
}

/// A violated HTTP rule or resource limit, independent of who supplied
/// the message. On a connection parse failure, close the connection.
/// A server can first send one [`crate::Response::from_error`].
///
/// ```
/// use straumr_http_core::{HttpRule, ServerConn};
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n");
/// let err = conn.poll().unwrap_err();
/// assert_eq!(err, HttpRule::ConflictingFraming);
/// assert_eq!(straumr_http_core::RefusalStatus::for_request(err), 400);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpRule {
    /// The request line or status line does not have the shape
    /// `method SP target SP version` / `version SP code SP reason`.
    InvalidStartLine,
    /// The method is not a token.
    InvalidMethod,
    /// The request target contains characters outside RFC 3986, a bad
    /// percent-encoding, or a form the method does not allow (`*` outside
    /// `OPTIONS`, authority-form outside `CONNECT`); or an absolute form
    /// without `//authority`, with userinfo, or with an empty host.
    InvalidTarget,
    /// The protocol version is not of the form `HTTP/DIGIT.DIGIT`.
    InvalidVersion,
    /// The version is well formed but its major version is not 1
    /// (`HTTP/1.2` to `HTTP/1.9` are accepted and read as HTTP/1.1). Answer
    /// 505.
    UnsupportedVersion,
    /// The connection starts with the HTTP/2 connection preface
    /// (`PRI * HTTP/2.0`, RFC 9113 section 3.4): a client speaking HTTP/2
    /// with prior knowledge. Route the connection to an HTTP/2 engine if
    /// the listener allows prior knowledge; otherwise answer 505 and close.
    Http2Preface,
    /// A received three-character status code that is not digits or is
    /// outside `100..=599` (a code of another length is
    /// [`InvalidStartLine`](HttpRule::InvalidStartLine)).
    InvalidStatus,
    /// There is more of something than a limit of this side allows, which says which
    /// limit that is, how much it allows and what to answer. The peer need not have
    /// broken any rule. This passes on what that says, and is no link of its own in a
    /// chain of errors.
    OverLimit(OverLimit),
    /// A carriage return that is not followed by a line feed in a received
    /// head or trailer section (in a chunk line it is
    /// [`InvalidChunkSize`](Self::InvalidChunkSize) or
    /// [`InvalidChunkExtension`](Self::InvalidChunkExtension)). Refused
    /// because recipients disagree on what it means, which is a smuggling
    /// vector.
    BareCr,
    /// A line feed not preceded by a carriage return. RFC 9112 permits
    /// accepting it; this crate refuses it so that every hop agrees on where
    /// lines end.
    BareLf,
    /// A field line begins with whitespace: obsolete line folding, or
    /// whitespace between the start line and the first field.
    ObsFold,
    /// A field name is empty, contains a non-token character, or the line
    /// has no colon.
    InvalidHeaderName,
    /// Whitespace between a field name and its colon (RFC 9112 section 5.1
    /// requires rejecting it).
    WhitespaceBeforeColon,
    /// A field value contains a control character other than horizontal tab
    /// (a carriage return is [`BareCr`](HttpRule::BareCr)).
    InvalidHeaderValue,
    /// An HTTP/1.1 request without a `Host` field.
    MissingHost,
    /// More than one `Host` field, or a `Host` value that is not
    /// `host [":" port]`: also an empty host before a port (`:80`), a `%`
    /// not followed by two hex digits, and brackets around anything but an
    /// IPv6 address (without a zone) or an `IPvFuture` such as `v1.x`.
    InvalidHost,
    /// `Content-Length` is not a plain decimal number that fits in 64 bits
    /// (signs, lists, spaces, and empty values are all refused).
    InvalidContentLength,
    /// `Content-Length` appears more than once. Refused even when the values
    /// agree, so no intermediary can pick a different one.
    DuplicateContentLength,
    /// Both `Content-Length` and `Transfer-Encoding` are present: the classic
    /// request smuggling vector, refused outright.
    ConflictingFraming,
    /// A CONNECT request declares a body (RFC 9110 section 9.3.6).
    ConnectBody,
    /// A TRACE request declares content (RFC 9110 section 9.3.8).
    TraceBody,
    /// `Transfer-Encoding` is forbidden on this response, malformed, or
    /// cannot frame the body with one final `chunked` coding. A repeated
    /// `chunked` is refused even where no body follows (`HEAD` and 304).
    /// Requests refuse empty list elements and responses tolerate a bounded number.
    InvalidTransferEncoding,
    /// A transfer coding before the final `chunked` (for example
    /// `gzip, chunked`). Answer 501. A `Transfer-Encoding` that does not end
    /// in `chunked` is [`InvalidTransferEncoding`](HttpRule::InvalidTransferEncoding).
    UnsupportedTransferEncoding,
    /// `Transfer-Encoding` in an HTTP/1.0 message, whose framing is then
    /// faulty by RFC 9112 section 6.1.
    TransferEncodingInHttp10,
    /// A chunk-size line is not hexadecimal. Too many digits instead
    /// reports [LimitKind::ChunkDigits].
    InvalidChunkSize,
    /// A chunk extension does not follow the `;name[=value]` grammar.
    InvalidChunkExtension,
    /// Chunk data is not followed by CRLF.
    InvalidChunkTerminator,
    /// The peer closed the connection in the middle of a message.
    UnexpectedEof,
    /// Bytes arrived when no message was expected: a response with no
    /// request outstanding, or data after the connection finished.
    UnexpectedData,
    /// A `101 Switching Protocols` before the request is complete, without
    /// the Upgrade connection option, or without a valid selection from
    /// the request's offered protocols.
    UnexpectedUpgrade(UpgradeRefusal),
}

impl crate::RefusalStatus {
    /// Choose a status when refusing a request with this violation.
    #[must_use]
    pub const fn for_request(rule: HttpRule) -> Self {
        match rule {
            HttpRule::OverLimit(over) => over.status(),
            HttpRule::UnsupportedVersion | HttpRule::Http2Preface => {
                crate::RefusalStatus::HTTP_VERSION_NOT_SUPPORTED
            }
            HttpRule::UnsupportedTransferEncoding => crate::RefusalStatus::NOT_IMPLEMENTED,
            HttpRule::InvalidStartLine
            | HttpRule::InvalidMethod
            | HttpRule::InvalidTarget
            | HttpRule::InvalidVersion
            | HttpRule::InvalidStatus
            | HttpRule::BareCr
            | HttpRule::BareLf
            | HttpRule::ObsFold
            | HttpRule::InvalidHeaderName
            | HttpRule::WhitespaceBeforeColon
            | HttpRule::InvalidHeaderValue
            | HttpRule::MissingHost
            | HttpRule::InvalidHost
            | HttpRule::InvalidContentLength
            | HttpRule::DuplicateContentLength
            | HttpRule::ConflictingFraming
            | HttpRule::TraceBody
            | HttpRule::ConnectBody
            | HttpRule::InvalidTransferEncoding
            | HttpRule::TransferEncodingInHttp10
            | HttpRule::InvalidChunkSize
            | HttpRule::InvalidChunkExtension
            | HttpRule::InvalidChunkTerminator
            | HttpRule::UnexpectedEof
            | HttpRule::UnexpectedData
            | HttpRule::UnexpectedUpgrade(_) => crate::RefusalStatus::BAD_REQUEST,
        }
    }
}
impl HttpRule {
    /// Which limit was reached, if that is what this is.
    #[must_use]
    pub const fn limit(self) -> Option<LimitKind> {
        match self {
            Self::OverLimit(over) => Some(over.limit()),
            _ => None,
        }
    }
    /// Static text safe for a refusal body.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidStartLine => "malformed start line: expected three space-separated parts",
            Self::InvalidMethod => "invalid method: must be a token",
            Self::InvalidTarget => "invalid request target",
            Self::InvalidVersion => "invalid HTTP version: expected HTTP/DIGIT.DIGIT",
            Self::UnsupportedVersion => "unsupported HTTP version: only HTTP/1.0 and HTTP/1.1",
            Self::Http2Preface => "this server speaks HTTP/1.1 here",
            Self::InvalidStatus => "invalid status code: expected three digits in 100..=599",
            Self::OverLimit(over) => over.message(),
            Self::BareCr => "carriage return not followed by line feed",
            Self::BareLf => "line feed not preceded by carriage return",
            Self::ObsFold => "field line starts with whitespace (obsolete line folding)",
            Self::InvalidHeaderName => "invalid field name or missing colon",
            Self::WhitespaceBeforeColon => "whitespace between field name and colon",
            Self::InvalidHeaderValue => "control character in field value",
            Self::MissingHost => "HTTP/1.1 request without a Host field",
            Self::InvalidHost => "duplicate or malformed Host field",
            Self::InvalidContentLength => "Content-Length is not a single decimal number",
            Self::DuplicateContentLength => "Content-Length appears more than once",
            Self::ConflictingFraming => "both Content-Length and Transfer-Encoding are present",
            Self::TraceBody => "a TRACE request cannot carry a body",
            Self::ConnectBody => "a CONNECT request cannot carry a body",
            Self::InvalidTransferEncoding => {
                "Transfer-Encoding is malformed or does not end in a single chunked"
            }
            Self::UnsupportedTransferEncoding => "transfer coding other than chunked",
            Self::TransferEncodingInHttp10 => "Transfer-Encoding in an HTTP/1.0 message",
            Self::InvalidChunkSize => "invalid chunk size",
            Self::InvalidChunkExtension => "invalid chunk extension",
            Self::InvalidChunkTerminator => "chunk data not followed by CRLF",
            Self::UnexpectedEof => "connection closed in the middle of a message",
            Self::UnexpectedData => "data received when no message was expected",
            Self::UnexpectedUpgrade(reason) => match reason {
                UpgradeRefusal::UploadIncomplete => "protocol switch before the upload finished",
                UpgradeRefusal::MissingConnection => "protocol switch without Connection upgrade",
                UpgradeRefusal::MissingSelection => "protocol switch without a selected protocol",
                UpgradeRefusal::InvalidSelection => "invalid selected upgrade protocol",
                UpgradeRefusal::NotOffered => "the selected upgrade protocol was never offered",
            },
        }
    }
}
impl fmt::Display for HttpRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverLimit(over) => fmt::Display::fmt(over, f),
            _ => f.write_str(self.message()),
        }
    }
}
impl std::error::Error for HttpRule where Self: Send + Sync + 'static {}

/// Why [`parse_request_head`](crate::parse_request_head) or `parse_response_head`
/// gives no head.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParseError {
    /// The peer's head was refused.
    Peer(HttpRule),
    /// The caller's slice has no room for the next field, though
    /// [`Limits::max_headers`](crate::Limits::max_headers) allows it. The peer is not
    /// at fault. Parse again with a longer slice.
    FewSlots,
    /// [`ChunkedDecoder::decode`](crate::ChunkedDecoder::decode) got fewer bytes than
    /// [`ChunkStep::NeedMore`](crate::ChunkStep::NeedMore) told the caller to keep. The
    /// peer is not at fault, and the decoder is as it was before the call.
    ShortInput {
        /// How many bytes were to be kept.
        kept: usize,
        /// How many there are.
        given: usize,
    },
}
impl From<HttpRule> for ParseError {
    fn from(error: HttpRule) -> Self {
        Self::Peer(error)
    }
}
impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer(error) => fmt::Display::fmt(error, f),
            Self::FewSlots => f.write_str("the slice for the fields of a head is too short"),
            Self::ShortInput { kept, given } => write!(
                f,
                "input of {given} bytes, where {kept} were left from the last call"
            ),
        }
    }
}
impl std::error::Error for ParseError where Self: Send + Sync + 'static {}
impl From<ParseError> for std::io::Error {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::Peer(error) => error.into(),
            ParseError::FewSlots | ParseError::ShortInput { .. } => {
                Self::new(std::io::ErrorKind::InvalidInput, error)
            }
        }
    }
}

/// Why an interim response cannot go out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InterimRefusal {
    Http10,
    FinalStarted,
    AlreadyContinued,
    BodyStarted,
    BodyFinished,
}
/// Why a peer's 101 cannot hand off the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UpgradeRefusal {
    UploadIncomplete,
    MissingConnection,
    MissingSelection,
    InvalidSelection,
    NotOffered,
}

/// Where a field was supplied. Generated fields have their own numbering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldSection {
    Request,
    Response,
    Connect,
    Trailers,
    Generated,
}

/// A field in one section of a message. The first field has index zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FieldPosition {
    pub section: FieldSection,
    pub index: usize,
}
impl FieldSection {
    pub const fn field(self, index: usize) -> FieldPosition {
        FieldPosition {
            section: self,
            index,
        }
    }
}

/// A zero-based position and a value-free refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FieldFailure {
    pub position: FieldPosition,
    pub cause: FieldRule,
}
impl fmt::Display for FieldFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} field {} was refused",
            self.position.section, self.position.index
        )
    }
}
impl Error for FieldFailure
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.cause)
    }
}

/// A violation in one field. The caller assigning a section supplies its index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldRule {
    BareCr,
    InvalidHeaderName,
    InvalidHeaderValue,
    InvalidHost,
    DuplicateHost,
    HeadersTooLarge,
    ReservedHeader,
    TraceCredential,
    ForbiddenTrailer,
}
impl FieldRule {
    #[must_use]
    pub const fn at(self, position: FieldPosition) -> UsageError {
        UsageError::Field(FieldFailure {
            position,
            cause: self,
        })
    }
}
impl fmt::Display for FieldRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BareCr => "carriage return in outgoing field value",
            Self::InvalidHeaderName => "invalid field name",
            Self::InvalidHeaderValue => "invalid field value or surrounding whitespace",
            Self::InvalidHost => "malformed Host field",
            Self::DuplicateHost => "duplicate Host field",
            Self::HeadersTooLarge => "outgoing header offsets exceed the representable range",
            Self::ReservedHeader => "the connection owns this header",
            Self::TraceCredential => "a TRACE request cannot carry credentials",
            Self::ForbiddenTrailer => "this field is forbidden in trailers",
        })
    }
}
impl Error for FieldRule where Self: Send + Sync + 'static {}
/// A rejected local operation or invalid outgoing message.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UsageError {
    Field(FieldFailure),
    /// The target is malformed or incompatible with the method.
    InvalidTarget,
    MissingHost,
    UnexpectedData,
    /// The upgrade product is malformed.
    InvalidProtocol,
    /// The whole message cannot fit the destination buffer.
    OutputTooLarge,
    /// A body was given for a status that cannot carry one (1xx, 204, 304,
    /// or a 2xx to `CONNECT`), or a 205 was not declared empty. On a client,
    /// a `CONNECT` or `TRACE` request was given one (RFC 9110 sections 9.3.6 and 9.3.8).
    BodyNotAllowed,
    /// A streamed body's length differs from the `content_length` declared
    /// for it.
    BodyOverrun {
        remaining: u64,
        attempted: usize,
    },
    BodyIncomplete {
        remaining: u64,
    },
    /// A 101 selects a protocol absent from the request's Upgrade field.
    UpgradeNotOffered,
    /// An outgoing Upgrade field names `h2c`, deprecated by RFC 9113 section 3.1.
    DeprecatedProtocol,
    /// An interim (1xx) response the connection may not send now: to an
    /// HTTP/1.0 request (RFC 9110 section 15.2 forbids it), after the final
    /// response started, or a `100 Continue` after the body began or twice.
    /// Skip the interim response.
    InterimNotAllowed(InterimRefusal),
    /// An outgoing trailer field that RFC 9110 section 6.5.1 keeps out of
    /// trailers (framing, routing, authentication, request modifiers,
    /// response control, content handling), or trailers on a body that is
    /// not chunked. Send the field in the header section instead.
    TrailerNotAllowed,
    /// The operation cannot be performed in the current state.
    InvalidState(InvalidState),
    /// A request that was made here and not received is one that the parser
    /// refuses, by this rule. No peer has sent it.
    InvalidRequest(HttpRule),
}

/// The condition preventing a call in the current state.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidState {
    NoRequest,
    ConnectionGone,
    AlreadyResponding,
    IncompleteUpgrade,
    /// HTTP/2 has no 101 and a successful CONNECT requires a tunnel.
    #[cfg(feature = "h2")]
    Http2HandOff,
    UpgradeNeeds101Or426,
    MissingUpgrade,
    InactiveResponse,
    ContinueNeedsBody,
    UpgradeNotForwardable,
    InactiveUpload,
    ExpectNeedsStream,
    NotPipelinable,
    ReachedEof,
    UploadRefused,
    PipelineFull,
}
impl fmt::Display for InvalidState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRequest => "no request to respond to",
            Self::ConnectionGone => "the connection is closed or upgraded",
            Self::AlreadyResponding => "a response was already started",
            #[cfg(feature = "h2")]
            Self::Http2HandOff => "HTTP/2 forbids 101 and requires a tunnel for successful CONNECT",
            Self::IncompleteUpgrade => "a switch needs a complete upgrade or CONNECT request",
            Self::MissingUpgrade => "status 101 or 426 requires an upgrade protocol",
            Self::UpgradeNeeds101Or426 => "an upgrade protocol needs status 101 or 426",
            Self::InactiveResponse => "no matching streamed response in progress",
            Self::ContinueNeedsBody => "100 Continue needs a request whose body is still to come",
            Self::UpgradeNotForwardable => "an upgrade request is hop-by-hop",
            Self::InactiveUpload => "token does not identify an active request body",
            Self::ExpectNeedsStream => "expect_continue needs a streamed body",
            Self::NotPipelinable => "request cannot be pipelined on this connection",
            Self::ReachedEof => "the connection has reached EOF",
            Self::UploadRefused => "the server answered instead of sending 100 Continue",
            Self::PipelineFull => "the pipeline depth is exhausted",
        })
    }
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Field(field) => return field.fmt(f),
            Self::InvalidProtocol => "invalid upgrade protocol",
            Self::OutputTooLarge => "outgoing message exceeds capacity",
            Self::InvalidTarget => HttpRule::InvalidTarget.message(),
            Self::UnexpectedData => HttpRule::UnexpectedData.message(),
            Self::MissingHost => "request needs a Host field",
            Self::BodyNotAllowed => "this status code or method cannot carry a body",
            Self::BodyOverrun {
                remaining,
                attempted,
            } => {
                return write!(
                    f,
                    "tried to write {attempted} body bytes with {remaining} remaining"
                );
            }
            Self::BodyIncomplete { remaining } => {
                return write!(f, "body ended with {remaining} bytes still owed");
            }
            Self::InterimNotAllowed(reason) => match reason {
                InterimRefusal::Http10 => "HTTP/1.0 cannot receive interim responses",
                InterimRefusal::FinalStarted => "the final response has already started",
                InterimRefusal::AlreadyContinued => "100 Continue has already been sent",
                InterimRefusal::BodyStarted => "100 Continue after the request body started",
                InterimRefusal::BodyFinished => "100 Continue after the request body ended",
            },
            Self::TrailerNotAllowed => "trailers require chunked framing",
            Self::UpgradeNotOffered => "a 101 names a protocol the request did not offer",
            Self::DeprecatedProtocol => "the h2c upgrade is deprecated",
            Self::InvalidRequest(_) => "invalid request",
            Self::InvalidState(rule) => return write!(f, "invalid state: {rule}"),
        })
    }
}
impl Error for UsageError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidRequest(rule) => Some(rule),
            Self::Field(field) => Some(&field.cause),
            _ => None,
        }
    }
}

impl From<UsageError> for std::io::Error {
    fn from(error: UsageError) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, error)
    }
}
impl From<HttpRule> for std::io::Error {
    fn from(error: HttpRule) -> Self {
        Self::new(
            if error == HttpRule::UnexpectedEof {
                std::io::ErrorKind::UnexpectedEof
            } else {
                std::io::ErrorKind::InvalidData
            },
            error,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_bodies_describe_the_peer_error() {
        assert_eq!(
            HttpRule::Http2Preface.message(),
            "this server speaks HTTP/1.1 here"
        );
        assert_eq!(
            HttpRule::OverLimit(crate::Limits::new().over_chunk_extensions()).message(),
            "chunk extensions exceed the limit for the message"
        );
    }

    const ALL: &[HttpRule] = &[
        HttpRule::InvalidStartLine,
        HttpRule::InvalidMethod,
        HttpRule::InvalidTarget,
        HttpRule::InvalidVersion,
        HttpRule::UnsupportedVersion,
        HttpRule::Http2Preface,
        HttpRule::InvalidStatus,
        HttpRule::BareCr,
        HttpRule::BareLf,
        HttpRule::ObsFold,
        HttpRule::InvalidHeaderName,
        HttpRule::WhitespaceBeforeColon,
        HttpRule::InvalidHeaderValue,
        HttpRule::MissingHost,
        HttpRule::InvalidHost,
        HttpRule::InvalidContentLength,
        HttpRule::DuplicateContentLength,
        HttpRule::ConflictingFraming,
        HttpRule::ConnectBody,
        HttpRule::TraceBody,
        HttpRule::InvalidTransferEncoding,
        HttpRule::UnsupportedTransferEncoding,
        HttpRule::TransferEncodingInHttp10,
        HttpRule::InvalidChunkSize,
        HttpRule::InvalidChunkExtension,
        HttpRule::InvalidChunkTerminator,
        crate::BodyLimit(0).exceeded(),
        HttpRule::OverLimit(crate::Limits::new().over_head()),
        HttpRule::OverLimit(crate::Limits::new().over_start_line()),
        HttpRule::OverLimit(crate::Limits::new().over_header_bytes()),
        HttpRule::OverLimit(crate::Limits::new().over_headers()),
        HttpRule::OverLimit(crate::Limits::new().over_field_line()),
        HttpRule::OverLimit(crate::Limits::new().over_trailer_bytes()),
        HttpRule::OverLimit(crate::Limits::new().over_trailer_fields()),
        HttpRule::OverLimit(crate::Limits::new().over_chunk_line()),
        HttpRule::OverLimit(crate::Limits::new().over_chunk_extensions()),
        HttpRule::UnexpectedEof,
        HttpRule::UnexpectedData,
        HttpRule::UnexpectedUpgrade(super::UpgradeRefusal::NotOffered),
    ];
    const USAGE: &[UsageError] = &[
        UsageError::InvalidTarget,
        crate::FieldRule::BareCr.at(crate::FieldSection::Request.field(0)),
        crate::FieldRule::InvalidHeaderName.at(crate::FieldSection::Request.field(0)),
        crate::FieldRule::InvalidHeaderValue.at(crate::FieldSection::Request.field(0)),
        UsageError::MissingHost,
        crate::FieldRule::InvalidHost.at(crate::FieldSection::Request.field(0)),
        UsageError::UnexpectedData,
        UsageError::OutputTooLarge,
        crate::FieldRule::ReservedHeader.at(crate::FieldSection::Request.field(0)),
        crate::FieldRule::TraceCredential.at(crate::FieldSection::Request.field(0)),
        UsageError::BodyNotAllowed,
        UsageError::BodyOverrun {
            remaining: 0,
            attempted: 1,
        },
        UsageError::BodyIncomplete { remaining: 1 },
        UsageError::UpgradeNotOffered,
        UsageError::DeprecatedProtocol,
        UsageError::InterimNotAllowed(super::InterimRefusal::Http10),
        UsageError::TrailerNotAllowed,
        UsageError::InvalidState(InvalidState::NoRequest),
        UsageError::InvalidState(InvalidState::ConnectionGone),
        UsageError::InvalidState(InvalidState::AlreadyResponding),
        UsageError::InvalidState(InvalidState::IncompleteUpgrade),
        #[cfg(feature = "h2")]
        UsageError::InvalidState(InvalidState::Http2HandOff),
        UsageError::InvalidState(InvalidState::UpgradeNeeds101Or426),
        UsageError::InvalidState(InvalidState::InactiveResponse),
        UsageError::InvalidState(InvalidState::ContinueNeedsBody),
        UsageError::InvalidState(InvalidState::UpgradeNotForwardable),
        UsageError::InvalidState(InvalidState::InactiveUpload),
        UsageError::InvalidState(InvalidState::ExpectNeedsStream),
        UsageError::InvalidState(InvalidState::NotPipelinable),
        UsageError::InvalidState(InvalidState::ReachedEof),
        UsageError::InvalidState(InvalidState::UploadRefused),
        UsageError::InvalidState(InvalidState::PipelineFull),
    ];
    #[test]
    fn status_mapping() {
        let limits = crate::Limits::new();
        assert_eq!(
            crate::RefusalStatus::for_request(HttpRule::OverLimit(limits.over_start_line())),
            414
        );
        assert_eq!(
            crate::RefusalStatus::for_request(HttpRule::UnsupportedVersion),
            505
        );
        assert_eq!(
            crate::RefusalStatus::for_request(HttpRule::UnsupportedTransferEncoding),
            501
        );
        assert_eq!(
            crate::RefusalStatus::for_request(limits.max_body().exceeded()),
            413
        );
        for fields in [
            HttpRule::OverLimit(limits.over_head()),
            HttpRule::OverLimit(limits.over_header_bytes()),
            HttpRule::OverLimit(limits.over_headers()),
            HttpRule::OverLimit(limits.over_field_line()),
            HttpRule::OverLimit(limits.over_trailer_bytes()),
            HttpRule::OverLimit(limits.over_trailer_fields()),
        ] {
            assert_eq!(crate::RefusalStatus::for_request(fields), 431, "{fields}");
        }
        assert_eq!(
            crate::RefusalStatus::for_request(HttpRule::OverLimit(limits.over_chunk_line())),
            400
        );
        assert_eq!(
            crate::RefusalStatus::for_request(HttpRule::OverLimit(limits.over_chunk_extensions())),
            400
        );
        assert_eq!(crate::RefusalStatus::for_request(HttpRule::BareCr), 400);
        assert_eq!(
            crate::RefusalStatus::for_request(HttpRule::UnexpectedEof),
            400
        );
    }
    #[test]
    fn invalid_request_keeps_the_parser_error_as_its_source() {
        for &rule in ALL {
            let error = UsageError::InvalidRequest(rule);
            assert_eq!(error.to_string(), "invalid request");
            assert_eq!(
                error.source().unwrap().downcast_ref::<HttpRule>(),
                Some(&rule)
            );
            let expected = format!("invalid request: {rule}");
            assert_eq!(crate::WithCauses(error).to_string(), expected);
            let io = std::io::Error::from(error);
            assert_eq!(crate::WithCauses(io).to_string(), expected);
        }
    }

    #[test]
    fn display_and_io_source() {
        use std::io::ErrorKind;
        fn check<E: Copy + Eq + std::error::Error + 'static + Into<std::io::Error>>(
            e: E,
            kind: ErrorKind,
        ) {
            let text = e.to_string();
            assert!(!text.is_empty());
            assert!(
                text.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
                "{e:?}: {text}"
            );
            assert!(!text.contains("  "));
            assert_eq!(text.trim(), text);
            let io = e.into();
            assert_eq!(io.kind(), kind);
            assert_eq!(io.get_ref().and_then(|i| i.downcast_ref::<E>()), Some(&e));
            assert_eq!(io.to_string(), text);
        }
        for &e in ALL {
            check(
                e,
                if e == HttpRule::UnexpectedEof {
                    ErrorKind::UnexpectedEof
                } else {
                    ErrorKind::InvalidData
                },
            );
        }
        let refused = ALL.iter().copied().map(UsageError::InvalidRequest);
        for e in USAGE.iter().copied().chain(refused) {
            check(e, ErrorKind::InvalidInput);
        }
        assert!(
            HttpRule::ConflictingFraming
                .to_string()
                .contains("Content-Length")
        );
        assert_eq!(
            UsageError::InvalidState(InvalidState::AlreadyResponding).to_string(),
            "invalid state: a response was already started"
        );
    }
}
