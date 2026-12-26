//! HTTP/1 errors, separated by the direction of the operation.
use crate::{
    HeaderMapError, InvalidLimit,
    fields::ReservedHeader,
    h2::{
        FrameError,
        conn::{ConnError, Malformed, PeerGoAway, Rejection, ResetCause, SendError, StreamError},
        hpack::HpackError,
    },
};
use std::{error::Error, fmt};
use straumr_base::Known;

/// The errors of this crate, for the [`Shown`](straumr_base::Shown) of those above it. All that
/// is in them is numbers and names of our own.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    straumr_base::plain!(error;
        PeerError, UsageError, ReservedHeader, HeaderMapError, InvalidLimit,
        ConnError, Malformed, PeerGoAway, Rejection, ResetCause, SendError, StreamError,
        FrameError, HpackError,
    )
}

/// A failure parsing peer input. Close the connection after a parse
/// failure. A server can first send one [`crate::Response::from_error`].
///
/// ```
/// use straumr_http_core::{PeerError, ServerConn};
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n");
/// let err = conn.poll().unwrap_err();
/// assert_eq!(err, PeerError::ConflictingFraming);
/// assert_eq!(err.status(), 400);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerError {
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
    /// [`InvalidStartLine`](PeerError::InvalidStartLine)).
    InvalidStatus,
    /// The request line (or status line) exceeds
    /// [`Limits::max_start_line`](crate::Limits::max_start_line). Answer 414.
    StartLineTooLong,
    /// The header section exceeds
    /// [`Limits::max_header_bytes`](crate::Limits::max_header_bytes), or a
    /// trailer section exceeds
    /// [`Limits::max_trailer_bytes`](crate::Limits::max_trailer_bytes); on the
    /// client also interim heads that together exceed
    /// [`Limits::max_interim_bytes`](crate::Limits::max_interim_bytes).
    /// Answer 431.
    HeadersTooLarge,
    /// More header fields than
    /// [`Limits::max_headers`](crate::Limits::max_headers), or more trailer
    /// fields than [`Limits::max_trailer_fields`](crate::Limits::max_trailer_fields).
    /// Answer 431.
    TooManyHeaders,
    /// One field line is longer than
    /// [`Limits::max_field_line`](crate::Limits::max_field_line). Answer 431.
    FieldLineTooLong,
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
    /// (a carriage return is [`BareCr`](PeerError::BareCr)).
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
    /// `Transfer-Encoding` is forbidden on this response, malformed, or
    /// cannot frame the body with one final `chunked` coding. A repeated
    /// `chunked` is refused even where no body follows (`HEAD` and 304).
    /// Requests refuse empty list elements and responses tolerate a bounded number.
    InvalidTransferEncoding,
    /// A transfer coding before the final `chunked` (for example
    /// `gzip, chunked`). Answer 501. A `Transfer-Encoding` that does not end
    /// in `chunked` is [`InvalidTransferEncoding`](PeerError::InvalidTransferEncoding).
    UnsupportedTransferEncoding,
    /// `Transfer-Encoding` in an HTTP/1.0 message, whose framing is then
    /// faulty by RFC 9112 section 6.1.
    TransferEncodingInHttp10,
    /// A chunk-size line is not hexadecimal, has more than 16 hex digits
    /// (even when the value fits, as in `00000000000000001`), or overflows
    /// 64 bits.
    InvalidChunkSize,
    /// A chunk extension does not follow the `;name[=value]` grammar.
    InvalidChunkExtension,
    /// Chunk data is not followed by CRLF.
    InvalidChunkTerminator,
    /// A chunk-size line is longer than
    /// [`Limits::max_chunk_line`](crate::Limits::max_chunk_line).
    ChunkLineTooLong,
    /// The chunk extensions of one message add up to more than
    /// [`Limits::max_chunk_extension_bytes`](crate::Limits::max_chunk_extension_bytes). Each
    /// line is short, but without a total a peer could make a small body
    /// cost an unbounded amount of input (the CVE-2024-22019 pattern).
    ChunkExtensionsTooLarge,
    /// The body exceeds [`Limits::max_body`](crate::Limits::max_body): a
    /// `Content-Length` or chunk size is checked before its data is delivered;
    /// a read-until-close body is refused at the first byte past the budget.
    /// Answer 413.
    BodyTooLarge,
    /// The peer closed the connection in the middle of a message.
    UnexpectedEof,
    /// Bytes arrived when no message was expected: a response with no
    /// request outstanding, or data after the connection finished.
    UnexpectedData,
    /// A `101 Switching Protocols` before the request is complete, without
    /// the Upgrade connection option, or without a valid selection from
    /// the request's offered protocols.
    UnexpectedUpgrade,
    /// The client received more interim (1xx) responses to one request
    /// than [`Limits::max_interim`](crate::Limits::max_interim): a server
    /// that never sends its final response. Close the connection.
    TooManyInterim,
}

impl PeerError {
    /// Status to send for this refusal.
    #[must_use]
    pub const fn status(self) -> crate::FinalStatus {
        match self {
            Self::StartLineTooLong => crate::FinalStatus::URI_TOO_LONG,
            Self::HeadersTooLarge | Self::TooManyHeaders | Self::FieldLineTooLong => {
                crate::FinalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            Self::BodyTooLarge => crate::FinalStatus::CONTENT_TOO_LARGE,
            Self::UnsupportedVersion | Self::Http2Preface => {
                crate::FinalStatus::HTTP_VERSION_NOT_SUPPORTED
            }
            Self::UnsupportedTransferEncoding => crate::FinalStatus::NOT_IMPLEMENTED,
            _ => crate::FinalStatus::BAD_REQUEST,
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
            Self::StartLineTooLong => "start line exceeds the configured limit",
            Self::HeadersTooLarge => "header section exceeds the configured byte limit",
            Self::TooManyHeaders => "more header fields than the configured limit",
            Self::FieldLineTooLong => "a field line exceeds the configured limit",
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
            Self::ConnectBody => "a CONNECT request cannot carry a body",
            Self::InvalidTransferEncoding => {
                "Transfer-Encoding is malformed or does not end in a single chunked"
            }
            Self::UnsupportedTransferEncoding => "transfer coding other than chunked",
            Self::TransferEncodingInHttp10 => "Transfer-Encoding in an HTTP/1.0 message",
            Self::InvalidChunkSize => "invalid chunk size",
            Self::InvalidChunkExtension => "invalid chunk extension",
            Self::InvalidChunkTerminator => "chunk data not followed by CRLF",
            Self::ChunkLineTooLong => "chunk-size line exceeds the configured limit",
            Self::ChunkExtensionsTooLarge => "chunk extensions exceed the limit for the message",
            Self::BodyTooLarge => "body exceeds the configured limit",
            Self::UnexpectedEof => "connection closed in the middle of a message",
            Self::UnexpectedData => "data received when no message was expected",
            Self::UnexpectedUpgrade => "unexpected or invalid HTTP protocol switch",
            Self::TooManyInterim => "more interim responses than the configured limit",
        }
    }
}
impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for PeerError {}

/// A rejected local operation or invalid outgoing message.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UsageError {
    /// The target is malformed or incompatible with the method.
    InvalidTarget,
    BareCr,
    InvalidHeaderName,
    InvalidHeaderValue,
    MissingHost,
    InvalidHost,
    UnexpectedData,
    HeadersTooLarge,
    /// An outgoing message tried to set a header the connection owns
    /// (`content-length`, `transfer-encoding`, `connection`, `upgrade`,
    /// `trailer`, `keep-alive`, `proxy-connection`, and `te` on a response);
    /// use the builder methods instead. In a request that is made for an
    /// application in the same process, only the first two.
    ReservedHeader,
    /// A TRACE request would expose credentials in the response.
    TraceCredential,
    /// A body was given for a status that cannot carry one (1xx, 204, 304,
    /// or a 2xx to `CONNECT`), or a 205 was not declared empty. On a client,
    /// a `CONNECT` or `TRACE` request was given one (RFC 9110 sections 9.3.6 and 9.3.8).
    BodyNotAllowed,
    /// A streamed body's length differs from the `content_length` declared
    /// for it.
    BodyLengthMismatch,
    /// A 101 selects a protocol absent from the request's Upgrade field.
    UpgradeNotOffered,
    /// An outgoing Upgrade field names `h2c`, deprecated by RFC 9113 section 3.1.
    DeprecatedProtocol,
    /// An interim (1xx) response the connection may not send now: to an
    /// HTTP/1.0 request (RFC 9110 section 15.2 forbids it), after the final
    /// response started, or a `100 Continue` after the body began or twice.
    /// Skip the interim response.
    InterimNotAllowed,
    /// An outgoing trailer field that RFC 9110 section 6.5.1 keeps out of
    /// trailers (framing, routing, authentication, request modifiers,
    /// response control, content handling), or trailers on a body that is
    /// not chunked. Send the field in the header section instead.
    TrailerNotAllowed,
    /// The operation cannot be performed in the current state.
    InvalidState(InvalidState),
    /// The copied parts of a request head are inconsistent.
    InvalidHead(InvalidHead),
    /// A request that was made here and not received is one that the parser
    /// refuses, by this rule. No peer has sent it.
    InvalidRequest(PeerError),
}

/// The condition preventing a call in the current state.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidState {
    NoRequest,
    InterimNeedsRequest,
    ConnectionGone,
    AlreadyResponding,
    IncompleteUpgrade,
    /// HTTP/2 has no 101 and a successful CONNECT requires a tunnel.
    Http2HandOff,
    UpgradeNeeds101Or426,
    InactiveResponse,
    ContinueNeedsBody,
    BodyTokenExhausted,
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
            Self::InterimNeedsRequest => "an interim response needs a request to answer",
            Self::ConnectionGone => "the connection is closed or upgraded",
            Self::AlreadyResponding => "a response was already started",
            Self::Http2HandOff => "HTTP/2 forbids 101 and requires a tunnel for successful CONNECT",
            Self::IncompleteUpgrade => "a switch needs a complete upgrade or CONNECT request",
            Self::UpgradeNeeds101Or426 => "an upgrade protocol needs status 101 or 426",
            Self::InactiveResponse => "no matching streamed response in progress",
            Self::ContinueNeedsBody => "100 Continue needs a request whose body is still to come",
            Self::BodyTokenExhausted => "body token space exhausted",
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

/// The first rule broken by the parts given to [`crate::OwnedRequestHead::from_parts`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidHead {
    StartLineSpan,
    StartLineEnd,
    MethodSpan,
    MethodMismatch,
    TargetSpan,
    TargetEnd,
    InvalidTarget,
    VersionMismatch,
    OriginSpan,
    AuthoritySpan,
    FieldStart,
    FieldName,
    ValueSpan,
    BeforeValue,
    ValueWhitespace,
    FieldValue,
    FieldEnd,
    HeadEnd,
    HostSpan,
}
impl fmt::Display for InvalidHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StartLineSpan => "the start line span is outside the head",
            Self::StartLineEnd => "the start line does not end in CRLF",
            Self::MethodSpan => "the method span does not start the start line",
            Self::MethodMismatch => "the method bytes do not match the facts",
            Self::TargetSpan => "the target span is not after the method",
            Self::TargetEnd => "the target is not followed by a space",
            Self::InvalidTarget => "the target does not match the method and target form",
            Self::VersionMismatch => "the version bytes do not match the facts",
            Self::OriginSpan => "the origin span does not match the target",
            Self::AuthoritySpan => "the authority span does not match the target",
            Self::FieldStart => "a field line does not start where the previous line ended",
            Self::FieldName => "a field name is not a token followed by a colon",
            Self::ValueSpan => "a field value span is outside its line",
            Self::BeforeValue => "bytes between a colon and its value are not whitespace",
            Self::ValueWhitespace => "a field value has surrounding whitespace",
            Self::FieldValue => "a field value holds a byte a field may not",
            Self::FieldEnd => "a field line does not end in CRLF after its value",
            Self::HeadEnd => "the head does not end with the blank line",
            Self::HostSpan => "the Host field is invalid or does not match the recorded span",
        })
    }
}
impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidTarget => PeerError::InvalidTarget.message(),
            Self::UnexpectedData => PeerError::UnexpectedData.message(),
            Self::BareCr => "carriage return in outgoing field value",
            Self::InvalidHeaderValue => "invalid field value or surrounding whitespace",
            Self::InvalidHeaderName => "invalid field name",
            Self::MissingHost => "request needs a Host field",
            Self::InvalidHost => "duplicate or malformed Host field",
            Self::HeadersTooLarge => "outgoing header offsets exceed the representable range",
            Self::ReservedHeader => {
                "header is managed by the connection; use the builder method instead"
            }
            Self::TraceCredential => "a TRACE request cannot carry credentials",
            Self::BodyNotAllowed => "this status code or method cannot carry a body",
            Self::BodyLengthMismatch => "streamed body length differs from the declared length",
            Self::InterimNotAllowed => {
                "interim response not allowed now (HTTP/1.0 peer, after the final response, \
                 or 100 Continue after the body began)"
            }
            Self::TrailerNotAllowed => {
                "field not allowed in trailers, or trailers on a body that is not chunked"
            }
            Self::UpgradeNotOffered => "a 101 names a protocol the request did not offer",
            Self::DeprecatedProtocol => "the h2c upgrade is deprecated",
            Self::InvalidHead(rule) => return write!(f, "invalid request head: {rule}"),
            Self::InvalidRequest(rule) => return write!(f, "invalid request: {rule}"),
            Self::InvalidState(rule) => return write!(f, "invalid state: {rule}"),
        })
    }
}
impl std::error::Error for UsageError {}

impl From<UsageError> for std::io::Error {
    fn from(error: UsageError) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, error)
    }
}
impl From<PeerError> for std::io::Error {
    fn from(error: PeerError) -> Self {
        Self::new(
            if error == PeerError::UnexpectedEof {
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
            PeerError::Http2Preface.message(),
            "this server speaks HTTP/1.1 here"
        );
        assert_eq!(
            PeerError::ChunkExtensionsTooLarge.message(),
            "chunk extensions exceed the limit for the message"
        );
    }

    const ALL: &[PeerError] = &[
        PeerError::InvalidStartLine,
        PeerError::InvalidMethod,
        PeerError::InvalidTarget,
        PeerError::InvalidVersion,
        PeerError::UnsupportedVersion,
        PeerError::Http2Preface,
        PeerError::InvalidStatus,
        PeerError::StartLineTooLong,
        PeerError::HeadersTooLarge,
        PeerError::TooManyHeaders,
        PeerError::FieldLineTooLong,
        PeerError::BareCr,
        PeerError::BareLf,
        PeerError::ObsFold,
        PeerError::InvalidHeaderName,
        PeerError::WhitespaceBeforeColon,
        PeerError::InvalidHeaderValue,
        PeerError::MissingHost,
        PeerError::InvalidHost,
        PeerError::InvalidContentLength,
        PeerError::DuplicateContentLength,
        PeerError::ConflictingFraming,
        PeerError::ConnectBody,
        PeerError::InvalidTransferEncoding,
        PeerError::UnsupportedTransferEncoding,
        PeerError::TransferEncodingInHttp10,
        PeerError::InvalidChunkSize,
        PeerError::InvalidChunkExtension,
        PeerError::InvalidChunkTerminator,
        PeerError::ChunkLineTooLong,
        PeerError::ChunkExtensionsTooLarge,
        PeerError::BodyTooLarge,
        PeerError::UnexpectedEof,
        PeerError::UnexpectedData,
        PeerError::UnexpectedUpgrade,
        PeerError::TooManyInterim,
    ];
    const USAGE: &[UsageError] = &[
        UsageError::InvalidTarget,
        UsageError::BareCr,
        UsageError::InvalidHeaderName,
        UsageError::InvalidHeaderValue,
        UsageError::MissingHost,
        UsageError::InvalidHost,
        UsageError::UnexpectedData,
        UsageError::HeadersTooLarge,
        UsageError::ReservedHeader,
        UsageError::TraceCredential,
        UsageError::BodyNotAllowed,
        UsageError::BodyLengthMismatch,
        UsageError::UpgradeNotOffered,
        UsageError::DeprecatedProtocol,
        UsageError::InterimNotAllowed,
        UsageError::TrailerNotAllowed,
        UsageError::InvalidState(InvalidState::NoRequest),
        UsageError::InvalidState(InvalidState::InterimNeedsRequest),
        UsageError::InvalidState(InvalidState::ConnectionGone),
        UsageError::InvalidState(InvalidState::AlreadyResponding),
        UsageError::InvalidState(InvalidState::IncompleteUpgrade),
        UsageError::InvalidState(InvalidState::Http2HandOff),
        UsageError::InvalidState(InvalidState::UpgradeNeeds101Or426),
        UsageError::InvalidState(InvalidState::InactiveResponse),
        UsageError::InvalidState(InvalidState::ContinueNeedsBody),
        UsageError::InvalidState(InvalidState::BodyTokenExhausted),
        UsageError::InvalidState(InvalidState::UpgradeNotForwardable),
        UsageError::InvalidState(InvalidState::InactiveUpload),
        UsageError::InvalidState(InvalidState::ExpectNeedsStream),
        UsageError::InvalidState(InvalidState::NotPipelinable),
        UsageError::InvalidState(InvalidState::ReachedEof),
        UsageError::InvalidState(InvalidState::UploadRefused),
        UsageError::InvalidState(InvalidState::PipelineFull),
        UsageError::InvalidHead(InvalidHead::StartLineSpan),
        UsageError::InvalidHead(InvalidHead::StartLineEnd),
        UsageError::InvalidHead(InvalidHead::MethodSpan),
        UsageError::InvalidHead(InvalidHead::MethodMismatch),
        UsageError::InvalidHead(InvalidHead::TargetSpan),
        UsageError::InvalidHead(InvalidHead::TargetEnd),
        UsageError::InvalidHead(InvalidHead::InvalidTarget),
        UsageError::InvalidHead(InvalidHead::VersionMismatch),
        UsageError::InvalidHead(InvalidHead::OriginSpan),
        UsageError::InvalidHead(InvalidHead::AuthoritySpan),
        UsageError::InvalidHead(InvalidHead::FieldStart),
        UsageError::InvalidHead(InvalidHead::FieldName),
        UsageError::InvalidHead(InvalidHead::ValueSpan),
        UsageError::InvalidHead(InvalidHead::BeforeValue),
        UsageError::InvalidHead(InvalidHead::ValueWhitespace),
        UsageError::InvalidHead(InvalidHead::FieldValue),
        UsageError::InvalidHead(InvalidHead::FieldEnd),
        UsageError::InvalidHead(InvalidHead::HeadEnd),
        UsageError::InvalidHead(InvalidHead::HostSpan),
    ];
    #[test]
    fn status_mapping() {
        assert_eq!(PeerError::StartLineTooLong.status(), 414);
        assert_eq!(PeerError::UnsupportedVersion.status(), 505);
        assert_eq!(PeerError::UnsupportedTransferEncoding.status(), 501);
        assert_eq!(PeerError::BodyTooLarge.status(), 413);
        assert_eq!(PeerError::TooManyHeaders.status(), 431);
        assert_eq!(PeerError::BareCr.status(), 400);
        assert_eq!(PeerError::UnexpectedEof.status(), 400);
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
                if e == PeerError::UnexpectedEof {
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
            PeerError::ConflictingFraming
                .to_string()
                .contains("Content-Length")
        );
        assert_eq!(
            UsageError::InvalidState(InvalidState::AlreadyResponding).to_string(),
            "invalid state: a response was already started"
        );
    }
}
