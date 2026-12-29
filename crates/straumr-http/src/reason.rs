//! The reasons that this crate gives as the source of its errors. None prints what was refused: a URL, a value, a body or a parser's text.
use std::fmt;
use straumr_http_core::ContentCoding;

/// The setting a client was refused for. It is the source of the
/// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) that
/// [`Config::validate`](crate::Config::validate) and the client constructors
/// give.
#[derive(Clone, PartialEq, Eq)]
pub struct InvalidSetting {
    id: ClientSetting,
    pin: Option<String>,
    limit: Option<straumr_http_core::InvalidLimit>,
}

macro_rules! settings {
    ($($id:ident => $path:literal),+ $(,)?) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        #[non_exhaustive]
        pub enum ClientSetting { $($id),+ }
        impl ClientSetting {
            pub fn path(self)-> &'static str {
                match self { $(Self::$id => $path),+ }
            }
        }
    }
}
settings! {
    Addresses=>"addresses",
    MaxConnectionsPerHost=>"max_connections_per_host",
    Origins=>"limits.origins",
    Connections=>"limits.connections",
    UrlBytes=>"limits.url_bytes",
    H1ReadAhead=>"limits.h1_read_ahead",
    H1ResponseHeadBytes=>"limits.h1_response_head_bytes",
    H1ResponseFields=>"limits.h1_response_fields",
    H2ResponseHeaderListSize=>"limits.h2_response_header_list_size",
    H2Streams=>"limits.h2_streams",
    H2StreamWindow=>"limits.h2_stream_window",
    H2ConnectionWindow=>"limits.h2_connection_window",
}
impl InvalidSetting {
    pub(crate) fn new(id: ClientSetting) -> Self {
        Self {
            id,
            pin: None,
            limit: None,
        }
    }
    pub(crate) fn address(host: &str) -> Self {
        Self {
            pin: Some(host.into()),
            ..Self::new(ClientSetting::Addresses)
        }
    }
    pub(crate) fn protocol(id: ClientSetting, limit: straumr_http_core::InvalidLimit) -> Self {
        Self {
            limit: Some(limit),
            ..Self::new(id)
        }
    }
    pub fn id(&self) -> ClientSetting {
        self.id
    }
    pub fn setting(&self) -> &'static str {
        self.id.path()
    }
    /// The exact rejected map key. May contain private data.
    pub fn rejected_host(&self) -> Option<&str> {
        self.pin.as_deref()
    }
    pub fn limit(&self) -> Option<straumr_http_core::InvalidLimit> {
        self.limit
    }
}
impl fmt::Debug for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidSetting")
            .field("id", &self.id)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the client setting {} cannot be used", self.setting())
    }
}
impl std::error::Error for InvalidSetting {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.limit.as_ref().map(|limit| limit as _)
    }
}

/// A list of reasons, each with its sentence.
macro_rules! reasons {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident $(($value:ident: $ty:ty))? => $text:literal $(; expected = $expected:expr)?, )* }) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$doc])* $variant $(($ty))?,)* }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self { $(Self::$variant $(($value))? => write!(f,$text $(,$expected)? $(,$value.as_u16())?),)* }
            }
        }
        impl std::error::Error for $name
        where
            Self: Send + Sync + 'static,
        {}
    };
}

reasons! {
    /// What of a request, and which rule it breaks: a source of
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid).
    InvalidRequest {
        Url => "the URL cannot be parsed",
        /// The URL parser takes such a path or query and HTTP does not, as one
        /// with a broken percent escape.
        Target => "the path or the query of the URL is no valid request target",
        UrlCredentials => "the URL holds a user name or a password",
        Host => "the URL has no host that can be asked for",
        /// Another scheme than `http` and `https`, or one that the connector does
        /// not have.
        Scheme => "the scheme of the URL is not supported",
        /// [`Config::scheme_policy`](crate::Config::scheme_policy) refuses it.
        SchemePolicy => "the scheme policy refuses a request without TLS",
        /// The policy lets only loopback go without TLS, and the address that is
        /// pinned for the host is another.
        PinnedAddress => "the pinned address is not a loopback one",
        /// `CONNECT` is a connector's to send.
        Method => "the method cannot be sent by this client",
        /// Anything but a body whose length is known to be zero.
        TraceBody => "a TRACE request cannot have a body",
        /// The answer to `TRACE` repeats the request.
        TraceCredentials => "a TRACE request cannot carry credentials",
        HeaderName => "a header name is not valid",
        HeaderValue => "a header value has a byte that is not allowed",
        BasicCredentials => "the user name or the password cannot be sent as Basic credentials",
        Range => "the range ends before it starts",
        Query => "the query cannot be serialised",
        Form => "the form cannot be serialised",
        Json => "the JSON body cannot be serialised",
        PartName => "a name in the multipart form has a control character",
        PartType => "a content type in the multipart form is not a valid header value",
        /// The entity tag of a resumed download is not a strong one in quotes.
        EntityTag => "the entity tag is not a strong one",
        /// There is nothing left to download from there.
        ResumeOffset => "the offset is not below the complete length",
        /// It has no declared length, is empty, or does not fit in the whole.
        UploadChunk => "the chunk has no length, or it does not fit in the upload",
        /// The URL, the method, the body, the redirect policy or one of the
        /// fields that pin the download.
        ResumedUpload => "the pinned upload was changed after it was made",
        ResumedDownload => "the pinned download was changed after it was made",
        /// The path given to the `Unix` connector is empty, too long or has a zero
        /// byte in it. A name outside the file system, which Linux has, begins with
        /// one and can have more.
        EmptySocketPath => "empty Unix socket name",
        RelativeSocketPath => "Unix socket path must be absolute",
        SocketPathNul => "Unix socket path contains a zero byte",
        SocketPathTooLong => "Unix socket name is too long",
        /// A Tokio client was polled outside a runtime.
        Runtime => "the client requires a current Tokio runtime",
        /// See [`Client::send_within`](crate::Client::send_within).
        Clock => "the cutoff is not on the clock of the client",
        /// A forward proxy where the request needs a tunnel, or HTTP/2 where it
        /// needs HTTP/1.1.
        Route => "the connector gave a route that this request cannot take",
    }
}

reasons! {
    /// How the body of a request missed its declared length: a source of
    /// [`ErrorKind::RequestBody`](crate::ErrorKind::RequestBody).
    BodyMismatch {
        Short => "the reader ended before the declared length",
        Long => "the reader goes on after the declared length",
    }
}

reasons! {
    /// Why a response does not continue a download, or an answer has no usable
    /// offset for an upload: the source of
    /// [`ErrorKind::Resume`](crate::ErrorKind::Resume).
    ResumeError {
        UploadStatus(status:crate::StatusCode) => "expected upload status {}, received {}"; expected = straumr_http_core::status::PERMANENT_REDIRECT,
        /// Another status than 206, such as a 200 that starts again.
        Status(status: straumr_http_core::Status) => "expected status {}, received {}"; expected = straumr_http_core::status::PARTIAL_CONTENT,
        /// `ETag` is missing or is another one: the file changed.
        EntityTag => "the entity tag is not the one asked for",
        ContentEncoding => "the response has a content coding",
        /// Missing, malformed, or not the rest of the file from the offset.
        ContentRange => "the content range is not the one asked for",
        /// Another complete length than the one that was pinned.
        CompleteLength => "the complete length is not the pinned one",
        Multipart => "the response declares multipart/byteranges",
        ContentLength => "the content length is not that of the range",
        TooShort => "the body ended before the range did",
        TooLong => "the body goes on after the range",
        /// An acknowledgement that points somewhere else.
        Location => "the acknowledgement has a location",
        /// The offset that the server confirms is malformed or past the end.
        Offset => "the server names no usable offset",
    }
}

/// Why decoding failed. A window limit accompanies
/// [`crate::LimitKind::DecoderWindow`]. Other reasons accompany [`crate::ErrorKind::Decode`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The frame needs an external dictionary.
    DictionaryRequired,
    /// Required and permitted zstd window sizes in bytes.
    Window {
        /// Required bytes.
        window_size: u64,
        /// Allowed bytes.
        limit: u64,
    },
    /// It breaks the rules of its content coding.
    Corrupt(ContentCoding),
    /// The HTTP message is complete and its content is not.
    EndsEarly(ContentCoding),
    /// Something follows the end of the content.
    TrailingData(ContentCoding),
    /// The text is not UTF-8.
    NotUtf8 {
        /// How many bytes before the fault are.
        valid_up_to: usize,
    },
}
impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DictionaryRequired => f.write_str("the zstd content requires a dictionary"),
            Self::Window { window_size, limit } => {
                write!(
                    f,
                    "the zstd window requires {window_size} bytes, limit {limit}"
                )
            }
            Self::Corrupt(coding) => write!(f, "the {} content is corrupt", coding.token()),
            Self::EndsEarly(coding) => write!(f, "the {} content ends early", coding.token()),
            Self::TrailingData(coding) => {
                write!(f, "the {} content has data after its end", coding.token())
            }
            Self::NotUtf8 { valid_up_to } => {
                write!(f, "the text is not UTF-8 after {valid_up_to} bytes")
            }
        }
    }
}
impl std::error::Error for DecodeError where Self: Send + Sync + 'static {}

/// Where and how the JSON of a response is not what was asked for: the source of
/// [`ErrorKind::Json`](crate::ErrorKind::Json). It has none of the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidJson {
    fault: JsonFault,
    line: usize,
    column: usize,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonFault {
    /// It is not JSON.
    Syntax,
    /// It is JSON, and not of the type asked for.
    Shape,
    /// It ends in the middle.
    EndsEarly,
}

impl InvalidJson {
    pub(crate) fn new(error: &serde_json::Error) -> Self {
        use serde_json::error::Category;
        Self {
            fault: match error.classify() {
                // Nothing is read here, only a slice.
                Category::Syntax | Category::Io => JsonFault::Syntax,
                Category::Data => JsonFault::Shape,
                Category::Eof => JsonFault::EndsEarly,
            },
            line: error.line(),
            column: error.column(),
        }
    }
    pub fn fault(&self) -> JsonFault {
        self.fault
    }
    /// Counted from 1. Zero if it is not known.
    pub fn line(&self) -> usize {
        self.line
    }
    /// As [`line`](Self::line), in bytes.
    pub fn column(&self) -> usize {
        self.column
    }
}
impl fmt::Display for InvalidJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fault = match self.fault {
            JsonFault::Syntax => "the body is not JSON",
            JsonFault::Shape => "the JSON is not of the expected type",
            JsonFault::EndsEarly => "the JSON ends early",
        };
        write!(f, "{fault}, at line {} column {}", self.line, self.column)
    }
}
impl std::error::Error for InvalidJson where Self: Send + Sync + 'static {}
