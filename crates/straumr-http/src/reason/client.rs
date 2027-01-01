use super::*;
use crate::ClientSetting;
use straumr_http_core::ContentCoding;
use straumr_http_core::InvalidLimit;

/// A constructor or client configuration refusal. Host text is never retained.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidSetting {
    Origins,
    Connections,
    MaxConnectionsPerHost,
    H1ReadAhead,
    UrlBytes,
    ResponseHeadBytes(InvalidLimit),
    ResponseFields(InvalidLimit),
    #[cfg(feature = "h2")]
    H2ResponseHeaderListSize(InvalidLimit),
    #[cfg(feature = "h2")]
    H2Streams(InvalidLimit),
    #[cfg(feature = "h2")]
    H2StreamWindow(InvalidLimit),
    #[cfg(feature = "h2")]
    H2ConnectionWindow(InvalidLimit),
    Host,
    Port,
    NonlocalPin,
    ConnectorPolicy,
}
impl InvalidSetting {
    pub fn id(&self) -> ClientSetting {
        match self {
            Self::Origins => ClientSetting::Origins,
            Self::Connections => ClientSetting::Connections,
            Self::MaxConnectionsPerHost => ClientSetting::MaxConnectionsPerHost,
            Self::H1ReadAhead => ClientSetting::H1ReadAhead,
            Self::UrlBytes => ClientSetting::UrlBytes,
            Self::ResponseHeadBytes(_) => ClientSetting::ResponseHeadBytes,
            Self::ResponseFields(_) => ClientSetting::ResponseFields,
            #[cfg(feature = "h2")]
            Self::H2ResponseHeaderListSize(_) => ClientSetting::H2ResponseHeaderListSize,
            #[cfg(feature = "h2")]
            Self::H2Streams(_) => ClientSetting::H2Streams,
            #[cfg(feature = "h2")]
            Self::H2StreamWindow(_) => ClientSetting::H2StreamWindow,
            #[cfg(feature = "h2")]
            Self::H2ConnectionWindow(_) => ClientSetting::H2ConnectionWindow,
            Self::Host | Self::Port | Self::NonlocalPin => ClientSetting::Addresses,
            Self::ConnectorPolicy => ClientSetting::SchemePolicy,
        }
    }
    pub fn setting(&self) -> &'static str {
        self.id().path()
    }
    pub fn limit(&self) -> Option<&InvalidLimit> {
        match self {
            Self::ResponseHeadBytes(why) | Self::ResponseFields(why) => Some(why),
            #[cfg(feature = "h2")]
            Self::H2ResponseHeaderListSize(why)
            | Self::H2Streams(why)
            | Self::H2StreamWindow(why)
            | Self::H2ConnectionWindow(why) => Some(why),
            _ => None,
        }
    }
}
impl fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the client setting {} cannot be used", self.setting())
    }
}
impl std::error::Error for InvalidSetting
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.limit().map(|why| why as _)
    }
}
impl straumr_base::QuotesNobody for InvalidSetting {}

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
        Status(status: crate::StatusCode) => "expected status {}, received {}"; expected = straumr_http_core::status::PARTIAL_CONTENT,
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
    /// It breaks the rules of its coding.
    Corrupt(ContentCoding),
    /// The message is complete and its content is not.
    EndsEarly(ContentCoding),
    /// Something follows the end of the content.
    TrailingData(ContentCoding),
    /// A Zstd dictionary was required.
    DictionaryRequired,
    /// The Zstd frame needs a larger window than the client allows.
    Window { window_size: u64, limit: u64 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextError {
    pub valid_up_to: usize,
}
impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the text is not UTF-8 after {} bytes", self.valid_up_to)
    }
}
impl std::error::Error for TextError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for TextError {}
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
        }
    }
}
impl std::error::Error for DecodeError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for DecodeError {}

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
impl std::error::Error for InvalidJson
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidJson {}
