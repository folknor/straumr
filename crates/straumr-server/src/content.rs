//! Content and field errors shared by body readers and diagnostics.
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
use {
    crate::BodyError,
    std::{error::Error, fmt},
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldError {
    Missing,
    Duplicate,
    NonText,
    Malformed,
    Unsupported,
}
impl std::fmt::Display for FieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing HTTP field",
            Self::Duplicate => "repeated HTTP field or parameter",
            Self::NonText => "HTTP field is not UTF-8",
            Self::Malformed => "malformed HTTP field",
            Self::Unsupported => "unsupported HTTP field value",
        })
    }
}
impl std::error::Error for FieldError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for FieldError {}

/// Formats that can be declared by a body.
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFormat {
    Json,
    Form,
    Multipart,
}

#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclarationError {
    pub requested: BodyFormat,
    pub reason: FieldError,
}

#[cfg(feature = "json")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonPosition {
    pub line: usize,
    pub column: usize,
}

#[cfg(feature = "multipart")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultipartLimit {
    Parts,
    Header,
    Part,
    Total,
    Collection,
}
#[cfg(feature = "multipart")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultipartProblem {
    Boundary,
    Disposition,
    Headers,
    Delimiter,
    Tail,
    Incomplete,
    Text,
}

/// Content, or the query of a request, that is not what it should be. It never
/// holds any of it, and neither does it say what a parser said, which may quote
/// it.
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentError {
    #[cfg(feature = "json")]
    Json {
        malformed: bool,
        position: JsonPosition,
    },
    #[cfg(feature = "form")]
    Form,
    #[cfg(feature = "form")]
    Query,
    #[cfg(feature = "extract")]
    Path { malformed: bool },
    #[cfg(feature = "multipart")]
    Multipart {
        part: usize,
        problem: MultipartProblem,
    },
}

/// What a body was read as, or which other part of the request it was.
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    #[cfg(feature = "json")]
    Json,
    /// `application/x-www-form-urlencoded`.
    #[cfg(feature = "form")]
    Form,
    /// `multipart/form-data`, the boundary in its `content-type` included.
    #[cfg(feature = "multipart")]
    Multipart,
    /// The query of the request's target, which is written as a form is.
    #[cfg(feature = "form")]
    Query,
    /// What the captures of the route have taken from the path.
    #[cfg(feature = "extract")]
    Path,
}

#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl ContentError {
    pub fn format(&self) -> Format {
        match self {
            #[cfg(feature = "json")]
            Self::Json { .. } => Format::Json,
            #[cfg(feature = "form")]
            Self::Form => Format::Form,
            #[cfg(feature = "form")]
            Self::Query => Format::Query,
            #[cfg(feature = "extract")]
            Self::Path { .. } => Format::Path,
            #[cfg(feature = "multipart")]
            Self::Multipart { .. } => Format::Multipart,
        }
    }
    #[cfg(feature = "json")]
    pub fn position(&self) -> Option<JsonPosition> {
        match self {
            Self::Json { position, .. } => Some(*position),
            #[cfg(any(feature = "multipart", feature = "form", feature = "extract"))]
            _ => None,
        }
    }
    /// Whether it does not even follow the rules of its format. Otherwise it does, and is not
    /// what the application asked for: a field is missing or has another type, a number is
    /// out of range, or a check of the application's own type has refused it.
    ///
    /// JSON goes by the grammar of RFC 8259 for the whole text, in UTF-8, wherever in it the
    /// first mistake was. A form or a query that anything can be read from is never malformed,
    /// and a multipart form is only refused for that. A path is if a capture
    /// is no UTF-8 behind its percent-encoding.
    pub fn is_malformed(&self) -> bool {
        match self {
            #[cfg(feature = "json")]
            Self::Json { malformed, .. } => *malformed,
            #[cfg(feature = "extract")]
            Self::Path { malformed } => *malformed,
            #[cfg(feature = "multipart")]
            Self::Multipart { .. } => true,
            #[cfg(feature = "form")]
            Self::Form => false,
            #[cfg(feature = "form")]
            Self::Query => false,
        }
    }
    /// Where the JSON is [malformed](Self::is_malformed), or else where it was refused,
    /// counted from one.
    #[cfg(feature = "json")]
    pub fn line(&self) -> Option<usize> {
        self.position().map(|p| p.line)
    }
    /// The byte in that line, counted from one, or zero ahead of the first.
    #[cfg(feature = "json")]
    pub fn column(&self) -> Option<usize> {
        self.position().map(|p| p.column)
    }
}
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl fmt::Display for ContentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.format() {
            #[cfg(feature = "json")]
            Format::Json if self.is_malformed() => "the content is not valid JSON",
            #[cfg(feature = "json")]
            Format::Json => "the content is not the expected JSON",
            #[cfg(feature = "form")]
            Format::Form => "the content is not the expected form",
            #[cfg(feature = "multipart")]
            Format::Multipart => "the content is not a valid multipart form",
            #[cfg(feature = "form")]
            Format::Query => "the query is not the expected one",
            #[cfg(feature = "extract")]
            Format::Path => "the path is not the expected one",
        })?;
        #[cfg(feature = "json")]
        if let Some(JsonPosition { line, column }) = self.position() {
            write!(f, ", at line {line}, column {column}")?;
        }
        Ok(())
    }
}
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl Error for ContentError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl straumr_base::QuotesNobody for ContentError {}
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl From<ContentError> for BodyError {
    fn from(error: ContentError) -> Self {
        Self::Content(error)
    }
}
