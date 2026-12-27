//! Budgets that bound what a peer can make a connection buffer or accept.
use crate::{
    PeerError,
    h2::{frame, hpack},
};

/// Upper bound for each separate budget (start line, header section, trailer
/// section, chunk line, ...). The buffer is sized from those separate budgets
/// (see [`Limits::buffer_capacity`]), so this cap is what keeps every buffer
/// offset inside `u32` and every buffer allocation sane. The combined
/// [`max_head_bytes`](Limits::max_head_bytes) budget may go to twice this,
/// the most the start line and header section can add up to, but it only
/// ever lowers that sum.
pub(crate) const HARD_CAP: usize = 16 * 1024 * 1024;

pub(crate) const MAX_FIELDS: usize = 65_536;

// The defaults. What has a budget of its own is held to its default here until it is
// set, or to the budget of the head if that is lower: whoever lowers that wants less
// of all of it, but whoever raises it has not asked for more of the rest.
const START_LINE: usize = 8 * 1024;
const HEADER_BYTES: usize = 16 * 1024;
const HEADERS: usize = 100;
const FIELD_LINE: usize = 8 * 1024;
const TRAILER_BYTES: usize = 16 * 1024;
const TRAILER_FIELDS: usize = 100;
const CHUNK_LINE: usize = 8 * 1024;
const CHUNK_EXTENSION_BYTES: usize = 16 * 1024;
const INTERIM_BYTES: usize = 16 * 1024;

const fn lower(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// Bytes of buffer space, beyond the head budget, used to stream body data.
const BODY_WINDOW: usize = 16 * 1024;

/// The budgets a connection enforces on incoming messages.
///
/// The parser checks a declared body length against [`max_body`](Limits::max_body)
/// when it interprets the complete head. It checks each chunk size against
/// the remaining budget before delivering any of that chunk. Neither length
/// determines an allocation. A read may already have supplied some body
/// bytes along with the head or chunk line. The input buffer holds at most
/// [`buffer_capacity`](Limits::buffer_capacity) bytes, including read-ahead.
///
/// Use the `try_with_*` setters for external configuration. They return
/// [`InvalidLimit`] for a value outside the supported range.
///
/// See [`Limits::new`] for defaults and [`Setting::bounds`] for accepted ranges.
///
/// # Examples
///
/// ```
/// use straumr_http_core::Limits;
///
/// let limits = Limits::new().with_max_body(straumr_http_core::BodyLimit(64 * 1024)).try_with_max_headers(32).unwrap();
/// assert_eq!(limits.max_body().0, 64 * 1024);
/// assert_eq!(limits.max_headers(), 32);
/// assert_eq!(limits.max_start_line(), 8 * 1024);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limits {
    head_bytes: Option<usize>,
    start_line: usize,
    header_bytes: usize,
    headers: usize,
    field_line: usize,
    // `None`: the default, or less if the budget of the head is less.
    trailer_bytes: Option<usize>,
    trailer_fields: Option<usize>,
    chunk_line: Option<usize>,
    chunk_extension_bytes: Option<usize>,
    interim_bytes: Option<usize>,
    interim: u16,
    pipeline_depth: u8,
    body: BodyLimit,
}

/// Ceiling in bytes for one body. Parser, route and collection budgets are independent.
/// Zero permits only an empty body.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BodyLimit(pub u64);

impl BodyLimit {
    /// What a body over this limit is refused with. An engine that is told
    /// the limit does so itself. This is for a driver that judges the length on its
    /// own, as one of HTTP/2 has to.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyLimit, LimitKind, PeerError};
    ///
    /// let PeerError::OverLimit(over) = BodyLimit(1000).exceeded() else { unreachable!() };
    /// assert_eq!((over.limit(), over.max()), (LimitKind::Body, 1000));
    /// assert_eq!(over.status().as_u16(), 413);
    /// ```
    #[must_use]
    pub const fn exceeded(self) -> PeerError {
        PeerError::OverLimit(OverLimit {
            limit: LimitKind::Body,
            max: self.0,
        })
    }
}

/// What a peer can send too much of. Each names one event, and
/// [`setting`](Self::setting) says what to change for it, which can be the same for
/// two of them.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum LimitKind {
    /// A whole head: its start line, its fields, and the empty lines before a request.
    HeadBytes,
    /// A request or status line.
    StartLine,
    /// The field lines of a head and the line that ends them.
    HeaderBytes,
    /// The fields of a head.
    Headers,
    /// One field line, in a head or in trailers.
    FieldLine,
    /// The trailer section.
    TrailerBytes,
    /// The trailer fields.
    TrailerFields,
    /// One chunk-size line.
    ChunkLine,
    /// The chunk extensions of one message together. Each line is short, but
    /// without a total a peer could make a small body cost an unbounded amount of
    /// input (the CVE-2024-22019 pattern).
    ChunkExtensionBytes,
    /// The interim heads before one response together, in HTTP/1.1.
    InterimBytes,
    /// The number of interim responses before one response.
    Interim,
    /// The body, after chunked decoding.
    Body,
    /// HTTP/2: one decoded field section.
    HeaderListSize,
    /// HTTP/2: the sections of the informational responses to one request
    /// together.
    InterimListSize,
}

impl LimitKind {
    /// The setting that the limit comes from.
    #[must_use]
    pub const fn setting(self) -> Setting {
        match self {
            Self::HeadBytes => Setting::HeadBytes,
            Self::StartLine => Setting::StartLine,
            Self::HeaderBytes => Setting::HeaderBytes,
            Self::Headers => Setting::Headers,
            Self::FieldLine => Setting::FieldLine,
            Self::TrailerBytes => Setting::TrailerBytes,
            Self::TrailerFields => Setting::TrailerFields,
            Self::ChunkLine => Setting::ChunkLine,
            Self::ChunkExtensionBytes => Setting::ChunkExtensionBytes,
            Self::InterimBytes => Setting::InterimBytes,
            Self::Interim => Setting::Interim,
            Self::Body => Setting::Body,
            Self::HeaderListSize | Self::InterimListSize => Setting::HeaderListSize,
        }
    }
}

/// A limit of this side that the peer went over, with the number it was set to. The
/// two are joined in one module, so neither can be that of another limit.
/// What the peer sent need not have broken any rule of HTTP.
///
/// `Display` has the setting and the number. [`message`](Self::message) has neither,
/// and can go to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct OverLimit {
    limit: LimitKind,
    max: u64,
}

impl OverLimit {
    /// What there was too much of.
    #[must_use]
    pub const fn limit(self) -> LimitKind {
        self.limit
    }

    /// The most there may be, in bytes or in items.
    #[must_use]
    pub const fn max(self) -> u64 {
        self.max
    }

    /// The status to refuse a request with: `414` for its line, `413` for its body,
    /// `431` for fields in a head or in trailers, and `400` for the framing of chunks.
    #[must_use]
    pub const fn status(self) -> crate::FinalStatus {
        match self.limit {
            LimitKind::StartLine => crate::FinalStatus::URI_TOO_LONG,
            LimitKind::Body => crate::FinalStatus::CONTENT_TOO_LARGE,
            LimitKind::HeadBytes
            | LimitKind::HeaderBytes
            | LimitKind::Headers
            | LimitKind::FieldLine
            | LimitKind::TrailerBytes
            | LimitKind::TrailerFields
            | LimitKind::HeaderListSize => crate::FinalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE,
            // The last three are of responses, which nobody answers.
            LimitKind::ChunkLine
            | LimitKind::ChunkExtensionBytes
            | LimitKind::InterimBytes
            | LimitKind::Interim
            | LimitKind::InterimListSize => crate::FinalStatus::BAD_REQUEST,
        }
    }

    /// Static text safe for a refusal body.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self.limit {
            LimitKind::HeadBytes => "message head exceeds the configured byte limit",
            LimitKind::StartLine => "start line exceeds the configured limit",
            LimitKind::HeaderBytes => "header section exceeds the configured byte limit",
            LimitKind::Headers => "more header fields than the configured limit",
            LimitKind::FieldLine => "a field line exceeds the configured limit",
            LimitKind::TrailerBytes => "trailer section exceeds the configured byte limit",
            LimitKind::TrailerFields => "more trailer fields than the configured limit",
            LimitKind::ChunkLine => "chunk-size line exceeds the configured limit",
            LimitKind::ChunkExtensionBytes => "chunk extensions exceed the limit for the message",
            LimitKind::InterimBytes => "interim heads together exceed the configured byte limit",
            LimitKind::Interim => "more interim responses than the configured limit",
            LimitKind::Body => "body exceeds the configured limit",
            LimitKind::HeaderListSize => "field section exceeds the configured limit",
            LimitKind::InterimListSize => {
                "field sections of interim responses together exceed the configured limit"
            }
        }
    }

    /// Over the list size of an HTTP/2 connection with one section.
    pub(crate) const fn header_list(max: u32) -> Self {
        Self {
            limit: LimitKind::HeaderListSize,
            max: max as u64,
        }
    }

    /// Over the same size with the sections of several informational responses.
    pub(crate) const fn interim_lists(max: u32) -> Self {
        Self {
            limit: LimitKind::InterimListSize,
            max: max as u64,
        }
    }

    /// Over the number of informational responses.
    pub(crate) const fn interim(max: u16) -> Self {
        Self {
            limit: LimitKind::Interim,
            max: max as u64,
        }
    }
}

impl std::fmt::Display for OverLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}, {})",
            self.message(),
            self.limit.setting(),
            self.max
        )
    }
}

impl std::error::Error for OverLimit {}

/// The errors for more than each of the budgets, with the number that it is in effect.
macro_rules! over {
    ($($name:ident: $limit:ident, $max:ident;)*) => {
        impl Limits {
            $(pub(crate) const fn $name(&self) -> PeerError {
                PeerError::OverLimit(OverLimit {
                    limit: LimitKind::$limit,
                    max: self.$max() as u64,
                })
            })*
        }
    };
}
over! {
    over_head: HeadBytes, max_head_bytes;
    over_start_line: StartLine, max_start_line;
    over_header_bytes: HeaderBytes, max_header_bytes;
    over_headers: Headers, max_headers;
    over_field_line: FieldLine, max_field_line;
    over_trailer_bytes: TrailerBytes, max_trailer_bytes;
    over_trailer_fields: TrailerFields, max_trailer_fields;
    over_chunk_line: ChunkLine, max_chunk_line;
    over_chunk_extensions: ChunkExtensionBytes, max_chunk_extension_bytes;
}
#[cfg(feature = "client")]
over! {
    over_interim_bytes: InterimBytes, max_interim_bytes;
    over_interim: Interim, max_interim;
}

/// A setting of [`Limits`] or of [`h2::conn::Config`](crate::h2::conn::Config), after
/// which `Display` names it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Setting {
    HeadBytes,
    StartLine,
    HeaderBytes,
    Headers,
    FieldLine,
    TrailerBytes,
    TrailerFields,
    ChunkLine,
    ChunkExtensionBytes,
    InterimBytes,
    Interim,
    Body,
    PipelineDepth,
    ConcurrentStreams,
    StreamWindow,
    ConnectionWindow,
    FrameSize,
    HeaderTableSize,
    EncoderTableSize,
    HeaderListSize,
    HeaderBlock,
    UnreadAnswers,
    Output,
}
impl std::fmt::Display for Setting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::HeadBytes => "max_head_bytes",
            Self::StartLine => "max_start_line",
            Self::HeaderBytes => "max_header_bytes",
            Self::Headers => "max_headers",
            Self::FieldLine => "max_field_line",
            Self::TrailerBytes => "max_trailer_bytes",
            Self::TrailerFields => "max_trailer_fields",
            Self::ChunkLine => "max_chunk_line",
            Self::ChunkExtensionBytes => "max_chunk_extension_bytes",
            Self::InterimBytes => "max_interim_bytes",
            Self::Interim => "max_interim",
            Self::Body => "max_body",
            Self::PipelineDepth => "pipeline_depth",
            Self::ConcurrentStreams => "max_concurrent_streams",
            Self::StreamWindow => "stream_window",
            Self::ConnectionWindow => "connection_window",
            Self::FrameSize => "max_frame_size",
            Self::HeaderTableSize => "header_table_size",
            Self::EncoderTableSize => "encoder_table_size",
            Self::HeaderListSize => "max_header_list_size",
            Self::HeaderBlock => "max_header_block",
            Self::UnreadAnswers => "max_unread_answers",
            Self::Output => "max_output",
        })
    }
}

/// A setting outside its [range](Setting::bounds). Only a checked builder of
/// [`Limits`] or [`h2::conn::Config`](crate::h2::conn::Config) makes one.
///
/// ```compile_fail,E0639
/// use straumr_http_core::{InvalidLimit, Setting};
/// let _ = InvalidLimit { setting: Setting::Headers, supplied: 0, min: 1, max: 2 };
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLimit {
    pub setting: Setting,
    pub supplied: u64,
    pub min: u64,
    pub max: u64,
}

impl std::fmt::Display for InvalidLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} must be in {}..={}, got {}",
            self.setting, self.min, self.max, self.supplied
        )
    }
}

impl std::error::Error for InvalidLimit {}

/// The most requests a client may have outstanding at once.
pub(crate) const MAX_PIPELINE_DEPTH: u8 = 32;

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

impl Limits {
    /// How large an HTTP/2 field list has to be allowed to be so that it is
    /// these limits that bind, for a head and for trailers, whatever fields there
    /// are, and with as many separate cookies beside them as there may be fields.
    ///
    /// Three things can still make a list too large whose rendering in HTTP/1.1 is
    /// within the limits: more cookies than that, and two values that the
    /// rendering leaves out. Those are a long `:protocol`, and a `host` beside
    /// `:authority` that is longer than a field line may be.
    pub(crate) const fn field_list_size(&self) -> u32 {
        /// A list counts 32 bytes for a field beside its name and value. A line has
        /// four, for its colon, space and end.
        const PER_LINE: usize = 28;
        /// All cookies are one line in HTTP/1.1, where each has two bytes for
        /// what separates it from the next. In a list each has its name and 32 bytes.
        const PER_COOKIE: usize = 36;
        /// The five pseudo-fields cost 198 bytes beside their values. The scheme
        /// takes up to five, `CONNECT` is four longer than the `GET` it is written as,
        /// and a `host` beside the authority costs 28 more than its line. That
        /// leaves 21 for the name of a protocol.
        const PSEUDO: usize = 256;
        /// An empty value behind a name of one byte.
        const SHORTEST_LINE: usize = 5;

        let section = lower(self.header_bytes, self.max_head_bytes());
        let line = lower(self.field_line, section);
        // The worst that fits into the bytes. A cookie costs more than another field and
        // takes less of them, so there are as many of those as there can be.
        let cookies = lower(self.headers, line / 2);
        let others = lower(self.headers, (section - 2 * cookies) / SHORTEST_LINE);
        // A host beside the authority is there twice, and written once.
        let head = self.max_head_bytes() + PER_COOKIE * cookies + PER_LINE * others + line + PSEUDO;
        // Cookies are not joined in trailers.
        let trailers = self.max_trailer_bytes()
            + PER_LINE
                * lower(
                    self.max_trailer_fields(),
                    self.max_trailer_bytes() / SHORTEST_LINE,
                );
        let size = if head > trailers { head } else { trailers };
        // The caps on each keep this far below the most there is.
        if size > u32::MAX as usize {
            u32::MAX
        } else {
            #[allow(clippy::cast_possible_truncation)] // Just checked.
            {
                size as u32
            }
        }
    }

    /// The default budgets. Until they are set, trailer bytes, chunk extensions
    /// and interim heads get no more than the header section may have, trailer
    /// fields no more than there may be header fields, and a chunk line no more
    /// than the start line. So a lower budget for heads lowers these as well. A
    /// higher one leaves them at their defaults.
    ///
    /// ```
    /// let limits = straumr_http_core::Limits::new();
    /// assert_eq!(limits.max_start_line(), 8 * 1024);
    /// assert_eq!(limits.max_header_bytes(), 16 * 1024);
    /// assert_eq!(limits.max_field_line(), 8 * 1024);
    /// assert_eq!(limits.max_headers(), 100);
    /// assert_eq!(limits.max_interim(), 16);
    /// assert_eq!(limits.max_body().0, 1024 * 1024);
    /// assert_eq!(limits.pipeline_depth(), 1);
    /// assert_eq!(limits.max_trailer_bytes(), 16 * 1024);
    /// assert_eq!(limits.max_trailer_fields(), 100);
    /// assert_eq!(limits.max_chunk_line(), 8 * 1024);
    /// assert_eq!(limits.max_chunk_extension_bytes(), 16 * 1024);
    /// assert_eq!(limits.max_interim_bytes(), 16 * 1024);
    /// ```
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new(), straumr_http_core::Limits::default());
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head_bytes: None,
            start_line: START_LINE,
            header_bytes: HEADER_BYTES,
            headers: HEADERS,
            field_line: FIELD_LINE,
            trailer_bytes: None,
            trailer_fields: None,
            chunk_line: None,
            chunk_extension_bytes: None,
            interim_bytes: None,
            interim: 16,
            pipeline_depth: 1,
            body: BodyLimit(1024 * 1024),
        }
    }

    /// Every limit in bytes or fields at the most that can be set, and none
    /// on the body. This is for a head that somebody else has read and held to
    /// limits of their own.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Setting};
    ///
    /// let limits = Limits::ceilings();
    /// assert_eq!(limits.max_header_bytes() as u64, Setting::HeaderBytes.bounds().1);
    /// assert_eq!(limits.max_trailer_bytes() as u64, Setting::TrailerBytes.bounds().1);
    /// assert_eq!(limits.max_head_bytes() as u64, Setting::HeadBytes.bounds().1);
    /// ```
    #[must_use]
    pub const fn ceilings() -> Self {
        Self {
            head_bytes: None,
            start_line: HARD_CAP,
            header_bytes: HARD_CAP,
            headers: MAX_FIELDS,
            field_line: HARD_CAP,
            trailer_bytes: Some(HARD_CAP),
            trailer_fields: Some(MAX_FIELDS),
            chunk_line: Some(HARD_CAP),
            chunk_extension_bytes: Some(HARD_CAP),
            interim_bytes: Some(HARD_CAP),
            body: BodyLimit(u64::MAX),
            ..Self::new()
        }
    }

    /// One budget for a head as a whole, however it is divided among its lines,
    /// and once more for all interim heads together. The number of fields has only
    /// its ceiling. The rest is as in [`new`](Self::new): the body has its default
    /// budgets, or less where `bytes` is less than those.
    ///
    /// # Errors
    ///
    /// [`InvalidLimit`] below 16 bytes, which the shortest status line takes with
    /// the empty line behind it, and above 16 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::Limits;
    ///
    /// let limits = Limits::for_head(1 << 20)?;
    /// assert_eq!(limits.max_head_bytes(), 1 << 20);
    /// assert_eq!(limits.max_interim_bytes(), 1 << 20);
    /// assert_eq!(limits.max_trailer_bytes(), 16 * 1024);
    /// assert!(Limits::for_head(15).is_err());
    /// # Ok::<(), straumr_http_core::InvalidLimit>(())
    /// ```
    pub const fn for_head(bytes: usize) -> Result<Self, InvalidLimit> {
        macro_rules! set {
            ($limits:expr, $setter:ident) => {
                match $limits.$setter(bytes) {
                    Ok(limits) => limits,
                    Err(error) => return Err(error),
                }
            };
        }
        let limits = set!(Self::new(), try_with_max_head_bytes);
        // A field comes behind a start line, so these two never decide about a
        // head. They keep trailers and the size of a list in HTTP/2 in proportion.
        let limits = set!(limits, try_with_max_header_bytes);
        let limits = set!(limits, try_with_max_field_line);
        let mut limits = set!(limits, try_with_max_interim_bytes);
        // With the same budget as the whole head this one would decide.
        limits.start_line = HARD_CAP;
        limits.headers = MAX_FIELDS;
        Ok(limits)
    }

    /// The ceilings, for a head of which no more than `left` bytes may still come.
    /// That is no setting, so it can be any number.
    pub(crate) const fn head_left(left: usize) -> Self {
        let mut limits = Self::ceilings();
        limits.head_bytes = Some(left);
        limits
    }

    /// Also limit an entire head, of a request or a response, including the empty
    /// lines before a request and the final CRLF. The separate line and section
    /// limits still apply.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_head_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::HeadBytes, bytes as u64) {
            Ok(()) => {
                self.head_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective combined budget. By default the two separate budgets add.
    #[must_use]
    pub const fn max_head_bytes(&self) -> usize {
        let sum = self.start_line + self.header_bytes;
        match self.head_bytes {
            Some(n) if n < sum => n,
            _ => sum,
        }
    }

    /// Sets the longest accepted request or status line in bytes including
    /// the CRLF. Empty lines before a request count as part of its line.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_start_line(1);
    /// assert!(l.is_err());
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_start_line(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::StartLine, bytes as u64) {
            Ok(()) => {
                self.start_line = bytes;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the largest accepted header section (every field line plus the
    /// blank line that ends it), in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_header_bytes(4096).unwrap();
    /// assert_eq!(l.max_header_bytes(), 4096);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_header_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::HeaderBytes, bytes as u64) {
            Ok(()) => {
                self.header_bytes = bytes;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the most header fields accepted in one message.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_headers(8).unwrap();
    /// assert_eq!(l.max_headers(), 8);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_headers(mut self, count: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::Headers, count as u64) {
            Ok(()) => {
                self.headers = count;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the longest accepted single field line (name, colon, value, and
    /// CRLF), in headers and trailers alike. A line
    /// over it is [`LimitKind::FieldLine`] (431), without waiting for the rest of the line. The section also
    /// has its own [header](Self::max_header_bytes) or
    /// [trailer](Self::max_trailer_bytes) budget.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_field_line(1024).unwrap();
    /// assert_eq!(l.max_field_line(), 1024);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_field_line(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::FieldLine, bytes as u64) {
            Ok(()) => {
                self.field_line = bytes;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the largest accepted trailer section, in bytes (every trailer
    /// field line plus the blank line that ends it).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_trailer_bytes(512).unwrap();
    /// assert_eq!(l.max_trailer_bytes(), 512);
    /// assert_eq!(straumr_http_core::Limits::new().max_trailer_bytes(), 16 * 1024);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_trailer_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::TrailerBytes, bytes as u64) {
            Ok(()) => {
                self.trailer_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the most trailer fields accepted in one message.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_trailer_fields(4).unwrap();
    /// assert_eq!(l.max_trailer_fields(), 4);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_trailer_fields(mut self, count: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::TrailerFields, count as u64) {
            Ok(()) => {
                self.trailer_fields = Some(count);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the byte budget for one chunk-size line, including the CRLF.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_chunk_line(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::ChunkLine, bytes as u64) {
            Ok(()) => {
                self.chunk_line = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective byte budget. Until it is set, 8 KiB and no more than
    /// [`max_start_line`](Self::max_start_line).
    #[must_use]
    pub const fn max_chunk_line(&self) -> usize {
        match self.chunk_line {
            Some(bytes) => bytes,
            None => lower(self.start_line, CHUNK_LINE),
        }
    }

    /// Sets the byte budget for all chunk extensions in one message.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_chunk_extension_bytes(
        mut self,
        bytes: usize,
    ) -> Result<Self, InvalidLimit> {
        match validate(Setting::ChunkExtensionBytes, bytes as u64) {
            Ok(()) => {
                self.chunk_extension_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective byte budget. Until it is set, 16 KiB and no more than
    /// [`max_header_bytes`](Self::max_header_bytes).
    #[must_use]
    pub const fn max_chunk_extension_bytes(&self) -> usize {
        match self.chunk_extension_bytes {
            Some(bytes) => bytes,
            None => lower(self.header_bytes, CHUNK_EXTENSION_BYTES),
        }
    }

    /// Sets the byte budget for all interim response heads for one request, including status lines and CRLFs.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_interim_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(Setting::InterimBytes, bytes as u64) {
            Ok(()) => {
                self.interim_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective byte budget. Until it is set, 16 KiB and no more than
    /// [`max_header_bytes`](Self::max_header_bytes).
    #[must_use]
    pub const fn max_interim_bytes(&self) -> usize {
        match self.interim_bytes {
            Some(bytes) => bytes,
            None => lower(self.header_bytes, INTERIM_BYTES),
        }
    }

    /// Sets the most interim (1xx) responses a client accepts before the
    /// final response to one request; one more is
    /// [`LimitKind::Interim`]. The
    /// interim heads together also count against
    /// [`max_interim_bytes`](Self::max_interim_bytes).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().with_max_interim(2);
    /// assert_eq!(l.max_interim(), 2);
    /// ```
    #[must_use]
    pub const fn with_max_interim(mut self, count: u16) -> Self {
        self.interim = count;
        self
    }

    /// Sets the largest accepted body, in bytes after chunked decoding.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().with_max_body(straumr_http_core::BodyLimit(0));
    /// assert_eq!(l.max_body().0, 0);
    /// ```
    #[must_use]
    pub const fn with_max_body(mut self, bytes: BodyLimit) -> Self {
        self.body = bytes;
        self
    }

    /// The longest accepted request or status line, CRLF included, and in a
    /// request the empty lines before it.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_start_line(), 8192);
    /// ```
    #[must_use]
    pub const fn max_start_line(&self) -> usize {
        self.start_line
    }

    /// The largest accepted header section, in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_header_bytes(), 16384);
    /// ```
    #[must_use]
    pub const fn max_header_bytes(&self) -> usize {
        self.header_bytes
    }

    /// The most header fields accepted in one message.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_headers(), 100);
    /// ```
    #[must_use]
    pub const fn max_headers(&self) -> usize {
        self.headers
    }

    /// The longest accepted single field line, CRLF included.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_field_line(), 8192);
    /// ```
    #[must_use]
    pub const fn max_field_line(&self) -> usize {
        self.field_line
    }

    /// The largest accepted trailer section, in bytes. Until it is set, 16 KiB and no
    /// more than [`max_header_bytes`](Self::max_header_bytes).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_header_bytes(4096).unwrap();
    /// assert_eq!(l.max_trailer_bytes(), 4096);
    /// ```
    #[must_use]
    pub const fn max_trailer_bytes(&self) -> usize {
        match self.trailer_bytes {
            Some(n) => n,
            None => lower(self.header_bytes, TRAILER_BYTES),
        }
    }

    /// The most trailer fields accepted in one message. Until it is set, 100 and no
    /// more than [`max_headers`](Self::max_headers).
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_trailer_fields(), 100);
    /// ```
    #[must_use]
    pub const fn max_trailer_fields(&self) -> usize {
        match self.trailer_fields {
            Some(n) => n,
            None => lower(self.headers, TRAILER_FIELDS),
        }
    }

    /// The most interim responses a client accepts per request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_interim(), 16);
    /// ```
    #[must_use]
    pub const fn max_interim(&self) -> u16 {
        self.interim
    }

    /// Sets how many requests a client may have outstanding at once
    /// (pipelining, RFC 9112 section 9.3.2). A depth of one (the
    /// default) means one request at a time. Only idempotent requests with
    /// full bodies are pipelined (see `ClientConn::can_send`, with the
    /// `client` feature).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_pipeline_depth(8).unwrap();
    /// assert_eq!(l.pipeline_depth(), 8);
    /// assert!(straumr_http_core::Limits::new().try_with_pipeline_depth(0).is_err());
    /// assert!(straumr_http_core::Limits::new().try_with_pipeline_depth(200).is_err());
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_pipeline_depth(mut self, depth: u8) -> Result<Self, InvalidLimit> {
        match validate(Setting::PipelineDepth, depth as u64) {
            Ok(()) => {
                self.pipeline_depth = depth;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// How many requests a client may have outstanding at once.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().pipeline_depth(), 1);
    /// ```
    #[must_use]
    pub const fn pipeline_depth(&self) -> u8 {
        self.pipeline_depth
    }

    /// The largest accepted body, in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_body().0, 1 << 20);
    /// ```
    #[must_use]
    pub const fn max_body(&self) -> BodyLimit {
        self.body
    }

    /// The input buffer's hard capacity, `head + max(head,
    /// max_trailer_bytes, max_chunk_line) + 16 KiB` where `head` is
    /// [`max_head_bytes`](Self::max_head_bytes) (64 KiB with the defaults), so a driver can plan
    /// memory per connection.
    ///
    /// The current message's head stays pinned while its body streams, and
    /// the decoder may need one whole chunk-size line or trailer section on
    /// top of it, so this always fits whatever the parser is waiting to
    /// complete, with space left to read into. In addition to this buffer,
    /// parsing uses up to `max_headers` field records of 16 bytes each and
    /// up to `max_trailer_fields` records when trailers are reported.
    /// Clients with pipelining enabled reserve a ring of `pipeline_depth`
    /// request plans. Upgrade requests also retain the offered protocols.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::Limits;
    ///
    /// assert_eq!(Limits::new().buffer_capacity(), 64 * 1024);
    /// let small = Limits::new().try_with_max_start_line(1024).unwrap().try_with_max_header_bytes(4096).unwrap();
    /// assert_eq!(small.buffer_capacity(), 2 * (1024 + 4096) + 16 * 1024);
    /// ```
    #[must_use]
    pub const fn buffer_capacity(&self) -> usize {
        let head = self.max_head_bytes();
        let trailers = self.max_trailer_bytes();
        let tail = if trailers > head { trailers } else { head };
        let chunk_line = self.max_chunk_line();
        let tail = if chunk_line > tail { chunk_line } else { tail };
        head + tail + BODY_WINDOW
    }
}

impl Setting {
    /// Inclusive minimum and maximum accepted by the corresponding builder,
    /// in bytes for lengths and in items for counts.
    #[must_use]
    pub const fn bounds(self) -> (u64, u64) {
        const CAP: u64 = HARD_CAP as u64;
        const FIELDS: u64 = MAX_FIELDS as u64;
        const INITIAL_WINDOW: u64 = frame::INITIAL_WINDOW_SIZE as u64;
        const WINDOW: u64 = frame::MAX_WINDOW as u64;
        const TABLE: u64 = hpack::MAX_TABLE_SIZE as u64;
        const ANY: u64 = u32::MAX as u64;
        match self {
            // `HTTP/1.1 200` and two line ends.
            Self::HeadBytes => (16, 2 * CAP),
            Self::StartLine => (16, CAP),
            Self::HeaderBytes | Self::TrailerBytes => (2, CAP),
            Self::Headers | Self::TrailerFields => (0, FIELDS),
            Self::FieldLine => (4, CAP),
            Self::ChunkLine => (3, CAP),
            Self::ChunkExtensionBytes | Self::InterimBytes => (0, CAP),
            Self::Interim => (0, u16::MAX as u64),
            Self::Body => (0, u64::MAX),
            Self::PipelineDepth => (1, MAX_PIPELINE_DEPTH as u64),
            // With none of these, no message could ever come, or the
            // acknowledgment of the first SETTINGS would end the connection.
            Self::ConcurrentStreams | Self::HeaderBlock | Self::UnreadAnswers => (1, ANY),
            Self::StreamWindow | Self::ConnectionWindow => (INITIAL_WINDOW, WINDOW),
            Self::FrameSize => (
                frame::DEFAULT_MAX_FRAME_SIZE as u64,
                frame::MAX_FRAME_SIZE_LIMIT as u64,
            ),
            Self::HeaderTableSize | Self::EncoderTableSize => (0, TABLE),
            // The least a response can have, which is `:status` alone.
            Self::HeaderListSize => (42, CAP),
            // A frame with one byte.
            Self::Output => (10, ANY),
        }
    }
}

pub(crate) const fn validate(setting: Setting, supplied: u64) -> Result<(), InvalidLimit> {
    let (min, max) = setting.bounds();
    if supplied < min || supplied > max {
        Err(InvalidLimit {
            setting,
            supplied,
            min,
            max,
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_list_has_room_for_whatever_the_limits_allow() {
        let limits = Limits::new();
        // As many cookies as fields, and as many others.
        let head = 24 * 1024 + 100 * (36 + 28);
        assert_eq!(limits.field_list_size(), head + 8 * 1024 + 256);
        let trailers = limits.try_with_max_trailer_bytes(1 << 20).unwrap();
        assert_eq!(trailers.field_list_size(), (1 << 20) + 100 * 28);
        // Many fields of nothing are no reason for a large list.
        let few = limits
            .try_with_max_headers(MAX_FIELDS)
            .and_then(|l| l.try_with_max_header_bytes(400))
            .and_then(|l| l.try_with_max_head_bytes(400))
            .unwrap();
        assert_eq!(few.field_list_size(), 400 + 200 * 36 + 400 + 256);
        // Only one line may be all cookies. The rest is for other fields.
        let short = few.try_with_max_field_line(100).unwrap();
        let worst = 50 * 36 + 60 * 28;
        assert_eq!(short.field_list_size(), 400 + worst + 100 + 256);
        let most = limits
            .try_with_max_start_line(HARD_CAP)
            .and_then(|l| l.try_with_max_header_bytes(HARD_CAP))
            .and_then(|l| l.try_with_max_field_line(HARD_CAP))
            .and_then(|l| l.try_with_max_headers(MAX_FIELDS))
            .unwrap();
        assert_eq!(most.field_list_size(), Limits::ceilings().field_list_size());
        let size = most.field_list_size() as usize;
        assert_eq!(size, 3 * HARD_CAP + MAX_FIELDS * (36 + 28) + 256);
    }

    #[test]
    fn checked_builders_preserve_values_and_refuse_outside_the_range() {
        type Builder = fn(Limits, usize) -> Result<Limits, InvalidLimit>;
        type Getter = fn(&Limits) -> usize;
        let cases: [(Builder, Getter, Setting); 10] = [
            (
                Limits::try_with_max_start_line,
                Limits::max_start_line,
                Setting::StartLine,
            ),
            (
                Limits::try_with_max_header_bytes,
                Limits::max_header_bytes,
                Setting::HeaderBytes,
            ),
            (
                Limits::try_with_max_headers,
                Limits::max_headers,
                Setting::Headers,
            ),
            (
                Limits::try_with_max_field_line,
                Limits::max_field_line,
                Setting::FieldLine,
            ),
            (
                Limits::try_with_max_trailer_bytes,
                Limits::max_trailer_bytes,
                Setting::TrailerBytes,
            ),
            (
                Limits::try_with_max_trailer_fields,
                Limits::max_trailer_fields,
                Setting::TrailerFields,
            ),
            (
                Limits::try_with_max_head_bytes,
                Limits::max_head_bytes,
                Setting::HeadBytes,
            ),
            (
                Limits::try_with_max_chunk_line,
                Limits::max_chunk_line,
                Setting::ChunkLine,
            ),
            (
                Limits::try_with_max_chunk_extension_bytes,
                Limits::max_chunk_extension_bytes,
                Setting::ChunkExtensionBytes,
            ),
            (
                Limits::try_with_max_interim_bytes,
                Limits::max_interim_bytes,
                Setting::InterimBytes,
            ),
        ];
        // The effective head budget is also capped by the separate budgets.
        let base = Limits::new()
            .try_with_max_start_line(HARD_CAP)
            .unwrap()
            .try_with_max_header_bytes(HARD_CAP)
            .unwrap();
        for (build, get, setting) in cases {
            let bounds = setting.bounds();
            let [min, max] = [bounds.0, bounds.1].map(|n| usize::try_from(n).unwrap());
            assert_eq!(get(&build(base, min).unwrap()), min);
            assert_eq!(get(&build(base, max).unwrap()), max);
            for supplied in min.checked_sub(1).into_iter().chain([max + 1]) {
                assert_eq!(
                    build(base, supplied),
                    Err(InvalidLimit {
                        setting,
                        supplied: supplied as u64,
                        min: bounds.0,
                        max: bounds.1
                    })
                );
            }
        }
        for depth in [0, MAX_PIPELINE_DEPTH + 1] {
            assert!(base.try_with_pipeline_depth(depth).is_err());
        }
        assert_eq!(
            base.try_with_pipeline_depth(MAX_PIPELINE_DEPTH)
                .unwrap()
                .pipeline_depth(),
            MAX_PIPELINE_DEPTH
        );
    }

    #[test]
    fn explicit_body_and_interim_budgets_survive_head_limit_changes() {
        let limits = Limits::new()
            .try_with_max_chunk_line(64 * 1024)
            .unwrap()
            .try_with_max_chunk_extension_bytes(0)
            .unwrap()
            .try_with_max_interim_bytes(32)
            .unwrap()
            .try_with_max_start_line(1024)
            .unwrap()
            .try_with_max_header_bytes(4096)
            .unwrap();
        assert_eq!(limits.max_chunk_line(), 64 * 1024);
        assert_eq!(limits.max_chunk_extension_bytes(), 0);
        assert_eq!(limits.max_interim_bytes(), 32);
        assert_eq!(limits.buffer_capacity(), 5120 + 64 * 1024 + 16 * 1024);
    }

    /// Less for a head is less for the rest. More for it is not more for the rest.
    #[test]
    fn the_other_budgets_go_down_with_the_head_and_not_up() {
        let rest = |l: &Limits| {
            [
                l.max_trailer_bytes(),
                l.max_trailer_fields(),
                l.max_chunk_line(),
                l.max_chunk_extension_bytes(),
                l.max_interim_bytes(),
            ]
        };
        let head = |line, bytes, fields| {
            Limits::new()
                .try_with_max_start_line(line)
                .and_then(|l| l.try_with_max_header_bytes(bytes))
                .and_then(|l| l.try_with_max_headers(fields))
                .unwrap()
        };
        let usual = rest(&Limits::new());
        assert_eq!(usual, [16_384, 100, 8192, 16_384, 16_384]);
        assert_eq!(rest(&head(HARD_CAP, HARD_CAP, MAX_FIELDS)), usual);
        assert_eq!(rest(&head(64, 400, 4)), [400, 4, 64, 400, 400]);
    }

    #[test]
    fn one_budget_for_a_head_leaves_the_body_alone() {
        for bytes in [16, 1024, 1 << 20, HARD_CAP] {
            let limits = Limits::for_head(bytes).unwrap();
            assert_eq!(limits.max_head_bytes(), bytes);
            assert_eq!(limits.max_interim_bytes(), bytes);
            assert_eq!(limits.max_chunk_line(), 8192);
            assert_eq!(limits.max_trailer_bytes(), bytes.min(16_384));
            assert_eq!(limits.max_trailer_fields(), 100);
            assert_eq!(limits.max_chunk_extension_bytes(), bytes.min(16_384));
            assert_eq!(limits.max_body(), Limits::new().max_body());
            assert!(limits.max_headers() >= bytes / 4 || bytes / 4 > MAX_FIELDS);
        }
        // The rest of a small head is not made up for by the ceilings.
        let list = Limits::for_head(1024).unwrap().field_list_size();
        assert_eq!(list, 2 * 1024 + 512 * 36 + 256);
        let refused = |bytes| Limits::for_head(bytes).unwrap_err().setting;
        assert_eq!(refused(15), Setting::HeadBytes);
        assert_eq!(refused(HARD_CAP + 1), Setting::HeaderBytes);
    }

    #[test]
    fn what_was_too_much_has_its_setting_and_its_number() {
        let limits = Limits::new()
            .try_with_max_trailer_bytes(9)
            .and_then(|l| l.try_with_max_trailer_fields(3))
            .unwrap();
        for (error, limit, max, text) in [
            (
                limits.over_trailer_bytes(),
                LimitKind::TrailerBytes,
                9,
                "trailer section exceeds the configured byte limit (max_trailer_bytes, 9)",
            ),
            (
                limits.over_trailer_fields(),
                LimitKind::TrailerFields,
                3,
                "more trailer fields than the configured limit (max_trailer_fields, 3)",
            ),
            (
                limits.over_head(),
                LimitKind::HeadBytes,
                24 * 1024,
                "message head exceeds the configured byte limit (max_head_bytes, 24576)",
            ),
        ] {
            let PeerError::OverLimit(over) = error else {
                panic!("{error:?}")
            };
            assert_eq!((over.limit(), over.max()), (limit, max));
            assert_eq!(error.to_string(), text);
            assert!(!error.message().contains(char::is_numeric));
        }
    }

    #[test]
    fn test_buffer_capacity_covers_a_larger_trailer_section() {
        let base = Limits::new();
        assert_eq!(base.buffer_capacity(), 64 * 1024);
        let big = base.try_with_max_trailer_bytes(100 * 1024).unwrap();
        assert_eq!(big.buffer_capacity(), 24 * 1024 + 100 * 1024 + 16 * 1024);
        let small = base.try_with_max_trailer_bytes(10).unwrap();
        assert_eq!(small.buffer_capacity(), 64 * 1024);
        let maximum = base
            .try_with_max_start_line(HARD_CAP)
            .unwrap()
            .try_with_max_header_bytes(HARD_CAP)
            .unwrap()
            .try_with_max_trailer_bytes(HARD_CAP)
            .unwrap();
        assert!(maximum.buffer_capacity() <= u32::MAX as usize);
    }
}
