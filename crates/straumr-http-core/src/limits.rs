//! Budgets that bound what a peer can make a connection buffer or accept.
use crate::{
    PeerError,
    h2::{frame, hpack},
    tuning::{
        self, BODY_WINDOW, CHUNK_EXTENSION_BYTES, CHUNK_LINE, HARD_CAP, INTERIM_BYTES, MAX_FIELDS,
        MAX_PIPELINE_DEPTH, PROTOCOL_ROOM, TRAILER_BYTES, TRAILER_FIELDS,
    },
};

// Leave room for one additional maximum frame, including its header.
// Representability alone does not guarantee available memory.
const fn buffer_limit(ceiling: u64) -> u64 {
    let available =
        ceiling.saturating_sub(frame::MAX_FRAME_SIZE_LIMIT as u64 + frame::HEADER_LEN as u64);
    if available < u32::MAX as u64 {
        available
    } else {
        u32::MAX as u64
    }
}

#[test]
fn buffer_limits_leave_frame_room() {
    assert_eq!(
        buffer_limit(i32::MAX as u64),
        i32::MAX as u64 - 16_777_215 - 9
    );
    assert_eq!(buffer_limit(i64::MAX as u64), u32::MAX as u64);
}

const fn lower(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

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

// One row per setting, with zero or more peer refusals. The published
// spelling is also the getter that supplies the effective HTTP/1 budget.
macro_rules! settings {
    ($($setting:ident $getter:ident {
        $($(#[$doc:meta])* $kind:ident $status:ident $message:literal $(=> $(#[$cfg:meta])* $over:ident)?;)*
    })*) => {
        /// A setting of [`Limits`] or [`h2::conn::Config`](crate::h2::conn::Config).
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum Setting { $($setting,)* }
        impl std::fmt::Display for Setting {
            fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
                f.write_str(match self { $(Self::$setting => stringify!($getter),)* })
            }
        }
        /// What a peer can send too much of. Several reasons can refer to one setting.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum LimitKind { $($($(#[$doc])* $kind,)*)* }
        impl LimitKind {
            /// The setting that the limit comes from.
            #[must_use]
            pub const fn setting(self)->Setting { match self { $($(Self::$kind => Setting::$setting,)*)* } }
        }
        impl OverLimit {
            /// Status for refusing a request. Interim responses never receive an answer.
            #[must_use]
            pub const fn status(self)->crate::RefusalStatus { match self.limit { $($(LimitKind::$kind => crate::RefusalStatus::$status,)*)* } }
            /// Static text safe for a refusal body.
            #[must_use]
            pub const fn message(self)->&'static str { match self.limit { $($(LimitKind::$kind => $message,)*)* } }
        }
        impl Limits {
            $($($(
                $(#[$cfg])*
                pub(crate) const fn $over(&self)->PeerError {
                    PeerError::OverLimit(OverLimit{limit:LimitKind::$kind,max:self.$getter() as u64})
                }
            )?)*)*
        }
    };
}
settings! {
    HeadPreset for_head {}
    HeadBytes max_head_bytes {
        /// A whole head: its start line, its fields, and the empty lines before a request.
        HeadBytes REQUEST_HEADER_FIELDS_TOO_LARGE "message head exceeds the configured byte limit" => over_head;
    }
    StartLine max_start_line {
        /// A request or status line.
        StartLine URI_TOO_LONG "start line exceeds the configured limit" => over_start_line;
    }
    HeaderBytes max_header_bytes {
        /// The field lines of a head and the line that ends them.
        HeaderBytes REQUEST_HEADER_FIELDS_TOO_LARGE "header section exceeds the configured byte limit" => over_header_bytes;
    }
    Headers max_headers {
        /// The fields of a head.
        Headers REQUEST_HEADER_FIELDS_TOO_LARGE "more header fields than the configured limit" => over_headers;
    }
    FieldLine max_field_line {
        /// One field line, in a head or in trailers.
        FieldLine REQUEST_HEADER_FIELDS_TOO_LARGE "a field line exceeds the configured limit" => over_field_line;
    }
    TrailerBytes max_trailer_bytes {
        /// The trailer section.
        TrailerBytes REQUEST_HEADER_FIELDS_TOO_LARGE "trailer section exceeds the configured byte limit" => over_trailer_bytes;
    }
    TrailerFields max_trailer_fields {
        /// The trailer fields.
        TrailerFields REQUEST_HEADER_FIELDS_TOO_LARGE "more trailer fields than the configured limit" => over_trailer_fields;
    }
    ChunkDigits max_chunk_digits {
        /// Hex digits in a chunk size, including leading zeros.
        ChunkDigits BAD_REQUEST "invalid chunk size";
    }
    EmptyCodings max_empty_codings {
        /// Empty transfer-coding elements across one response.
        EmptyCodings BAD_REQUEST "Transfer-Encoding is malformed or does not end in a single chunked";
    }
    ChunkLine max_chunk_line {
        /// One chunk-size line.
        ChunkLine BAD_REQUEST "chunk-size line exceeds the configured limit" => over_chunk_line;
    }
    ChunkExtensionBytes max_chunk_extension_bytes {
        /// The chunk extensions of one message together. Each line is short, but
        /// without a total a peer could make a small body cost an unbounded amount of
        /// input (the CVE-2024-22019 pattern).
        ChunkExtensionBytes BAD_REQUEST "chunk extensions exceed the limit for the message" => over_chunk_extensions;
    }
    InterimBytes max_interim_bytes {
        /// The interim heads before one response together, in HTTP/1.1.
        InterimBytes BAD_REQUEST "interim heads together exceed the configured byte limit" => #[cfg(feature = "client")] over_interim_bytes;
    }
    Interim max_interim {
        /// The number of interim responses before one response.
        Interim BAD_REQUEST "more interim responses than the configured limit" => #[cfg(feature = "client")] over_interim;
    }
    Body max_body {
        /// The body, after chunked decoding.
        Body CONTENT_TOO_LARGE "body exceeds the configured limit";
    }
    PipelineDepth pipeline_depth {
    }
    ConcurrentStreams max_concurrent_streams {
    }
    StreamWindow stream_window {
    }
    ConnectionWindow connection_window {
    }
    FrameSize max_frame_size {
    }
    HeaderTableSize header_table_size {
    }
    EncoderTableSize encoder_table_size {
    }
    HeaderListSize max_header_list_size {
        /// HTTP/2: one decoded field section.
        HeaderListSize REQUEST_HEADER_FIELDS_TOO_LARGE "field section exceeds the configured limit";
        /// HTTP/2: the sections of the informational responses to one request
        /// together.
        InterimListSize BAD_REQUEST "field sections of interim responses together exceed the configured limit";
    }
    HeaderBlock max_header_block {
    }
    UnreadAnswers max_unread_answers {
    }
    Output max_output {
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
    pub const CHUNK_DIGITS: Self = Self {
        limit: LimitKind::ChunkDigits,
        max: tuning::MAX_CHUNK_DIGITS as u64,
    };
    pub const EMPTY_CODINGS: Self = Self {
        limit: LimitKind::EmptyCodings,
        max: tuning::EMPTY_CODINGS as u64,
    };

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

impl std::error::Error for OverLimit where Self: Send + Sync + 'static {}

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

impl std::error::Error for InvalidLimit where Self: Send + Sync + 'static {}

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
        const PER_LINE: usize = hpack::FIELD_OVERHEAD - crate::wire::FIELD_OVERHEAD;
        /// All cookies are one line in HTTP/1.1, where each has two bytes for
        /// what separates it from the next. In a list each has its name and 32 bytes.
        const JOIN: usize = crate::wire::COOKIE_SEPARATOR.len();
        const PER_COOKIE: usize = hpack::field_size(b"cookie".len(), 0) - JOIN;
        /// The five pseudo-fields cost 198 bytes beside their values. The scheme
        /// takes up to five, `CONNECT` is four longer than the `GET` it is written as,
        /// and a `host` beside the authority costs 28 more than its line. The rest is
        /// for the name of a protocol.
        const PSEUDO: usize = hpack::field_size(b":method".len(), b"CONNECT".len() - b"GET".len())
            + hpack::field_size(b":scheme".len(), b"https".len())
            + hpack::field_size(b":authority".len(), 0)
            + hpack::field_size(b":path".len(), 0)
            + hpack::field_size(b":protocol".len(), PROTOCOL_ROOM)
            + PER_LINE;
        /// An empty value behind a name of one byte.
        const SHORTEST_LINE: usize = crate::wire::FIELD_OVERHEAD + 1;

        let section = lower(self.header_bytes, self.max_head_bytes());
        let line = lower(self.field_line, section);
        // The worst that fits into the bytes. A cookie costs more than another field and
        // takes less of them, so there are as many of those as there can be.
        let cookies = lower(self.headers, line / JOIN);
        let others = lower(self.headers, (section - JOIN * cookies) / SHORTEST_LINE);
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
            start_line: tuning::START_LINE,
            header_bytes: tuning::HEADER_BYTES,
            headers: tuning::HEADERS,
            field_line: tuning::FIELD_LINE,
            trailer_bytes: None,
            trailer_fields: None,
            chunk_line: None,
            chunk_extension_bytes: None,
            interim_bytes: None,
            interim: tuning::INTERIM,
            pipeline_depth: tuning::PIPELINE_DEPTH,
            body: BodyLimit(tuning::BODY),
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
    /// budgets, or less where `bytes` is less than those. The chunk line
    /// inherits the start-line ceiling and keeps its default even for small heads.
    /// [Setting::HeadPreset] gives the intersection of the affected settings.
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
        if let Err(error) = validate(Setting::HeadPreset, bytes as u64) {
            return Err(error);
        }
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
            Self::HeadPreset => {
                let mut range = Self::HeadBytes.bounds();
                let others = [Self::HeaderBytes, Self::FieldLine, Self::InterimBytes];
                let mut i = 0;
                while i < others.len() {
                    let (min, max) = others[i].bounds();
                    if min > range.0 {
                        range.0 = min;
                    }
                    if max < range.1 {
                        range.1 = max;
                    }
                    i += 1;
                }
                range
            }
            Self::HeadBytes => (16, 2 * CAP),
            Self::StartLine => (16, CAP),
            Self::HeaderBytes | Self::TrailerBytes => (2, CAP),
            Self::Headers | Self::TrailerFields => (0, FIELDS),
            Self::FieldLine => (4, CAP),
            Self::ChunkDigits => (OverLimit::CHUNK_DIGITS.max, OverLimit::CHUNK_DIGITS.max),
            Self::EmptyCodings => (OverLimit::EMPTY_CODINGS.max, OverLimit::EMPTY_CODINGS.max),
            Self::ChunkLine => (3, CAP),
            Self::ChunkExtensionBytes | Self::InterimBytes => (0, CAP),
            Self::Interim => (0, u16::MAX as u64),
            Self::Body => (0, u64::MAX),
            Self::PipelineDepth => (1, MAX_PIPELINE_DEPTH as u64),
            // With none of these, no message could ever come, or the
            // acknowledgment of the first SETTINGS would end the connection.
            Self::ConcurrentStreams | Self::UnreadAnswers => (1, ANY),
            Self::HeaderBlock => (1, buffer_limit(isize::MAX as u64)),
            Self::StreamWindow | Self::ConnectionWindow => (INITIAL_WINDOW, WINDOW),
            Self::FrameSize => (
                frame::DEFAULT_MAX_FRAME_SIZE as u64,
                frame::MAX_FRAME_SIZE_LIMIT as u64,
            ),
            Self::HeaderTableSize | Self::EncoderTableSize => (0, TABLE),
            // The least a response can have, which is `:status` alone.
            Self::HeaderListSize => (
                hpack::HeaderField::new(b":status", b"200").size() as u64,
                CAP,
            ),
            // A frame with one byte.
            Self::Output => (
                frame::HEADER_LEN as u64 + 1,
                buffer_limit(isize::MAX as u64),
            ),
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
mod tests;
