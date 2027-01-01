//! Budgets that bound what a peer can make a connection buffer or accept.
use crate::{
    HeaderField, HttpRule,
    tuning::{
        self, BODY_WINDOW, CHUNK_EXTENSION_BYTES, CHUNK_LINE, CONTROL_ROOM, COOKIE_JOIN,
        FIELD_COST, HARD_CAP, INTERIM_BYTES, MAX_FIELDS, TRAILER_BYTES, TRAILER_FIELDS,
    },
};

pub(crate) mod section;
/// A budget in bytes of a line, a section or a head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteCount(pub usize);

/// A budget in field lines, including repeated names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldCount(pub usize);

/// The number of informational responses allowed before a final response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterimCount(pub u16);

impl Limits {
    /// Default decoded storage reservation. Count the HPACK surcharge for
    /// ordinary fields and split cookies separately. A second spelling of
    /// the authority gets one field's room. The fixed reserve covers the
    /// pseudo-field names, their indexing costs and protocol metadata.
    pub(crate) const fn field_list_size(&self) -> u32 {
        let per_field = crate::FIELD_OVERHEAD - FIELD_COST;
        const PER_COOKIE: usize = crate::message::field_size(b"cookie".len(), 0) - COOKIE_JOIN;

        let min_field = FIELD_COST + 1;
        let section = lower(self.max_header_bytes().0, self.max_head_bytes().0);
        let line = lower(self.max_field_line().0, section);
        // The worst that fits into the bytes. A cookie costs more than another field and
        // takes less of them, so there are as many of those as there can be.
        let cookies = lower(self.max_headers().0, line / COOKIE_JOIN);
        let others = lower(
            self.max_headers().0,
            (section - COOKIE_JOIN * cookies) / min_field,
        );
        // A host beside the authority is there twice, and written once.
        let head = self.max_head_bytes().0
            + PER_COOKIE * cookies
            + per_field * others
            + line
            + CONTROL_ROOM;
        // Cookies are not joined in trailers.
        let trailers = self.max_trailer_bytes().0
            + per_field
                * lower(
                    self.max_trailer_fields().0,
                    self.max_trailer_bytes().0 / min_field,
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
}

pub(crate) const fn lower(a: usize, b: usize) -> usize {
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
/// Both engines take these, so a server holds a request to the same budgets whatever it
/// came over. Those on chunks and on the lines of a head have no meaning in HTTP/2, which
/// does not look at them.
///
/// See [`Limits::new`] for defaults and [`Setting::bounds`] for accepted ranges.
///
/// # Examples
///
/// ```
/// use straumr_http_core::Limits;
///
/// let limits = Limits::new().with_max_body(straumr_http_core::BodyLimit(64 * 1024)).try_with_max_headers(straumr_http_core::FieldCount(32)).unwrap();
/// assert_eq!(limits.max_body().0, 64 * 1024);
/// assert_eq!(limits.max_headers().0, 32);
/// assert_eq!(limits.max_start_line().0, 8 * 1024);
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
    body: BodyLimit,
}

/// Ceiling in bytes for one body. Parser, route and collection budgets are independent.
/// Zero permits only an empty body.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BodyLimit(pub u64);

impl BodyLimit {
    /// What a body over this limit is refused with. An engine that is told
    /// the limit does so itself. A driver can use this to report the same error.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyLimit, LimitKind, HttpRule};
    ///
    /// let HttpRule::OverLimit(over) = BodyLimit(1000).exceeded() else { unreachable!() };
    /// assert_eq!((over.limit(), over.max()), (LimitKind::Body, 1000));
    /// assert_eq!(over.status().as_u16(), 413);
    /// ```
    #[must_use]
    pub const fn exceeded(self) -> HttpRule {
        HttpRule::OverLimit(OverLimit {
            limit: LimitKind::Body,
            max: self.0,
        })
    }
}

// One row per setting, with zero or more peer refusals. The published
// spelling is also the getter that supplies the effective HTTP/1 budget.
macro_rules! settings {
    ($( $setting:ident $getter:ident $range:expr => {
        $( $(#[$doc:meta])* $kind:ident $status:ident $message:literal $(=> $over:ident)?;)*
    })*) => {
        impl Setting { $(
            #[doc = concat!("`", stringify!($getter), "`")]
            pub const $setting: Self = Self::new(stringify!($getter), $range);
        )* }
        /// What a peer can send too much of. Several reasons can refer to one setting.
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
                pub(crate) const fn $over(&self)->OverLimit {
                    OverLimit{limit:LimitKind::$kind,max:self.$getter().0 as u64}
                }
            )?)*)*
        }
    };
}
/// A setting of [`Limits`] or `h2::conn::Config`, with the range that its setter
/// takes. Each engine declares its own, and none can be without a range. Its
/// `Display` is the name of the getter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Setting {
    name: &'static str,
    min: u64,
    max: u64,
}
impl std::fmt::Display for Setting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}
impl Setting {
    pub(crate) const fn new(name: &'static str, (min, max): (u64, u64)) -> Self {
        assert!(min <= max);
        Self { name, min, max }
    }

    /// Inclusive minimum and maximum accepted by the corresponding builder,
    /// in bytes for lengths and in items for counts.
    #[must_use]
    pub const fn bounds(self) -> (u64, u64) {
        (self.min, self.max)
    }

    /// What all of them take.
    const fn common<const N: usize>(settings: [Self; N]) -> (u64, u64) {
        let (mut min, mut max) = (0, u64::MAX);
        let mut i = 0;
        while i < N {
            if settings[i].min > min {
                min = settings[i].min;
            }
            if settings[i].max < max {
                max = settings[i].max;
            }
            i += 1;
        }
        (min, max)
    }

    pub(crate) const fn check(self, supplied: u64) -> Result<(), InvalidLimit> {
        if supplied < self.min || supplied > self.max {
            Err(InvalidLimit {
                setting: self,
                supplied,
            })
        } else {
            Ok(())
        }
    }
}

const CAP: u64 = HARD_CAP as u64;
const FIELDS: u64 = MAX_FIELDS as u64;
settings! {
    HEAD_PRESET for_head Setting::common([
        Setting::HEAD_BYTES, Setting::HEADER_BYTES, Setting::FIELD_LINE, Setting::INTERIM_BYTES,
    ]) => {}
    // The least is `HTTP/1.1 200` and two line ends.
    HEAD_BYTES max_head_bytes (16, 2 * CAP) => {
        /// A whole head: its start line, its fields, and the empty lines before a request.
        HeadBytes REQUEST_HEADER_FIELDS_TOO_LARGE "message head exceeds the configured byte limit" => over_head;
    }
    START_LINE max_start_line (16, CAP) => {
        /// A request or status line.
        StartLine URI_TOO_LONG "start line exceeds the configured limit" => over_start_line;
    }
    HEADER_BYTES max_header_bytes (2, CAP) => {
        /// The field lines of a head and the line that ends them.
        HeaderBytes REQUEST_HEADER_FIELDS_TOO_LARGE "header section exceeds the configured byte limit" => over_header_bytes;
    }
    HEADERS max_headers (0, FIELDS) => {
        /// The fields of a head.
        Headers REQUEST_HEADER_FIELDS_TOO_LARGE "more header fields than the configured limit" => over_headers;
    }
    FIELD_LINE max_field_line (4, CAP) => {
        /// One field line, in a head or in trailers.
        FieldLine REQUEST_HEADER_FIELDS_TOO_LARGE "a field line exceeds the configured limit" => over_field_line;
    }
    TRAILER_BYTES max_trailer_bytes (2, CAP) => {
        /// The trailer section.
        TrailerBytes REQUEST_HEADER_FIELDS_TOO_LARGE "trailer section exceeds the configured byte limit" => over_trailer_bytes;
    }
    TRAILER_FIELDS max_trailer_fields (0, FIELDS) => {
        /// The trailer fields.
        TrailerFields REQUEST_HEADER_FIELDS_TOO_LARGE "more trailer fields than the configured limit" => over_trailer_fields;
    }
    CHUNK_DIGITS max_chunk_digits OverLimit::CHUNK_DIGITS.only() => {
        /// Hex digits in a chunk size, including leading zeros.
        ChunkDigits BAD_REQUEST "invalid chunk size";
    }
    EMPTY_CODINGS max_empty_codings OverLimit::EMPTY_CODINGS.only() => {
        /// Empty transfer-coding elements across one response.
        EmptyCodings BAD_REQUEST "Transfer-Encoding is malformed or does not end in a single chunked";
    }
    CHUNK_LINE max_chunk_line (3, CAP) => {
        /// One chunk-size line.
        ChunkLine BAD_REQUEST "chunk-size line exceeds the configured limit" => over_chunk_line;
    }
    CHUNK_EXTENSION_BYTES max_chunk_extension_bytes (0, CAP) => {
        /// The chunk extensions of one message together. Each line is short, but
        /// without a total a peer could make a small body cost an unbounded amount of
        /// input (the CVE-2024-22019 pattern).
        ChunkExtensionBytes BAD_REQUEST "chunk extensions exceed the limit for the message" => over_chunk_extensions;
    }
    INTERIM_BYTES max_interim_bytes (0, CAP) => {
        /// The interim heads before one response together, in HTTP/1.1.
        InterimBytes BAD_REQUEST "interim heads together exceed the configured byte limit" => over_interim_bytes;
    }
    INTERIM max_interim (0, u16::MAX as u64) => {
        /// The number of interim responses before one response.
        Interim BAD_REQUEST "more interim responses than the configured limit" => over_interim;
    }
    BODY max_body (0, u64::MAX) => {
        /// The body, after chunked decoding.
        Body CONTENT_TOO_LARGE "body exceeds the configured limit";
    }
    // Keep the decoded field limits in the shared diagnostic vocabulary. A client
    // may see core built with more features than it requested.
    HEADER_LIST_SIZE max_header_list_size (
        HeaderField::new(b":status", b"200").size() as u64,
        Limits::ceilings().field_list_size() as u64,
    ) => {
        /// HTTP/2: one decoded field section.
        HeaderListSize REQUEST_HEADER_FIELDS_TOO_LARGE "field section exceeds the configured limit";
        /// HTTP/2: the sections of the informational responses to one request
        /// together.
        InterimListSize BAD_REQUEST "field sections of interim responses together exceed the configured limit";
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

impl From<OverLimit> for HttpRule {
    fn from(over: OverLimit) -> Self {
        Self::OverLimit(over)
    }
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

    /// The range of what cannot be set.
    const fn only(self) -> (u64, u64) {
        (self.max, self.max)
    }

    /// Over the list size of an HTTP/2 connection with one section.
    #[cfg(feature = "h2")]
    pub(crate) const fn header_list(max: u32) -> Self {
        Self {
            limit: LimitKind::HeaderListSize,
            max: max as u64,
        }
    }

    /// Over the same size with the sections of several informational responses.
    #[cfg(feature = "h2")]
    pub(crate) const fn interim_lists(max: u32) -> Self {
        Self {
            limit: LimitKind::InterimListSize,
            max: max as u64,
        }
    }

    /// Over the number of informational responses.
    #[cfg(feature = "h2")]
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

impl std::error::Error for OverLimit
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for OverLimit {}

/// A setting outside its [range](Setting::bounds). Only a checked builder of
/// [`Limits`] or `h2::conn::Config` makes one.
///
/// ```compile_fail,E0451
/// use straumr_http_core::{InvalidLimit, Setting};
/// let _ = InvalidLimit { setting: Setting::HEADERS, supplied: 0 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLimit {
    setting: Setting,
    supplied: u64,
}

impl InvalidLimit {
    /// The setting, which has the range.
    #[must_use]
    pub const fn setting(self) -> Setting {
        self.setting
    }

    /// The value that was refused.
    #[must_use]
    pub const fn supplied(self) -> u64 {
        self.supplied
    }
}

impl std::fmt::Display for InvalidLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (min, max) = self.setting.bounds();
        write!(
            f,
            "{} must be in {min}..={max}, got {}",
            self.setting, self.supplied
        )
    }
}

impl std::error::Error for InvalidLimit
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidLimit {}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

impl Limits {
    /// HTTP/2 responses have no line delimiters. The whole section and
    /// HPACK budgets bound a single field. Requests retain their additional
    /// forwarding limits.
    #[cfg(feature = "h2")]
    pub(crate) const fn response_sections(self) -> Self {
        Self {
            field_line: HARD_CAP,
            ..self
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
    /// assert_eq!(limits.max_start_line().0, 8 * 1024);
    /// assert_eq!(limits.max_header_bytes().0, 16 * 1024);
    /// assert_eq!(limits.max_field_line().0, 8 * 1024);
    /// assert_eq!(limits.max_headers().0, 100);
    /// assert_eq!(limits.max_interim().0, 16);
    /// assert_eq!(limits.max_body().0, 1024 * 1024);
    /// assert_eq!(limits.max_trailer_bytes().0, 16 * 1024);
    /// assert_eq!(limits.max_trailer_fields().0, 100);
    /// assert_eq!(limits.max_chunk_line().0, 8 * 1024);
    /// assert_eq!(limits.max_chunk_extension_bytes().0, 16 * 1024);
    /// assert_eq!(limits.max_interim_bytes().0, 16 * 1024);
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
    /// assert_eq!(limits.max_header_bytes().0 as u64, Setting::HEADER_BYTES.bounds().1);
    /// assert_eq!(limits.max_trailer_bytes().0 as u64, Setting::TRAILER_BYTES.bounds().1);
    /// assert_eq!(limits.max_head_bytes().0 as u64, Setting::HEAD_BYTES.bounds().1);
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
    /// [Setting::HEAD_PRESET] gives the intersection of the affected settings.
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
    /// let limits = Limits::for_head(straumr_http_core::ByteCount(1 << 20))?;
    /// assert_eq!(limits.max_head_bytes().0, 1 << 20);
    /// assert_eq!(limits.max_interim_bytes().0, 1 << 20);
    /// assert_eq!(limits.max_trailer_bytes().0, 16 * 1024);
    /// assert!(Limits::for_head(straumr_http_core::ByteCount(15)).is_err());
    /// # Ok::<(), straumr_http_core::InvalidLimit>(())
    /// ```
    pub const fn for_head(ByteCount(bytes): ByteCount) -> Result<Self, InvalidLimit> {
        if let Err(error) = Setting::HEAD_PRESET.check(bytes as u64) {
            return Err(error);
        }
        macro_rules! set {
            ($limits:expr, $setter:ident) => {
                match $limits.$setter(ByteCount(bytes)) {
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
    pub const fn try_with_max_head_bytes(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::HEAD_BYTES.check(bytes as u64) {
            Ok(()) => {
                self.head_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective combined budget. By default the two separate budgets add.
    #[must_use]
    pub const fn max_head_bytes(&self) -> ByteCount {
        let sum = self.start_line + self.header_bytes;
        ByteCount(match self.head_bytes {
            Some(n) if n < sum => n,
            _ => sum,
        })
    }

    /// Sets the longest accepted request or status line in bytes including
    /// the CRLF. Empty lines before a request count as part of its line.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_start_line(straumr_http_core::ByteCount(1));
    /// assert!(l.is_err());
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_start_line(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::START_LINE.check(bytes as u64) {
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
    /// let l = straumr_http_core::Limits::new().try_with_max_header_bytes(straumr_http_core::ByteCount(4096)).unwrap();
    /// assert_eq!(l.max_header_bytes().0, 4096);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_header_bytes(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::HEADER_BYTES.check(bytes as u64) {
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
    /// let l = straumr_http_core::Limits::new().try_with_max_headers(straumr_http_core::FieldCount(8)).unwrap();
    /// assert_eq!(l.max_headers().0, 8);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_headers(
        mut self,
        FieldCount(count): FieldCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::HEADERS.check(count as u64) {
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
    /// let l = straumr_http_core::Limits::new().try_with_max_field_line(straumr_http_core::ByteCount(1024)).unwrap();
    /// assert_eq!(l.max_field_line().0, 1024);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_field_line(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::FIELD_LINE.check(bytes as u64) {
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
    /// let l = straumr_http_core::Limits::new().try_with_max_trailer_bytes(straumr_http_core::ByteCount(512)).unwrap();
    /// assert_eq!(l.max_trailer_bytes().0, 512);
    /// assert_eq!(straumr_http_core::Limits::new().max_trailer_bytes().0, 16 * 1024);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_trailer_bytes(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::TRAILER_BYTES.check(bytes as u64) {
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
    /// let l = straumr_http_core::Limits::new().try_with_max_trailer_fields(straumr_http_core::FieldCount(4)).unwrap();
    /// assert_eq!(l.max_trailer_fields().0, 4);
    /// ```
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_trailer_fields(
        mut self,
        FieldCount(count): FieldCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::TRAILER_FIELDS.check(count as u64) {
            Ok(()) => {
                self.trailer_fields = Some(count);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the byte budget for one chunk-size line, including the CRLF.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_chunk_line(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::CHUNK_LINE.check(bytes as u64) {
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
    pub const fn max_chunk_line(&self) -> ByteCount {
        ByteCount(match self.chunk_line {
            Some(bytes) => bytes,
            None => lower(self.start_line, CHUNK_LINE),
        })
    }

    /// Sets the byte budget for all chunk extensions in one message.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_chunk_extension_bytes(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::CHUNK_EXTENSION_BYTES.check(bytes as u64) {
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
    pub const fn max_chunk_extension_bytes(&self) -> ByteCount {
        ByteCount(match self.chunk_extension_bytes {
            Some(bytes) => bytes,
            None => lower(self.header_bytes, CHUNK_EXTENSION_BYTES),
        })
    }

    /// Sets the byte budget for all interim response heads for one request, including status lines and CRLFs.
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_with_max_interim_bytes(
        mut self,
        ByteCount(bytes): ByteCount,
    ) -> Result<Self, InvalidLimit> {
        match Setting::INTERIM_BYTES.check(bytes as u64) {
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
    pub const fn max_interim_bytes(&self) -> ByteCount {
        ByteCount(match self.interim_bytes {
            Some(bytes) => bytes,
            None => lower(self.header_bytes, INTERIM_BYTES),
        })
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
    /// let l = straumr_http_core::Limits::new().with_max_interim(straumr_http_core::InterimCount(2));
    /// assert_eq!(l.max_interim().0, 2);
    /// ```
    #[must_use]
    pub const fn with_max_interim(mut self, InterimCount(count): InterimCount) -> Self {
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
    /// assert_eq!(straumr_http_core::Limits::new().max_start_line().0, 8192);
    /// ```
    #[must_use]
    pub const fn max_start_line(&self) -> ByteCount {
        ByteCount(self.start_line)
    }

    /// The largest accepted header section, in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_header_bytes().0, 16384);
    /// ```
    #[must_use]
    pub const fn max_header_bytes(&self) -> ByteCount {
        ByteCount(self.header_bytes)
    }

    /// The most header fields accepted in one message.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_headers().0, 100);
    /// ```
    #[must_use]
    pub const fn max_headers(&self) -> FieldCount {
        FieldCount(self.headers)
    }

    /// The longest accepted single field line, CRLF included.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_field_line().0, 8192);
    /// ```
    #[must_use]
    pub const fn max_field_line(&self) -> ByteCount {
        ByteCount(self.field_line)
    }

    /// The largest accepted trailer section, in bytes. Until it is set, 16 KiB and no
    /// more than [`max_header_bytes`](Self::max_header_bytes).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_header_bytes(straumr_http_core::ByteCount(4096)).unwrap();
    /// assert_eq!(l.max_trailer_bytes().0, 4096);
    /// ```
    #[must_use]
    pub const fn max_trailer_bytes(&self) -> ByteCount {
        ByteCount(match self.trailer_bytes {
            Some(n) => n,
            None => lower(self.header_bytes, TRAILER_BYTES),
        })
    }

    /// The most trailer fields accepted in one message. Until it is set, 100 and no
    /// more than [`max_headers`](Self::max_headers).
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_trailer_fields().0, 100);
    /// ```
    #[must_use]
    pub const fn max_trailer_fields(&self) -> FieldCount {
        FieldCount(match self.trailer_fields {
            Some(n) => n,
            None => lower(self.headers, TRAILER_FIELDS),
        })
    }

    /// The most interim responses a client accepts per request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Limits::new().max_interim().0, 16);
    /// ```
    #[must_use]
    pub const fn max_interim(&self) -> InterimCount {
        InterimCount(self.interim)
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
    /// Upgrade requests also retain the offered protocols.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::Limits;
    ///
    /// assert_eq!(Limits::new().buffer_capacity(), 64 * 1024);
    /// let small = Limits::new().try_with_max_start_line(straumr_http_core::ByteCount(1024)).unwrap().try_with_max_header_bytes(straumr_http_core::ByteCount(4096)).unwrap();
    /// assert_eq!(small.buffer_capacity(), 2 * (1024 + 4096) + 16 * 1024);
    /// ```
    #[must_use]
    pub const fn buffer_capacity(&self) -> usize {
        let head = self.max_head_bytes().0;
        let trailers = self.max_trailer_bytes().0;
        let tail = if trailers > head { trailers } else { head };
        let chunk_line = self.max_chunk_line().0;
        let tail = if chunk_line > tail { chunk_line } else { tail };
        head + tail + BODY_WINDOW
    }
}

#[cfg(test)]
mod tests;
