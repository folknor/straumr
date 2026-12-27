//! Budgets that bound what a peer can make a connection buffer or accept.

/// Upper bound for each separate budget (start line, header section, trailer
/// section, chunk line, ...). The buffer is sized from those separate budgets
/// (see [`Limits::buffer_capacity`]), so this cap is what keeps every buffer
/// offset inside `u32` and every buffer allocation sane. The combined
/// [`max_head_bytes`](Limits::max_head_bytes) budget may go to twice this,
/// the most the start line and header section can add up to, but it only
/// ever lowers that sum and never sizes a buffer.
pub(crate) const HARD_CAP: usize = HARD_CAP_U32 as usize;
/// [`HARD_CAP`] in the width of an HTTP/2 setting.
pub(crate) const HARD_CAP_U32: u32 = 16 * 1024 * 1024;

pub(crate) const MAX_FIELDS: usize = 65_536;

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
/// See [`Limits::new`] for defaults and [`LimitKind::bounds`] for accepted ranges.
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
    /// `None`: the same as the header budget.
    trailer_bytes: Option<usize>,
    /// `None`: the same as the header count.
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

/// The budget rejected by a checked limits builder.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitKind {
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
    PipelineDepth,
}
impl std::fmt::Display for LimitKind {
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
            Self::PipelineDepth => "pipeline_depth",
        })
    }
}

/// A configured HTTP budget outside the supported range. Only a checked builder of
/// [`Limits`] makes one.
///
/// ```compile_fail,E0639
/// use straumr_http_core::{InvalidLimit, LimitKind};
/// let _ = InvalidLimit { limit: LimitKind::Headers, supplied: 0, min: 1, max: 2 };
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLimit {
    pub limit: LimitKind,
    pub supplied: usize,
    pub min: usize,
    pub max: usize,
}

impl std::fmt::Display for InvalidLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} must be in {}..={}, got {}",
            self.limit, self.min, self.max, self.supplied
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
    /// these limits that bind, for a head and for trailers. That counts 32 bytes
    /// for each field, where a line of HTTP/1.1 has four for its colon, space and
    /// end. A cookie that is one field of several costs 36 more than its place
    /// in the one line that HTTP/1.1 has for all of them, so that is allowed for
    /// each field there may be. Only more cookies than that can still make a
    /// list too large whose rendering is within the limits.
    pub(crate) const fn field_list_size(&self) -> u32 {
        const PER_FIELD: usize = 36;
        /// The pseudo-fields beside their values.
        const PSEUDO: usize = 256;
        const fn section(bytes: usize, fields: usize) -> usize {
            // No line is shorter than four bytes.
            let most = bytes / 4;
            bytes + PER_FIELD * if fields < most { fields } else { most }
        }
        // A host beside the authority is there twice, and written once.
        let host = if self.field_line < self.header_bytes {
            self.field_line
        } else {
            self.header_bytes
        };
        let head = section(self.max_head_bytes(), self.headers) + host + PSEUDO;
        let trailers = section(self.max_trailer_bytes(), self.max_trailer_fields());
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

    /// The default budgets. Trailer bytes and fields follow the header budgets,
    /// the chunk line follows the start line, and cumulative chunk extensions
    /// and interim heads each follow the header byte budget until overridden.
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
            start_line: 8 * 1024,
            header_bytes: 16 * 1024,
            headers: 100,
            field_line: 8 * 1024,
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

    /// Every limit of a head and of trailers at the most that can be set, and none
    /// on the body. This is for a head that somebody else has read and held to
    /// limits of their own.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{LimitKind, Limits};
    ///
    /// let limits = Limits::ceilings();
    /// assert_eq!(limits.max_header_bytes(), LimitKind::HeaderBytes.bounds().1);
    /// assert_eq!(limits.max_head_bytes(), LimitKind::HeadBytes.bounds().1);
    /// ```
    #[must_use]
    pub const fn ceilings() -> Self {
        let mut limits = Self::new();
        limits.start_line = LimitKind::StartLine.bounds().1;
        limits.header_bytes = LimitKind::HeaderBytes.bounds().1;
        limits.field_line = LimitKind::FieldLine.bounds().1;
        limits.headers = LimitKind::Headers.bounds().1;
        limits.with_max_body(BodyLimit(u64::MAX))
    }

    /// Also limit the entire request head, including leading empty lines
    /// and the final CRLF. The separate line and section limits still apply.
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_head_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::HeadBytes, bytes) {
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
    /// Also supplies the default
    /// for [`max_chunk_line`](Self::max_chunk_line).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_start_line(1);
    /// assert!(l.is_err());
    /// ```
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_start_line(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::StartLine, bytes) {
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
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_header_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::HeaderBytes, bytes) {
            Ok(()) => {
                self.header_bytes = bytes;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the most header fields accepted in one message (trailer fields
    /// are counted against the same number separately).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_headers(8).unwrap();
    /// assert_eq!(l.max_headers(), 8);
    /// ```
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_headers(mut self, count: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::Headers, count) {
            Ok(()) => {
                self.headers = count;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the longest accepted single field line (name, colon, value, and
    /// CRLF), in headers and trailers alike. A line
    /// over it is [`PeerError::FieldLineTooLong`](crate::PeerError::FieldLineTooLong)
    /// (431), without waiting for the rest of the line. The section also
    /// has its own [header](Self::max_header_bytes) or
    /// [trailer](Self::max_trailer_bytes) budget.
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_field_line(1024).unwrap();
    /// assert_eq!(l.max_field_line(), 1024);
    /// ```
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_field_line(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::FieldLine, bytes) {
            Ok(()) => {
                self.field_line = bytes;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the largest accepted trailer section, in bytes (every trailer
    /// field line plus the blank line that ends it). Until it is set it follows
    /// [`max_header_bytes`](Self::max_header_bytes).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_trailer_bytes(512).unwrap();
    /// assert_eq!(l.max_trailer_bytes(), 512);
    /// assert_eq!(straumr_http_core::Limits::new().max_trailer_bytes(), 16 * 1024);
    /// ```
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_trailer_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::TrailerBytes, bytes) {
            Ok(()) => {
                self.trailer_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the most trailer fields accepted in one message. Until it is set it follows
    /// [`max_headers`](Self::max_headers).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::Limits::new().try_with_max_trailer_fields(4).unwrap();
    /// assert_eq!(l.max_trailer_fields(), 4);
    /// ```
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_trailer_fields(mut self, count: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::TrailerFields, count) {
            Ok(()) => {
                self.trailer_fields = Some(count);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Sets the byte budget for one chunk-size line, including the CRLF.
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_chunk_line(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::ChunkLine, bytes) {
            Ok(()) => {
                self.chunk_line = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective byte budget. Defaults to [`max_start_line`](Self::max_start_line).
    #[must_use]
    pub const fn max_chunk_line(&self) -> usize {
        match self.chunk_line {
            Some(bytes) => bytes,
            None => self.start_line,
        }
    }

    /// Sets the byte budget for all chunk extensions in one message.
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_chunk_extension_bytes(
        mut self,
        bytes: usize,
    ) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::ChunkExtensionBytes, bytes) {
            Ok(()) => {
                self.chunk_extension_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective byte budget. Defaults to [`max_header_bytes`](Self::max_header_bytes).
    #[must_use]
    pub const fn max_chunk_extension_bytes(&self) -> usize {
        match self.chunk_extension_bytes {
            Some(bytes) => bytes,
            None => self.header_bytes,
        }
    }

    /// Sets the byte budget for all interim response heads for one request, including status lines and CRLFs.
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_max_interim_bytes(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::InterimBytes, bytes) {
            Ok(()) => {
                self.interim_bytes = Some(bytes);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Effective byte budget. Defaults to [`max_header_bytes`](Self::max_header_bytes).
    #[must_use]
    pub const fn max_interim_bytes(&self) -> usize {
        match self.interim_bytes {
            Some(bytes) => bytes,
            None => self.header_bytes,
        }
    }

    /// Sets the most interim (1xx) responses a client accepts before the
    /// final response to one request; one more is
    /// [`PeerError::TooManyInterim`](crate::PeerError::TooManyInterim). The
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

    /// The largest accepted trailer section, in bytes.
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
            None => self.header_bytes,
        }
    }

    /// The most trailer fields accepted in one message.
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
            None => self.headers,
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
    /// See [`LimitKind::bounds`] for the supported range.
    pub const fn try_with_pipeline_depth(mut self, depth: u8) -> Result<Self, InvalidLimit> {
        match validate(LimitKind::PipelineDepth, depth as usize) {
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
    /// max_trailer_bytes, max_chunk_line) + 16 KiB` where `head = max_start_line +
    /// max_header_bytes` (64 KiB with the defaults), so a driver can plan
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
        let head = self.start_line + self.header_bytes;
        let trailers = self.max_trailer_bytes();
        let tail = if trailers > head { trailers } else { head };
        let chunk_line = self.max_chunk_line();
        let tail = if chunk_line > tail { chunk_line } else { tail };
        // The separate budgets, not `max_head_bytes`: that one bounds
        // request heads only, and a client retains a response head as long
        // as the separate budgets allow.
        head + tail + BODY_WINDOW
    }
}

impl LimitKind {
    /// Inclusive minimum and maximum accepted by the corresponding builder,
    /// in bytes for lengths and in items for counts.
    #[must_use]
    pub const fn bounds(self) -> (usize, usize) {
        match self {
            // The preface of HTTP/2 has 24 bytes, and has to be recognized.
            Self::HeadBytes => (crate::H2_PREFACE.len(), 2 * HARD_CAP),
            Self::StartLine => (16, HARD_CAP),
            Self::HeaderBytes => (2, HARD_CAP),
            Self::Headers => (0, MAX_FIELDS),
            Self::FieldLine => (4, HARD_CAP),
            Self::TrailerBytes => (2, HARD_CAP),
            Self::TrailerFields => (0, MAX_FIELDS),
            Self::ChunkLine => (3, HARD_CAP),
            Self::ChunkExtensionBytes => (0, HARD_CAP),
            Self::InterimBytes => (0, HARD_CAP),
            Self::PipelineDepth => (1, MAX_PIPELINE_DEPTH as usize),
        }
    }
}

const fn validate(limit: LimitKind, supplied: usize) -> Result<(), InvalidLimit> {
    let (min, max) = limit.bounds();
    if supplied < min || supplied > max {
        Err(InvalidLimit {
            limit,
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
        let head = 24 * 1024 + 100 * 36;
        assert_eq!(limits.field_list_size(), head + 8 * 1024 + 256);
        let trailers = limits.try_with_max_trailer_bytes(1 << 20).unwrap();
        assert_eq!(trailers.field_list_size(), (1 << 20) + 100 * 36);
        // Many fields of nothing are no reason for a large list.
        let few = limits
            .try_with_max_headers(MAX_FIELDS)
            .and_then(|l| l.try_with_max_header_bytes(400))
            .and_then(|l| l.try_with_max_head_bytes(400))
            .unwrap();
        assert_eq!(few.field_list_size(), 400 + 100 * 36 + 400 + 256);
        let most = limits
            .try_with_max_start_line(HARD_CAP)
            .and_then(|l| l.try_with_max_header_bytes(HARD_CAP))
            .and_then(|l| l.try_with_max_field_line(HARD_CAP))
            .and_then(|l| l.try_with_max_headers(MAX_FIELDS))
            .unwrap();
        let unbounded = most.with_max_body(BodyLimit(u64::MAX));
        assert_eq!(Limits::ceilings(), unbounded);
        let size = most.field_list_size() as usize;
        assert_eq!(size, 3 * HARD_CAP + MAX_FIELDS * 36 + 256);
    }

    #[test]
    fn checked_builders_preserve_values_and_refuse_outside_the_range() {
        type Builder = fn(Limits, usize) -> Result<Limits, InvalidLimit>;
        type Getter = fn(&Limits) -> usize;
        let cases: [(Builder, Getter, LimitKind); 10] = [
            (
                Limits::try_with_max_start_line,
                Limits::max_start_line,
                LimitKind::StartLine,
            ),
            (
                Limits::try_with_max_header_bytes,
                Limits::max_header_bytes,
                LimitKind::HeaderBytes,
            ),
            (
                Limits::try_with_max_headers,
                Limits::max_headers,
                LimitKind::Headers,
            ),
            (
                Limits::try_with_max_field_line,
                Limits::max_field_line,
                LimitKind::FieldLine,
            ),
            (
                Limits::try_with_max_trailer_bytes,
                Limits::max_trailer_bytes,
                LimitKind::TrailerBytes,
            ),
            (
                Limits::try_with_max_trailer_fields,
                Limits::max_trailer_fields,
                LimitKind::TrailerFields,
            ),
            (
                Limits::try_with_max_head_bytes,
                Limits::max_head_bytes,
                LimitKind::HeadBytes,
            ),
            (
                Limits::try_with_max_chunk_line,
                Limits::max_chunk_line,
                LimitKind::ChunkLine,
            ),
            (
                Limits::try_with_max_chunk_extension_bytes,
                Limits::max_chunk_extension_bytes,
                LimitKind::ChunkExtensionBytes,
            ),
            (
                Limits::try_with_max_interim_bytes,
                Limits::max_interim_bytes,
                LimitKind::InterimBytes,
            ),
        ];
        // The effective head budget is also capped by the separate budgets.
        let base = Limits::new()
            .try_with_max_start_line(HARD_CAP)
            .unwrap()
            .try_with_max_header_bytes(HARD_CAP)
            .unwrap();
        for (build, get, limit) in cases {
            let (min, max) = limit.bounds();
            assert_eq!(get(&build(base, min).unwrap()), min);
            assert_eq!(get(&build(base, max).unwrap()), max);
            for supplied in min.checked_sub(1).into_iter().chain([max + 1]) {
                assert_eq!(
                    build(base, supplied),
                    Err(InvalidLimit {
                        limit,
                        supplied,
                        min,
                        max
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
