//! Incremental scanning of message heads.
//!
//! The scanner finds one CRLF-terminated line at a time and remembers where
//! it stopped searching, so head parsing is linear in the length of the input
//! it takes no matter how that is split: a byte is searched for the line's end
//! once and read as part of its line at most twice. Each line is fully
//! validated when it completes; field positions are stored as offsets from the
//! start of the head so it can be read back without copying.

use crate::{
    Limits, ParseError, PeerError,
    fields::is_trailer_forbidden,
    grammar::{field_text_run, field_value_error, is_ows, is_tchar},
    memchr::find_byte,
};

/// A byte range of a message head: `start..end`, as offsets into
/// [`RawHead::bytes`](crate::RawHead::bytes), whichever parser made it: empty
/// lines before a request are not part of its head and are not counted.
///
/// Offsets are `u32` because the start line, header and trailer budgets in
/// [`Limits`] are each capped at 16 MiB, so
/// [`Limits::buffer_capacity`](crate::Limits::buffer_capacity) stays far
/// below `u32::MAX`; body bytes are counted in `u64` and never indexed.
/// Spans stay valid when the head
/// bytes are moved or copied, which is what makes a head cheap to copy into
/// a pooled buffer ([`crate::RequestHead::copy_into`]).
///
/// # Examples
///
/// ```
/// use straumr_http_core::Span;
///
/// let head = b"GET / HTTP/1.1\r\n";
/// let method = Span { start: 0, end: 3 };
/// assert_eq!(method.get(head), b"GET");
/// assert_eq!(method.len(), 3);
/// // Out of range: an empty slice, never a panic.
/// assert_eq!(Span { start: 10, end: 99 }.get(head), b"");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Span {
    /// The first byte.
    pub start: u32,
    /// One past the last byte.
    pub end: u32,
}

impl Span {
    #[inline]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "parser and builder check the offset bounds"
    )]
    pub(crate) fn new(start: usize, end: usize) -> Self {
        // Parser limits bound incoming heads. FieldBlock checks outgoing offsets
        // against u32::MAX before appending each field.
        Self {
            start: start as u32,
            end: end as u32,
        }
    }

    /// The bytes of `head` the span covers; empty when the span lies
    /// outside `head` or is reversed.
    ///
    /// # Examples
    ///
    /// ```
    /// let span = straumr_http_core::Span { start: 4, end: 5 };
    /// assert_eq!(span.get(b"GET / HTTP/1.1"), b"/");
    /// ```
    #[inline]
    #[must_use]
    // Callers can construct arbitrary public spans. Only parsed spans are validated.
    pub fn get<'b>(&self, head: &'b [u8]) -> &'b [u8] {
        head.get(self.start as usize..self.end as usize)
            .unwrap_or(&[])
    }

    /// The method, target or field name that a validated head has here.
    #[inline]
    pub(crate) fn text<'b>(&self, head: &'b [u8]) -> &'b str {
        std::str::from_utf8(self.get(head)).expect("validated ASCII text")
    }

    /// The span's length in bytes (0 for a reversed span).
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Span { start: 2, end: 7 }.len(), 5);
    /// ```
    #[inline]
    #[must_use]
    pub const fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// Whether the span covers no bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_http_core::Span::default().is_empty());
    /// ```
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the span lies inside a head of `len` bytes, in order.
    pub(crate) const fn fits(&self, len: usize) -> bool {
        self.start <= self.end && (self.end as usize) <= len
    }
}

/// One field line of a head: the name's span and the value's span (the
/// value without surrounding whitespace), as offsets into the head bytes.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost:  a \r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// let raw = req.raw();
/// let host = raw.fields()[0];
/// assert_eq!(host.name.get(raw.bytes()), b"Host");
/// assert_eq!(host.value.get(raw.bytes()), b"a");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FieldSpan {
    /// The field name, as received.
    pub name: Span,
    /// The field value, without leading or trailing whitespace.
    pub value: Span,
}

/// The connections' own name for a field record.
pub(crate) type Field = FieldSpan;

/// Removes the fields a trailer section may not hold. None of them has an
/// effect here. An application or a proxy that got them could act on them
/// after the decision they are for.
pub(crate) fn drop_forbidden_trailers(head: &[u8], fields: &mut Vec<Field>) {
    fields.retain(|f| !is_trailer_forbidden(f.name.get(head)));
}

/// Where scanned field records go: the connection's reusable vector, a
/// caller's slice (the stateless parsers, which allocate nothing), or
/// nowhere (trailers that are validated and discarded).
pub(crate) trait FieldSink {
    /// Why a scan fails into this sink: over the message, or over the sink.
    type Error: From<PeerError>;
    fn put(&mut self, field: Field) -> Result<(), Self::Error>;
}

impl FieldSink for Vec<Field> {
    type Error = PeerError;
    #[inline]
    fn put(&mut self, field: Field) -> Result<(), PeerError> {
        self.push(field);
        Ok(())
    }
}

/// Validates fields without keeping them.
pub(crate) struct Discard;

impl FieldSink for Discard {
    type Error = PeerError;
    #[inline]
    fn put(&mut self, _field: Field) -> Result<(), PeerError> {
        Ok(())
    }
}

/// Fills a caller's slice. A field that does not fit is the caller's to deal with.
pub(crate) struct SliceSink<'s> {
    slots: &'s mut [Field],
    len: usize,
}

impl<'s> SliceSink<'s> {
    pub(crate) fn new(slots: &'s mut [Field]) -> Self {
        Self { slots, len: 0 }
    }

    /// The slice back, and how many records were written to its front.
    pub(crate) fn into_parts(self) -> (&'s mut [Field], usize) {
        (self.slots, self.len)
    }
}

impl FieldSink for SliceSink<'_> {
    type Error = ParseError;
    #[inline]
    fn put(&mut self, field: Field) -> Result<(), ParseError> {
        let slot = self.slots.get_mut(self.len).ok_or(ParseError::FewSlots)?;
        *slot = field;
        self.len += 1;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeadKind {
    /// The start line and the fields of a request or a response, which have a budget
    /// as a whole too.
    Head,
    Trailer,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Scan {
    Partial,
    /// The head is complete; the value is its length including the blank line.
    Done(usize),
}

#[cfg(test)]
std::thread_local! {
    static SEARCH_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Finds the end of the CRLF-terminated line starting at `line_start`: the
/// index of its CR. `budget` bounds the line length including CRLF, and
/// nothing past it is looked at. The search resumes at `*scan`, which moves
/// only when the line is not complete yet, so a caller that refuses the line
/// has not stepped over it.
pub(crate) fn find_line(
    msg: &[u8],
    line_start: usize,
    scan: &mut usize,
    budget: usize,
    too_long: impl FnOnce() -> PeerError,
) -> Result<Option<usize>, PeerError> {
    let limit = line_start.saturating_add(budget);
    let from = (*scan).max(line_start);
    let hay = msg.get(from..msg.len().min(limit)).unwrap_or(&[]);
    #[cfg(test)]
    SEARCH_BYTES.with(|count| count.set(count.get() + hay.len()));
    match find_byte(b'\n', hay) {
        Some(i) => {
            let lf = from + i;
            if lf == line_start || msg.get(lf - 1) != Some(&b'\r') {
                return Err(PeerError::BareLf);
            }
            Ok(Some(lf - 1))
        }
        None if msg.len() >= limit => Err(too_long()),
        None => {
            *scan = msg.len();
            Ok(None)
        }
    }
}

/// Resumable scanner over a head (start line plus field lines) or a trailer
/// section (field lines only), keeping its fields in a reusable vector.
pub(crate) struct HeadScanner {
    lines: LineScan,
    pub(crate) fields: Vec<Field>,
}

impl HeadScanner {
    pub(crate) const fn new() -> Self {
        Self {
            lines: LineScan::new(),
            fields: Vec::new(),
        }
    }

    /// Prepares for the next message; keeps the field vector's allocation.
    pub(crate) fn reset(&mut self) {
        self.lines = LineScan::new();
        self.fields.clear();
    }

    /// Fields scanned in the current section, stored or not.
    pub(crate) fn field_count(&self) -> usize {
        self.lines.count
    }

    /// See [`LineScan::start_line`].
    pub(crate) fn start_line(&self) -> usize {
        self.lines.start_line()
    }

    /// See [`LineScan::skip_empty_lines`].
    pub(crate) fn skip_empty_lines(&mut self, msg: &[u8], limits: &Limits) -> usize {
        self.lines.skip_empty_lines(msg, limits)
    }

    /// Whether a request has begun in `msg`, scanned or not.
    pub(crate) fn begun(&self, msg: &[u8]) -> bool {
        self.lines.begun(msg)
    }

    /// Scans `msg` (the bytes from the start of the head to the end of input).
    /// With `store` the fields are kept in [`fields`](Self::fields);
    /// otherwise they are validated and counted only.
    #[inline]
    pub(crate) fn advance(
        &mut self,
        msg: &[u8],
        limits: &Limits,
        kind: HeadKind,
        store: bool,
    ) -> Result<Scan, PeerError> {
        if store {
            self.lines.advance(msg, limits, kind, &mut self.fields)
        } else {
            self.lines.advance(msg, limits, kind, &mut Discard)
        }
    }
}

/// A remaining allowance always reports the original bound.
#[derive(Clone, Copy)]
pub(crate) struct ByteBudget {
    pub(crate) left: usize,
    pub(crate) error: PeerError,
}

impl ByteBudget {
    fn new(error: PeerError) -> Self {
        let PeerError::OverLimit(over) = error else {
            unreachable!()
        };
        Self {
            left: usize::try_from(over.max()).expect("local byte budget"),
            error,
        }
    }
    fn after(self, used: usize) -> Self {
        Self {
            left: self.left.saturating_sub(used),
            ..self
        }
    }
    /// The receiver wins a tie.
    fn tighter(self, other: Self) -> Self {
        if self.left <= other.left { self } else { other }
    }
}

pub(crate) struct SectionBudget {
    bytes: ByteBudget,
    line: ByteBudget,
    count: crate::OverLimit,
}

impl SectionBudget {
    pub(crate) fn new(limits: &Limits, trailer: bool) -> Self {
        let (bytes, count) = if trailer {
            (limits.over_trailer_bytes(), limits.over_trailer_fields())
        } else {
            (limits.over_header_bytes(), limits.over_headers())
        };
        let PeerError::OverLimit(count) = count else {
            unreachable!()
        };
        Self {
            bytes: ByteBudget::new(bytes),
            line: ByteBudget::new(limits.over_field_line()),
            count,
        }
    }
    pub(crate) fn line(&self, used: usize) -> ByteBudget {
        self.bytes.after(used).tighter(self.line)
    }
    pub(crate) fn head_line(&self, used: usize, offset: usize, limits: &Limits) -> ByteBudget {
        self.line(used)
            .tighter(ByteBudget::new(limits.over_head()).after(offset))
    }
    pub(crate) fn check(&self, bytes: usize, previous: usize) -> Result<(), PeerError> {
        if bytes.saturating_add(2) > self.bytes.left {
            return Err(self.bytes.error);
        }
        if previous as u64 >= self.count.max() {
            return Err(PeerError::OverLimit(self.count));
        }
        Ok(())
    }
}

pub(crate) fn start_budget(limits: &Limits, skipped: usize, whole: bool) -> ByteBudget {
    let start = ByteBudget::new(limits.over_start_line()).after(skipped);
    if whole {
        start.tighter(ByteBudget::new(limits.over_head()).after(skipped))
    } else {
        start
    }
}

/// The line-by-line state of a head scan: where the search stopped and
/// what has been counted. Shared by the connections and the stateless
/// parsers; the fields go to a [`FieldSink`].
///
/// A head starts with its start line, and every offset counts from there. The
/// empty lines before a request are taken off first, by
/// [`skip_empty_lines`](Self::skip_empty_lines), and only their number of
/// bytes is remembered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct LineScan {
    /// How far a line's end has been searched for.
    scan: usize,
    line_start: usize,
    /// The start line's length without its CRLF, once it is complete.
    start_line: Option<usize>,
    /// The bytes of the empty lines taken off before the head.
    skipped: usize,
    field_bytes: usize,
    count: usize,
}

impl LineScan {
    pub(crate) const fn new() -> Self {
        Self {
            scan: 0,
            line_start: 0,
            start_line: None,
            skipped: 0,
            field_bytes: 0,
            count: 0,
        }
    }

    /// The length of the start line without its CRLF, or 0 if it is not
    /// complete.
    pub(crate) fn start_line(&self) -> usize {
        self.start_line.unwrap_or_default()
    }

    /// The length of the complete empty lines at the start of `msg`, which a
    /// server ignores before a request (RFC 9112 section 2.2). The caller
    /// drops that many bytes, and scans what follows them as the head.
    ///
    /// They count against the budgets of the request line and of the whole
    /// head. A line there is no budget left for is not taken off: the scan
    /// refuses the head for its size.
    pub(crate) fn skip_empty_lines(&mut self, msg: &[u8], limits: &Limits) -> usize {
        if self.start_line.is_some() {
            return 0;
        }
        let budget = limits.max_start_line().min(limits.max_head_bytes());
        let msg = &msg[..msg.len().min(budget.saturating_sub(self.skipped))];
        let (pairs, _) = msg.as_chunks();
        let empty = 2 * pairs.iter().take_while(|&pair| pair == b"\r\n").count();
        if empty > 0 {
            self.skipped += empty;
            // The search had seen no more than the first line's CR.
            self.scan = 0;
        }
        empty
    }

    /// Whether `msg` holds more than the empty lines a request may have before
    /// it. A CR at its end can only become another one, or an error.
    pub(crate) fn begun(&self, msg: &[u8]) -> bool {
        if self.start_line.is_some() {
            return true;
        }
        let mut rest = msg;
        while let [b'\r', b'\n', after @ ..] = rest {
            rest = after;
        }
        !matches!(rest, [] | [b'\r'])
    }

    /// Scans `msg` (the bytes from the start of the head to the end of input),
    /// handing each validated field to `sink`.
    ///
    /// Every field line goes through [`field_line`], the one reader of its
    /// grammar, and through one set of budget checks, however it arrived. The
    /// state moves past a line only once the line is accepted.
    pub(crate) fn advance<S: FieldSink>(
        &mut self,
        msg: &[u8],
        limits: &Limits,
        kind: HeadKind,
        sink: &mut S,
    ) -> Result<Scan, S::Error> {
        if kind != HeadKind::Trailer
            && self.start_line.is_none()
            && !self.advance_start_line(msg, limits, kind)?
        {
            return Ok(Scan::Partial);
        }
        let section = SectionBudget::new(limits, kind == HeadKind::Trailer);
        loop {
            let allowance = if kind == HeadKind::Head {
                section.head_line(self.field_bytes, self.skipped + self.line_start, limits)
            } else {
                section.line(self.field_bytes)
            };
            let budget = allowance.left;
            let start = self.line_start;
            // A line is read at once when its search has not begun, which is
            // nearly always. Otherwise it is read when its end is found, so
            // input split into many pieces stays linear, and what was read of
            // an incomplete line is never kept: the client's fold rewrite may
            // still change those bytes.
            let seen = if self.scan <= start {
                field_line(&msg[..msg.len().min(start.saturating_add(budget))], start)
            } else {
                FieldScan::Incomplete
            };
            let next = if let FieldScan::Complete(_, next) = seen {
                next
            } else {
                let too_long = || allowance.error;
                let Some(end) = find_line(msg, start, &mut self.scan, budget, too_long)? else {
                    return Ok(Scan::Partial);
                };
                if end == start {
                    self.step_over(end + 2);
                    return Ok(Scan::Done(end + 2));
                }
                end + 2
            };
            // Every field line must leave room for the blank line that ends
            // the section, so the section as a whole fits the budget.
            let field_bytes = self.field_bytes + (next - start);
            section.check(field_bytes, self.count)?;
            let field = if let FieldScan::Complete(field, _) = seen {
                field
            } else {
                complete_field(&msg[..next], start)?
            };
            sink.put(field)?;
            self.field_bytes = field_bytes;
            self.count += 1;
            self.step_over(next);
        }
    }

    /// Reads the start line. Returns whether it is complete.
    fn advance_start_line(
        &mut self,
        msg: &[u8],
        limits: &Limits,
        kind: HeadKind,
    ) -> Result<bool, PeerError> {
        let allowance = start_budget(limits, self.skipped, kind == HeadKind::Head);
        let budget = allowance.left;
        let too_long = || allowance.error;
        let Some(end) = find_line(msg, 0, &mut self.scan, budget, too_long)? else {
            return Ok(false);
        };
        let line = &msg[..end];
        if line.is_empty() {
            return Err(PeerError::InvalidStartLine);
        }
        if find_byte(b'\r', line).is_some() {
            return Err(PeerError::BareCr);
        }
        self.start_line = Some(end);
        self.step_over(end + 2);
        Ok(true)
    }

    /// Moves past an accepted line, to the next one.
    #[inline]
    fn step_over(&mut self, next: usize) {
        self.scan = next;
        self.line_start = next;
    }
}

/// Incremental HTTP/1 head parser for protocol upgrades. The caller
/// appends to the same buffer until completion and starts a new parser for
/// the next head. A buffer that is shorter than the last one is another, and is
/// read from its start. Obsolete folding is an error. Empty lines before a request
/// are skipped, as every server here does (RFC 9112 section 2.2); before a
/// response they are an error.
///
/// A head refused for its lines or their size stays refused,
/// also if the next buffer is a shorter one. A complete head stays complete: calling
/// again reads the same head, as the message and for the request method that call
/// names, and never what follows it. So what a complete head says can refuse one call
/// and not the next, and so can an empty line before a response.
///
/// `max_bytes` is what is left of a budget for the head, so it can be any
/// number, and none is refused as such. Less than what has been scanned already
/// refuses the call, and not the head. One line and the fields together may have at
/// most 16 MiB each, whatever is left.
///
/// A bare CR is refused as soon as the byte after it arrives, so a line that
/// breaks more than one rule can be refused as [`PeerError::BareCr`] when it
/// comes in pieces and by the first rule it broke when it comes whole.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct UpgradeHeadScan {
    lines: LineScan,
    fields: UpgradeFields,
    /// The length of the buffer the last call had.
    seen: usize,
    /// How the scan ended: the length of the complete head, without the empty
    /// lines before it, or why it was refused.
    outcome: Option<Result<usize, PeerError>>,
}

impl std::fmt::Debug for UpgradeHeadScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeHeadScan")
            .field("seen", &self.seen)
            .field("fields", &self.fields.len)
            .field("outcome", &self.outcome)
            .finish()
    }
}

// Keep a typical browser opening allocation-free. Larger heads still get
// the entire byte budget, even when split one byte at a time.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct UpgradeFields {
    inline: [Field; crate::tuning::INLINE_FIELDS],
    len: usize,
    spill: Vec<Field>,
}

impl FieldSink for UpgradeFields {
    type Error = PeerError;
    fn put(&mut self, field: Field) -> Result<(), PeerError> {
        if let Some(slot) = self.inline.get_mut(self.len) {
            *slot = field;
        } else {
            if self.spill.is_empty() {
                self.spill.extend_from_slice(&self.inline);
            }
            self.spill.push(field);
        }
        self.len += 1;
        Ok(())
    }
}

impl UpgradeFields {
    fn fields(&self) -> &[Field] {
        self.inline.get(..self.len).unwrap_or(&self.spill)
    }
}

impl UpgradeHeadScan {
    /// Read a request, retaining field spans and applying ordinary request
    /// framing. The byte budget and the returned length include the empty
    /// lines before the head and the blank line that ends it.
    ///
    /// # Errors
    ///
    /// Returns a syntax, framing or limit error as for [`crate::parse_request_head`].
    pub fn request<'a>(
        &'a mut self,
        bytes: &'a [u8],
        max_bytes: usize,
    ) -> Result<crate::Parsed<crate::ParsedRequest<'a>>, PeerError> {
        let Some((len, limits)) = self.scan(bytes, max_bytes)? else {
            return Ok(crate::Parsed::Partial);
        };
        let end = self.lines.skipped + len;
        let head = crate::ParsedRequest::interpret(
            &bytes[self.lines.skipped..end],
            self.lines.start_line(),
            self.fields.fields(),
            &limits,
        )?;
        Ok(crate::Parsed::Complete { head, len: end })
    }

    /// Read one response, including an informational response. Start a fresh
    /// parser with the remaining budget for the next response.
    ///
    /// # Errors
    ///
    /// Returns a syntax, framing or limit error as for [`crate::parse_response_head`].
    #[cfg(feature = "client")]
    pub fn response<'a>(
        &'a mut self,
        bytes: &'a [u8],
        max_bytes: usize,
        method: impl Into<crate::ResponseContext>,
    ) -> Result<crate::Parsed<crate::ParsedResponse<'a>>, PeerError> {
        self.follow(bytes)?;
        // Said of this reading only: the scan is that of either message, and
        // a request may have the line.
        if bytes[..bytes.len().min(max_bytes)].starts_with(b"\r\n") {
            return Err(PeerError::InvalidStartLine);
        }
        let Some((len, limits)) = self.scan(bytes, max_bytes)? else {
            return Ok(crate::Parsed::Partial);
        };
        let head = crate::ParsedResponse::interpret(
            &bytes[..len],
            self.lines.start_line(),
            self.fields.fields(),
            &limits,
            method,
        )?;
        Ok(crate::Parsed::Complete { head, len })
    }

    /// Takes note of the buffer, and starts over if it is not the last one grown.
    fn follow(&mut self, bytes: &[u8]) -> Result<(), PeerError> {
        if let Some(Err(e)) = self.outcome {
            return Err(e);
        }
        if bytes.len() < self.seen {
            *self = Self::default();
        }
        self.seen = bytes.len();
        Ok(())
    }

    fn scan(
        &mut self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<Option<(usize, Limits)>, PeerError> {
        self.follow(bytes)?;
        let limits = Limits::head_left(max_bytes);
        if max_bytes < self.lines.skipped + self.lines.scan {
            return Err(limits.over_head());
        }
        // Offsets carried between calls are hints for finding the end.
        // Before lending a single span, validate the complete snapshot in
        // this call. Prefix comparison on every fragment would cost quadratic
        // work for a byte-at-a-time sender. The final pass is linear and reuses
        // the inline fields and spill allocation.
        let resumed = self.lines.scan != 0 || self.lines.skipped != 0;
        let mut result = match self.outcome {
            Some(Ok(len)) => Ok(Some(len)),
            _ => self.scan_lines(bytes, &limits),
        };
        if resumed && matches!(result, Ok(Some(_))) {
            self.lines = LineScan::new();
            self.fields.len = 0;
            self.fields.spill.clear();
            result = self.scan_lines(bytes, &limits);
        }
        self.outcome = result.transpose();
        Ok(result?.map(|len| (len, limits)))
    }

    fn scan_lines(&mut self, bytes: &[u8], limits: &Limits) -> Result<Option<usize>, PeerError> {
        let rest = &bytes[self.lines.skipped..];
        let msg = &rest[self.lines.skip_empty_lines(rest, limits)..];
        let from = self.lines.scan.saturating_sub(1);
        let head = HeadKind::Head;
        let Scan::Done(len) = self.lines.advance(msg, limits, head, &mut self.fields)? else {
            // Refuse a bare CR as soon as its following byte arrives.
            let new = msg.get(from..self.lines.scan).unwrap_or_default();
            if new.windows(2).any(|w| w[0] == b'\r' && w[1] != b'\n') {
                return Err(PeerError::BareCr);
            }
            return Ok(None);
        };
        Ok(Some(len))
    }
}

/// What [`field_line`] made of a line.
enum FieldScan {
    /// A valid field line, and the offset after its LF.
    Complete(Field, usize),
    /// Valid so far; the input ends before the line does.
    Incomplete,
    /// The line does not start with a token and a colon.
    BadName,
    /// The value holds this byte, the first that is not field text, and it is
    /// not the CR of a CR LF.
    BadValue(u8),
}

/// Reads the field line of `msg` that starts at `start`, in one pass: a
/// token, a colon, whitespace, field text, CR LF. This is the only code that
/// accepts a field line.
///
/// No byte it steps over is a CR or an LF, so a complete line ends at the
/// first LF after `start`, the one [`find_line`] finds.
// Forced inline: the scanner is compiled once per field sink, and this is its
// per-field work.
#[inline(always)]
fn field_line(msg: &[u8], start: usize) -> FieldScan {
    let line = msg.get(start..).unwrap_or(&[]);
    let Some(colon) = line.iter().position(|&b| !is_tchar(b)) else {
        return FieldScan::Incomplete;
    };
    if colon == 0 || line[colon] != b':' {
        return FieldScan::BadName;
    }
    let mut value = colon + 1;
    while line.get(value).is_some_and(|&b| is_ows(b)) {
        value += 1;
    }
    let cr = value + field_text_run(&line[value..]);
    match line[cr..] {
        [b'\r', b'\n', ..] => {}
        [] | [b'\r'] => return FieldScan::Incomplete,
        [bad, ..] => return FieldScan::BadValue(bad),
    }
    let mut value_end = cr;
    while value_end > value && is_ows(line[value_end - 1]) {
        value_end -= 1;
    }
    FieldScan::Complete(
        Field {
            name: Span::new(start, start + colon),
            value: Span::new(start + value, start + value_end),
        },
        start + cr + 2,
    )
}

/// Reads a field line whose end is known (`msg` ends with its CR LF), and
/// names the rule it breaks when it is refused.
#[inline(never)]
fn complete_field(msg: &[u8], start: usize) -> Result<Field, PeerError> {
    match field_line(msg, start) {
        FieldScan::Complete(field, next) => {
            debug_assert_eq!(next, msg.len(), "a line ends at its first LF");
            Ok(field)
        }
        FieldScan::BadValue(first) => Err(field_value_error(first)),
        // A line that ends in CR LF is never incomplete.
        FieldScan::BadName | FieldScan::Incomplete => {
            Err(field_name_error(&msg[start..msg.len() - 2]))
        }
    }
}

/// Why a line (without its CR LF) that does not start with a token and a
/// colon is refused.
#[cold]
fn field_name_error(line: &[u8]) -> PeerError {
    let colon = find_byte(b':', line);
    let name = &line[..colon.unwrap_or(line.len())];
    if line.first().is_some_and(|&b| is_ows(b)) {
        PeerError::ObsFold
    } else if colon.is_some() && name.last().is_some_and(|&b| is_ows(b)) {
        PeerError::WhitespaceBeforeColon
    } else if find_byte(b'\r', name).is_some() {
        PeerError::BareCr
    } else {
        PeerError::InvalidHeaderName
    }
}

#[cfg(test)]
mod tests;
