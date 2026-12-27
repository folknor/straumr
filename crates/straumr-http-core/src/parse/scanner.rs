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

/// What a line over its budget is refused with.
type Over = fn(&Limits) -> PeerError;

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
        let (section_bytes, over_section, section_fields, over_fields): (_, Over, _, Over) =
            if kind == HeadKind::Trailer {
                (
                    limits.max_trailer_bytes(),
                    Limits::over_trailer_bytes,
                    limits.max_trailer_fields(),
                    Limits::over_trailer_fields,
                )
            } else {
                (
                    limits.max_header_bytes(),
                    Limits::over_header_bytes,
                    limits.max_headers(),
                    Limits::over_headers,
                )
            };
        loop {
            // One line may not exceed the field-line budget, nor what is
            // left of the section; whichever is smaller decides the error.
            let section = section_bytes.saturating_sub(self.field_bytes);
            let (budget, too_long) = self.within_head(
                limits,
                kind,
                if limits.max_field_line() < section {
                    (limits.max_field_line(), Limits::over_field_line)
                } else {
                    (section, over_section)
                },
            );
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
                let too_long = || too_long(limits);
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
            if field_bytes + 2 > section_bytes {
                return Err(over_section(limits).into());
            }
            if self.count >= section_fields {
                return Err(over_fields(limits).into());
            }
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
        let (budget, too_long) = self.within_head(
            limits,
            kind,
            (
                limits.max_start_line().saturating_sub(self.skipped),
                Limits::over_start_line,
            ),
        );
        let too_long = || too_long(limits);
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

    /// The line budget `own`, or what is left of the budget of a head
    /// as a whole when that is smaller. The empty lines before the head use
    /// that up too. A separate line limit wins a tie.
    #[inline]
    fn within_head(&self, limits: &Limits, kind: HeadKind, own: (usize, Over)) -> (usize, Over) {
        if kind == HeadKind::Head {
            let used = self.skipped + self.line_start;
            let left = limits.max_head_bytes().saturating_sub(used);
            if left < own.0 {
                return (left, Limits::over_head);
            }
        }
        own
    }
}

/// Incremental HTTP/1 head parser for protocol upgrades. The caller
/// appends to the same buffer until completion and starts a new parser for
/// the next head. A buffer that is shorter than the last one is another, and is
/// read from its start. Obsolete folding is an error. Empty lines before a request
/// are skipped, as every server here does (RFC 9112 section 2.2); before a
/// response they are an error.
///
/// Scanning ends once. A head refused for its syntax or size stays refused.
/// A complete head stays complete: calling again reads the same head, as the
/// message and for the request method that call names, and never what follows
/// it.
///
/// `max_bytes` is what is left of a budget for the head, so it can be any
/// number, and none is refused as such. Less than what has been scanned already
/// refuses the call, and not the head. One line and the fields together may have at
/// most 16 MiB each, whatever is left.
///
/// A bare CR is refused as soon as the byte after it arrives, so a line that
/// breaks more than one rule can be refused as [`PeerError::BareCr`] when it
/// comes in pieces and by the first rule it broke when it comes whole.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpgradeHeadScan {
    lines: LineScan,
    fields: UpgradeFields,
    /// The length of the buffer the last call had.
    seen: usize,
    /// How the scan ended: the length of the complete head, without the empty
    /// lines before it, or why it was refused.
    outcome: Option<Result<usize, PeerError>>,
}

// Keep a typical browser opening allocation-free. Larger heads still get
// the entire byte budget, even when split one byte at a time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct UpgradeFields {
    inline: [Field; 16],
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
        method: crate::Method,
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
        if let Some(Ok(len)) = self.outcome {
            return Ok(Some((len, limits)));
        }
        let result = self.scan_lines(bytes, &limits);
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

#[cfg(test)]
#[test]
fn test_shared_upgrade_scanner_advances_once_per_byte() {
    let mut wire = Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    while wire.len() < 16 * 1024 - 40 {
        wire.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    let mut state = UpgradeHeadScan::default();
    for end in 1..=wire.len() {
        assert_eq!(state.lines.scan, end - 1);
        let head = state.scan(&wire[..end], 16 * 1024).unwrap();
        assert_eq!(head.map(|(len, _)| len), (end == wire.len()).then_some(end));
        assert_eq!(state.lines.scan, end);
    }
}

#[cfg(test)]
#[test]
fn test_upgrade_scanner_respects_a_budget_below_the_h2_preface_size() {
    let wire = b"HTTP/1.1 101 X\r\n\r\nextra";
    let boundary = wire.len() - b"extra".len();
    let mut scan = UpgradeHeadScan::default();
    assert_eq!(
        scan.scan(wire, boundary).unwrap().map(|(len, _)| len),
        Some(boundary)
    );
    let mut scan = UpgradeHeadScan::default();
    assert_eq!(
        scan.scan(wire, boundary - 1),
        Err(Limits::head_left(boundary - 1).over_head())
    );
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
mod tests {

    use super::*;

    /// A field line read the slow way, rule by rule: the line up to its LF,
    /// then the name, then the value.
    fn by_the_rules(input: &[u8]) -> Result<Option<(Field, usize)>, PeerError> {
        let Some(lf) = input.iter().position(|&b| b == b'\n') else {
            return Ok(None);
        };
        let line = input[..lf].strip_suffix(b"\r").ok_or(PeerError::BareLf)?;
        let ows = |b: &u8| matches!(b, b' ' | b'\t');
        let name = line.split(|&b| b == b':').next().unwrap();
        let bad_name = if line.first().is_some_and(ows) {
            Some(PeerError::ObsFold)
        } else if name.len() < line.len() && name.last().is_some_and(ows) {
            Some(PeerError::WhitespaceBeforeColon)
        } else if name.contains(&b'\r') {
            Some(PeerError::BareCr)
        } else if name.is_empty()
            || name.len() == line.len()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
        {
            Some(PeerError::InvalidHeaderName)
        } else {
            None
        };
        if let Some(error) = bad_name {
            return Err(error);
        }
        let mut value = name.len() + 1..line.len();
        while line[value.clone()].first().is_some_and(ows) {
            value.start += 1;
        }
        while line[value.clone()].last().is_some_and(ows) {
            value.end -= 1;
        }
        match line[value.clone()]
            .iter()
            .find(|&&b| b != b'\t' && (b < 0x20 || b == 0x7f))
        {
            Some(b'\r') => Err(PeerError::BareCr),
            Some(_) => Err(PeerError::InvalidHeaderValue),
            None => Ok(Some((
                Field {
                    name: Span::new(0, name.len()),
                    value: Span::new(value.start, value.end),
                },
                lf + 1,
            ))),
        }
    }

    /// What the scanner's two functions make of the line at the start of
    /// `input`.
    fn read_line(input: &[u8]) -> Result<Option<(Field, usize)>, PeerError> {
        let mut scan = 0;
        let end = find_line(input, 0, &mut scan, usize::MAX, || {
            Limits::new().over_head()
        })?;
        let seen = field_line(input, 0);
        let Some(end) = end else {
            assert!(!matches!(seen, FieldScan::Complete(..)), "{input:?}");
            return Ok(None);
        };
        let complete = complete_field(&input[..end + 2], 0);
        if let FieldScan::Complete(field, next) = seen {
            assert_eq!((next, complete), (end + 2, Ok(field)), "{input:?}");
        } else {
            assert!(complete.is_err(), "{input:?}");
        }
        complete.map(|field| Some((field, end + 2)))
    }

    /// Lines built from the bytes that decide field parsing, at random.
    fn random_lines(count: usize) -> Vec<Vec<u8>> {
        const BYTES: &[u8] = b"aZ09-!~:: \t\r\n\x00\x7f\x80\xff\"(,";
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // Mostly the shape a field line has (a name, a colon, a value), with
        // the deciding bytes mixed in now and then, so lines are both
        // accepted and refused.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "remainders of small lengths"
        )]
        let mut pick = move |plain: &[u8]| {
            if next() % 12 == 0 {
                BYTES[(next() % BYTES.len() as u64) as usize]
            } else {
                plain[(next() % plain.len() as u64) as usize]
            }
        };
        (0..count)
            .map(|i| {
                let mut line = Vec::new();
                for _ in 0..(i % 9) {
                    line.push(pick(b"abcXYZ019-_.!~"));
                }
                line.push(pick(b":"));
                for _ in 0..(i % 23) {
                    line.push(pick(b"  abc XYZ 019 ,;=/\"()[]{}"));
                }
                if i % 5 != 0 {
                    line.extend_from_slice(b"\r\n");
                }
                line
            })
            .collect()
    }

    #[test]
    fn test_field_line_agrees_with_the_rules() {
        let (mut accepted, mut refused) = (0, 0);
        for line in random_lines(300_000) {
            let expected = by_the_rules(&line);
            assert_eq!(read_line(&line), expected, "{line:?}");
            match expected {
                Ok(Some(_)) => accepted += 1,
                Ok(None) => {}
                Err(_) => refused += 1,
            }
        }
        assert!(
            accepted > 1_000 && refused > 1_000,
            "accepted {accepted}, refused {refused}"
        );
    }

    #[test]
    fn test_field_line_spans_and_error_precedence() {
        // An empty value sits where its whitespace ends, before the CR.
        for (line, value) in [
            (&b"X:\r\n"[..], 2..2),
            (b"X: \t \r\n", 5..5),
            (b"X:  a  b \t\r\n", 4..8),
            (b"X: a\tb\r\n", 3..6),
            (b"X: \x80\xff\t\r\n", 3..5),
        ] {
            let field = Field {
                name: Span::new(0, 1),
                value: Span::new(value.start, value.end),
            };
            assert_eq!(read_line(line), Ok(Some((field, line.len()))), "{line:?}");
            assert_eq!(
                by_the_rules(line),
                Ok(Some((field, line.len()))),
                "{line:?}"
            );
        }
        for (line, error) in [
            (&b" X\ry: v\r\n"[..], PeerError::ObsFold),
            (b"X\ry : v\r\n", PeerError::WhitespaceBeforeColon),
            (b"X \r\n", PeerError::InvalidHeaderName),
            (b"X\ry\r\n", PeerError::BareCr),
            (b"X!\x00\ry: v\r\n", PeerError::BareCr),
            (b"X!: \x00\ry\r\n", PeerError::InvalidHeaderValue),
            (b"X!: \r\x00y\r\n", PeerError::BareCr),
            (b"X@: a\rb\r\n", PeerError::InvalidHeaderName),
            (b"X: a\r\r\n", PeerError::BareCr),
            (b"X: a\n", PeerError::BareLf),
        ] {
            assert_eq!(read_line(line), Err(error), "{line:?}");
            assert_eq!(by_the_rules(line), Err(error), "{line:?}");
        }
        for line in [&b""[..], b"X", b"X:", b"X: a", b"X: a\r", b"X: a\rb"] {
            assert_eq!(read_line(line), Ok(None), "{line:?}");
        }
    }

    #[test]
    fn test_line_budget_decides_before_the_line_end_and_grammar() {
        // The LF is there, one byte past the budget: the budget decides,
        // before the bare LF does.
        let limits = Limits::new().try_with_max_field_line(6).unwrap();
        for (line, error) in [
            (&b"A: 1\r\n"[..], None),
            (b"A: 12\r\n", Some(limits.over_field_line())),
            (b"A: 123\n", Some(limits.over_field_line())),
            (b"A: 12\r", Some(limits.over_field_line())),
            (b"A: \x001\r\n", Some(limits.over_field_line())),
        ] {
            for first in 0..=line.len() {
                let mut s = HeadScanner::new();
                let mut result = Ok(Scan::Partial);
                for end in [first, line.len()] {
                    result = s.advance(&line[..end], &limits, HeadKind::Trailer, true);
                    if result.is_err() {
                        break;
                    }
                }
                assert_eq!(result.err(), error, "{line:?} at {first}");
            }
        }
    }

    #[test]
    fn test_upgrade_scanner_keeps_its_answer() {
        for (wire, max, error) in [
            (
                &b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
                30,
                Limits::head_left(30).over_head(),
            ),
            (
                b"GET /\r HTTP/1.1\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
                99,
                PeerError::BareCr,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX : b\r\nY: c\r\n\r\n",
                99,
                PeerError::WhitespaceBeforeColon,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX: a\rb",
                99,
                PeerError::BareCr,
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a\r\nX: a",
                28,
                Limits::head_left(28).over_head(),
            ),
            (
                b"GET / HTTP/1.1\r\n\r\nHost: a\r\n\r\n",
                99,
                PeerError::MissingHost,
            ),
        ] {
            let mut state = UpgradeHeadScan::default();
            let mut longer = wire.to_vec();
            for _ in 0..3 {
                assert_eq!(state.request(&longer, max).unwrap_err(), error, "{wire:?}");
                longer.extend_from_slice(b"\r\nHost: a\r\n\r\n");
            }
        }
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nHost: b\r\n\r\n";
        let mut state = UpgradeHeadScan::default();
        for _ in 0..3 {
            let Ok(crate::Parsed::Complete { head, len }) = state.request(wire, 99) else {
                panic!("a valid head");
            };
            assert_eq!((head.view().host(), len), (Some("a"), 27));
            // Too small a budget now refuses this call, not the head.
            assert_eq!(
                state.request(wire, 26).unwrap_err(),
                Limits::head_left(26).over_head()
            );
        }
    }

    /// A shorter buffer is another one: nothing that was read in the last counts.
    #[test]
    fn test_upgrade_scanner_starts_over_with_a_shorter_buffer() {
        const LONG: &[u8] = b"\r\nGET /long HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\nbehind it";
        const SHORT: &[u8] = b"GET /b HTTP/1.1\r\nHost: b\r\n\r\n";
        for first in SHORT.len() + 1..=LONG.len() {
            for second in 0..=SHORT.len() {
                let mut state = UpgradeHeadScan::default();
                let _ = state.request(&LONG[..first], 99).unwrap();
                let read = state.request(&SHORT[..second], 99).unwrap();
                assert_eq!(matches!(read, crate::Parsed::Partial), second < SHORT.len());
                let Ok(crate::Parsed::Complete { head, len }) = state.request(SHORT, 99) else {
                    panic!("a valid head, {first} {second}");
                };
                assert_eq!((head.view().path(), len), ("/b", SHORT.len()));
                assert_eq!(head.view().headers().len(), 1);
            }
        }
    }

    /// What is left can be less than what was read, and more again.
    #[test]
    fn test_upgrade_scanner_forgets_a_budget_below_what_was_read() {
        let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut state = UpgradeHeadScan::default();
        assert!(matches!(
            state.request(&wire[..20], 99),
            Ok(crate::Parsed::Partial)
        ));
        for max in [0, 1, 19] {
            assert_eq!(
                state.request(&wire[..20], max).unwrap_err(),
                Limits::head_left(max).over_head()
            );
        }
        assert!(matches!(
            state.request(wire, wire.len()),
            Ok(crate::Parsed::Complete { len, .. }) if len == wire.len()
        ));
    }

    /// The budget of the whole head is that of a response as well.
    #[cfg(feature = "client")]
    #[test]
    fn test_a_response_head_is_held_to_the_budget_of_the_whole() {
        let wire = b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n";
        let mut slots = [crate::FieldSpan::default(); 1];
        for (max, fits) in [(wire.len(), true), (wire.len() - 1, false)] {
            let limits = Limits::new().try_with_max_head_bytes(max).unwrap();
            let over = (!fits).then(|| limits.over_head());
            let read = crate::parse_response_head(wire, &limits, crate::Method::GET, &mut slots);
            assert_eq!(read.err(), over.map(crate::ParseError::Peer));
            let mut conn = crate::ClientConn::with_limits(limits);
            let get = crate::Request::get("/").header("host", "a");
            conn.send_request(&get, &mut Vec::new()).unwrap();
            assert_eq!(conn.feed(wire), wire.len());
            assert_eq!(conn.poll().err(), over);
        }
    }

    /// What a response head says depends on the method it answers; a refusal
    /// for one method says nothing about the scanned head.
    #[cfg(feature = "client")]
    #[test]
    fn test_upgrade_scanner_reads_a_complete_head_for_each_method() {
        use crate::Method;
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: bad\r\n\r\n";
        let mut state = UpgradeHeadScan::default();
        for _ in 0..2 {
            assert_eq!(
                state.response(wire, 99, Method::GET).unwrap_err(),
                PeerError::InvalidContentLength
            );
            assert!(matches!(
                state.response(wire, 99, Method::CONNECT),
                Ok(crate::Parsed::Complete { len, .. }) if len == wire.len()
            ));
        }
    }

    #[test]
    fn test_scan_whole_and_bytewise_agree() {
        // Whole input is read as it is found; one byte at a time, a line is
        // read only once its end is. Both must report the same fields and
        // errors.
        let heads: [&[u8]; 6] = [
            b"GET / HTTP/1.1\r\nHost: a\r\nX:  b  \r\nY:\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a\tb\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX : b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n X: b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nX: \x80\x81\r\n\r\n",
        ];
        let fields = |s: &HeadScanner| {
            s.fields
                .iter()
                .map(|f| (f.name, f.value))
                .collect::<Vec<_>>()
        };
        for head in heads {
            let mut whole = HeadScanner::new();
            let whole_result = whole.advance(head, &Limits::new(), HeadKind::Head, true);
            let mut split = HeadScanner::new();
            let mut split_result = Ok(Scan::Partial);
            for end in 1..=head.len() {
                split_result = split.advance(&head[..end], &Limits::new(), HeadKind::Head, true);
                if !matches!(split_result, Ok(Scan::Partial)) {
                    break;
                }
            }
            assert_eq!(whole_result, split_result, "{head:?}");
            assert_eq!(fields(&whole), fields(&split), "{head:?}");
        }
    }

    fn scan(msg: &[u8], kind: HeadKind) -> Result<(HeadScanner, usize), PeerError> {
        let mut s = HeadScanner::new();
        match s.advance(msg, &Limits::new(), kind, true)? {
            Scan::Done(n) => Ok((s, n)),
            Scan::Partial => Err(PeerError::UnexpectedEof),
        }
    }

    #[test]
    fn test_scanner_resumes_without_rescanning() {
        let mut msg = b"GET / HTTP/1.1\r\nHost: ".to_vec();
        msg.extend_from_slice(&[b'a'; 4096]);
        msg.extend_from_slice(b"\r\n\r\n");
        let mut s = HeadScanner::new();
        SEARCH_BYTES.with(|count| count.set(0));
        for end in 1..msg.len() {
            assert!(matches!(
                s.advance(&msg[..end], &Limits::new(), HeadKind::Head, true),
                Ok(Scan::Partial)
            ));
            // Only the newly arrived byte can enter the LF search.
            SEARCH_BYTES.with(|count| assert_eq!(count.get(), end));
        }
        assert!(matches!(
            s.advance(&msg, &Limits::new(), HeadKind::Head, true),
            Ok(Scan::Done(n)) if n == msg.len()
        ));
        assert_eq!(s.fields.len(), 1);
    }

    #[test]
    fn test_scanner_rejects_line_shapes() {
        let cases: &[(&[u8], PeerError)] = &[
            (b"GET / HTTP/1.1\nHost: a\r\n\r\n", PeerError::BareLf),
            (b"GET / HTTP/1.1\r\n Host: a\r\n\r\n", PeerError::ObsFold),
            (
                b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
                PeerError::WhitespaceBeforeColon,
            ),
            (
                b"GET / HTTP/1.1\r\nHost\r\n\r\n",
                PeerError::InvalidHeaderName,
            ),
            (
                b"GET / HTTP/1.1\r\n: a\r\n\r\n",
                PeerError::InvalidHeaderName,
            ),
            (b"GET / HTTP/1.1\r\nHo\rst: a\r\n\r\n", PeerError::BareCr),
            (b"GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n", PeerError::BareCr),
            (b"GET /\r HTTP/1.1\r\n\r\n", PeerError::BareCr),
            (
                b"GET / HTTP/1.1\r\nHost: a\x00\r\n\r\n",
                PeerError::InvalidHeaderValue,
            ),
        ];
        for (msg, err) in cases {
            assert_eq!(scan(msg, HeadKind::Head).err(), Some(*err), "{msg:?}");
        }
    }

    #[test]
    fn test_a_head_starts_with_its_start_line() {
        let error = scan(b"\r\nGET / HTTP/1.1\r\n\r\n", HeadKind::Head).err();
        assert_eq!(error, Some(PeerError::InvalidStartLine));
        // What is taken off before it is whole empty lines, once, and only
        // while there is no start line.
        let mut s = HeadScanner::new();
        let limits = Limits::new();
        for (msg, empty) in [
            (&b""[..], 0),
            (b"\r", 0),
            (b"\r\n\r\n\r", 4),
            (b"\r\nG\r\n", 2),
            (b"G\r\n", 0),
        ] {
            assert_eq!(s.skip_empty_lines(msg, &limits), empty, "{msg:?}");
            let left = s.advance(&msg[empty..], &limits, HeadKind::Head, true);
            assert_eq!(left, Ok(Scan::Partial), "{msg:?}");
        }
        assert_eq!((s.start_line(), s.lines.skipped), (1, 6));
        assert_eq!(s.skip_empty_lines(b"\r\n", &limits), 0);
    }

    /// The upgrade scanner's answers count the empty lines before a request,
    /// and none of them depends on what it was asked before.
    #[test]
    fn test_upgrade_scanner_with_empty_lines_before_a_request() {
        let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n\x81\x80";
        let whole = wire.len() - 2;
        let mut state = UpgradeHeadScan::default();
        for end in 0..=wire.len() {
            match state.request(&wire[..end], whole).unwrap() {
                crate::Parsed::Complete { head, len } => {
                    assert!(end >= whole);
                    assert_eq!(len, whole);
                    assert_eq!(head.view().raw().bytes(), &wire[2..whole]);
                }
                crate::Parsed::Partial => assert!(end < whole),
            }
        }
        // Too small a budget now refuses this call, not the head.
        for max in [whole - 2, whole - 1] {
            assert_eq!(
                state.request(wire, max).unwrap_err(),
                Limits::head_left(max).over_head()
            );
        }
        assert!(matches!(
            state.request(wire, whole),
            Ok(crate::Parsed::Complete { len, .. }) if len == whole
        ));
        let mut state = UpgradeHeadScan::default();
        assert_eq!(
            state.request(wire, whole - 1).unwrap_err(),
            Limits::head_left(whole - 1).over_head()
        );
        // A bare CR is refused at the next byte behind an empty line too.
        let mut state = UpgradeHeadScan::default();
        assert!(matches!(
            state.request(b"\r", 99),
            Ok(crate::Parsed::Partial)
        ));
        assert_eq!(
            state.request(b"\r\n\rX", 99).unwrap_err(),
            PeerError::BareCr
        );
        let mut state = UpgradeHeadScan::default();
        assert_eq!(
            state.request(b"\r\n", 1).unwrap_err(),
            Limits::head_left(1).over_head()
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn test_upgrade_scanner_refuses_an_empty_line_before_a_response_only() {
        use crate::Method;
        let request = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
        for first in [0, 1, 2, 9, request.len()] {
            let mut state = UpgradeHeadScan::default();
            for end in [first, request.len()] {
                let error = state.response(&request[..end], 99, Method::GET).err();
                assert_eq!(error, (end > 1).then_some(PeerError::InvalidStartLine));
                assert_eq!(
                    matches!(
                        state.request(&request[..end], 99),
                        Ok(crate::Parsed::Complete { .. })
                    ),
                    end == request.len()
                );
            }
        }
        // A scan that was refused stays refused, for the same reason.
        let mut state = UpgradeHeadScan::default();
        for (bytes, max) in [(&b"\r"[..], 1), (b"\r\n", 99)] {
            assert_eq!(
                state.response(bytes, max, Method::GET).unwrap_err(),
                Limits::head_left(1).over_head()
            );
        }
        // The whole head has a budget, and it decides before a bare CR does.
        assert_eq!(
            UpgradeHeadScan::default()
                .response(b"HTTP/1.1 101 X\r\nX: abc\rZ", 24, Method::GET)
                .unwrap_err(),
            Limits::head_left(24).over_head()
        );
    }

    /// Empty lines use up the budgets of the request line and of the whole
    /// head. The error is that of whichever runs out first, at the byte where
    /// it does.
    #[test]
    fn test_empty_lines_count_against_both_budgets() {
        const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let limits = |start, whole| {
            Limits::new()
                .try_with_max_start_line(start)
                .unwrap()
                .try_with_max_head_bytes(whole)
                .unwrap()
        };
        let lines = "\r\n".repeat(12);
        for (start, whole, wire, at, answer) in [
            (16, 99, &lines[..14], 15, Ok(0)),
            (
                16,
                99,
                &lines[..16],
                16,
                Err(limits(16, 99).over_start_line()),
            ),
            (17, 99, &lines[..16], 17, Ok(0)),
            (
                17,
                99,
                &lines[..17],
                17,
                Err(limits(17, 99).over_start_line()),
            ),
            (
                17,
                99,
                &[&lines[..16], "\n"].concat(),
                17,
                Err(PeerError::BareLf),
            ),
            (24, 24, &lines, 24, Err(limits(24, 24).over_start_line())),
            (32, 24, &lines, 24, Err(limits(32, 24).over_head())),
            (18, 99, &["\r\n", GET].concat(), 29, Ok(29)),
            (
                17,
                99,
                &["\r\n", GET].concat(),
                17,
                Err(limits(17, 99).over_start_line()),
            ),
            (99, 29, &["\r\n", GET].concat(), 29, Ok(29)),
            (
                99,
                28,
                &["\r\n", GET].concat(),
                28,
                Err(limits(99, 28).over_head()),
            ),
        ] {
            let (limits, wire) = (limits(start, whole), wire.as_bytes());
            // Whole, at every cut, and one byte at a time.
            let mut arrivals: Vec<Vec<usize>> =
                (0..=wire.len()).map(|cut| vec![cut, wire.len()]).collect();
            arrivals.push((0..=wire.len()).collect());
            for ends in arrivals {
                let mut s = HeadScanner::new();
                let mut pos = 0;
                for end in ends {
                    pos += s.skip_empty_lines(&wire[pos..end], &limits);
                    let got = s
                        .advance(&wire[pos..end], &limits, HeadKind::Head, true)
                        .map(|scan| match scan {
                            Scan::Done(len) => pos + len,
                            Scan::Partial => 0,
                        });
                    let wanted = if end < at { Ok(0) } else { answer };
                    assert_eq!(got, wanted, "{start} {whole} {wire:?} {end}");
                    if end >= at {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn test_scanner_enforces_limits_at_boundaries() {
        let limits = Limits::new().try_with_max_start_line(16).unwrap();
        // "GET / HTTP/1.1\r\n" is exactly 16 bytes.
        let mut s = HeadScanner::new();
        assert!(
            s.advance(b"GET / HTTP/1.1\r\n\r\n", &limits, HeadKind::Head, true)
                .is_ok()
        );
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(b"GET /a HTTP/1.1\r\n\r\n", &limits, HeadKind::Head, true)
                .err(),
            Some(limits.over_start_line())
        );
        // Partial input already at the budget fails without waiting for LF.
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(b"GET /aaaaaaaaaaaa", &limits, HeadKind::Head, true)
                .err(),
            Some(limits.over_start_line())
        );

        let limits = Limits::new().try_with_max_headers(1).unwrap();
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(
                b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n",
                &limits,
                HeadKind::Head,
                true
            )
            .err(),
            Some(limits.over_headers())
        );

        // "A: 1\r\n" is 6 bytes; with 8 the final CRLF still fits.
        let limits = Limits::new().try_with_max_header_bytes(8).unwrap();
        let mut s = HeadScanner::new();
        assert!(
            s.advance(
                b"GET / HTTP/1.1\r\nA: 1\r\n\r\n",
                &limits,
                HeadKind::Head,
                true
            )
            .is_ok()
        );
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(
                b"GET / HTTP/1.1\r\nA: 12\r\nB: 1\r\n\r\n",
                &limits,
                HeadKind::Head,
                true
            )
            .err(),
            Some(limits.over_header_bytes())
        );
    }
}
