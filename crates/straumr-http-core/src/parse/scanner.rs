//! Incremental scanning of message heads.
//!
//! The scanner finds one CRLF-terminated line at a time and remembers where
//! it stopped searching, so head parsing is linear in the length of the input
//! it takes no matter how that is split: a byte is searched for the line's end
//! once and read as part of its line at most twice. Each line is fully
//! validated when it completes; field positions are stored as offsets from the
//! start of the head so it can be read back without copying.

use crate::{
    HttpRule, Limits, ParseError,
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
/// assert_eq!(method.get(head), Some(&b"GET"[..]));
/// assert_eq!(method.len(), 3);
/// // Out of range, as in another head.
/// assert_eq!(Span { start: 10, end: 99 }.get(head), None);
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
        // Parser limits bound incoming heads. FieldLines checks outgoing offsets
        // against u32::MAX before appending each field.
        Self {
            start: start as u32,
            end: end as u32,
        }
    }

    /// The bytes of `head` the span covers; `None` when the span lies
    /// outside `head` or is reversed, so it is not one of this head.
    ///
    /// # Examples
    ///
    /// ```
    /// let span = straumr_http_core::Span { start: 4, end: 5 };
    /// assert_eq!(span.get(b"GET / HTTP/1.1"), Some(&b"/"[..]));
    /// ```
    #[inline]
    #[must_use]
    pub fn get<'b>(&self, head: &'b [u8]) -> Option<&'b [u8]> {
        head.get(self.start as usize..self.end as usize)
    }

    /// The bytes of `head`, the one that this span was made for. With any other
    /// this panics: a field without its name would be a field that nobody
    /// obeys, a `Content-Length` too.
    #[inline]
    pub(crate) fn of<'b>(&self, head: &'b [u8]) -> &'b [u8] {
        &head[self.start as usize..self.end as usize]
    }

    /// The method, target or field name that a validated head has here.
    #[inline]
    pub(crate) fn text<'b>(&self, head: &'b [u8]) -> &'b str {
        std::str::from_utf8(self.of(head)).expect("validated ASCII text")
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
/// assert_eq!(host.name.get(raw.bytes()), Some(&b"Host"[..]));
/// assert_eq!(host.value.get(raw.bytes()), Some(&b"a"[..]));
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
    fields.retain(|f| !is_trailer_forbidden(f.name.of(head)));
}

/// Where scanned field records go: the connection's reusable vector, a
/// caller's slice (the stateless parsers, which allocate nothing), or
/// nowhere (trailers that are validated and discarded).
pub(crate) trait FieldSink {
    /// Why a scan fails into this sink: over the message, or over the sink.
    type Error: From<HttpRule>;
    fn put(&mut self, field: Field) -> Result<(), Self::Error>;
}

impl FieldSink for Vec<Field> {
    type Error = HttpRule;
    #[inline]
    fn put(&mut self, field: Field) -> Result<(), HttpRule> {
        self.push(field);
        Ok(())
    }
}

/// Validates fields without keeping them.
pub(crate) struct Discard;

impl FieldSink for Discard {
    type Error = HttpRule;
    #[inline]
    fn put(&mut self, _field: Field) -> Result<(), HttpRule> {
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

    /// The records that were written.
    fn written(self) -> &'s [Field] {
        &self.slots[..self.len]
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
///
/// It resumes within the input, or panics. The budget can be used up before
/// that point, if it is less than in the call before.
pub(crate) fn find_line(
    msg: &[u8],
    line_start: usize,
    scan: &mut usize,
    budget: usize,
    too_long: impl FnOnce() -> HttpRule,
) -> Result<Option<usize>, HttpRule> {
    let limit = line_start.saturating_add(budget);
    let from = (*scan).max(line_start);
    let rest = &msg[from..];
    let Some(left) = limit.checked_sub(from) else {
        return Err(too_long());
    };
    let hay = &rest[..rest.len().min(left)];
    #[cfg(test)]
    SEARCH_BYTES.with(|count| count.set(count.get() + hay.len()));
    match find_byte(b'\n', hay) {
        Some(i) => {
            let lf = from + i;
            if lf == line_start || msg.get(lf - 1) != Some(&b'\r') {
                return Err(HttpRule::BareLf);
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

/// A completed scan borrows its bytes and index for the same lifetime.
#[derive(Clone, Copy)]
pub(crate) struct ScannedHead<'a> {
    bytes: &'a [u8],
    fields: &'a [Field],
    start_line: usize,
}
impl<'a> ScannedHead<'a> {
    pub(crate) fn bytes(self) -> &'a [u8] {
        self.bytes
    }
    pub(crate) fn fields(self) -> &'a [Field] {
        self.fields
    }
    pub(crate) fn start(self) -> usize {
        self.start_line
    }
}
impl LineScan {
    /// The head that was scanned to its end, from the start of `msg`, where it
    /// was, with the `fields` that were stored. How long it is the scan alone
    /// knows. A scan that has not ended, or other fields, would give a head that
    /// nobody sent, so either panics in every build.
    pub(crate) fn finished<'a>(&self, msg: &'a [u8], fields: &'a [Field]) -> ScannedHead<'a> {
        let start_line = self.start_line.expect("a scanned start line");
        assert_eq!(self.scan, self.line_start, "a line is still open");
        assert_eq!(self.section.count, fields.len(), "every field is stored");
        assert_eq!(
            start_line + self.section.used() + 4,
            self.line_start,
            "the blank line ends the head"
        );
        ScannedHead {
            bytes: &msg[..self.line_start],
            fields,
            start_line,
        }
    }

    /// Reads the head at the start of `msg` at once, with its fields in `slots`,
    /// or gives `None` if it does not end there.
    pub(crate) fn read_into<'a>(
        mut self,
        msg: &'a [u8],
        limits: &Limits,
        slots: &'a mut [Field],
    ) -> Result<Option<ScannedHead<'a>>, ParseError> {
        let mut sink = SliceSink::new(slots);
        Ok(
            match self.advance(msg, limits, HeadKind::Head, &mut sink)? {
                Scan::Partial => None,
                Scan::Done(_) => Some(self.finished(msg, sink.written())),
            },
        )
    }
}
impl HeadScanner {
    /// Reads on in the head at the start of `msg`, the bytes from there to the
    /// end of input, and gives it once all of it is there.
    pub(crate) fn read_head<'a>(
        &'a mut self,
        msg: &'a [u8],
        limits: &Limits,
    ) -> Result<Option<ScannedHead<'a>>, HttpRule> {
        Ok(match self.advance(msg, limits, HeadKind::Head)? {
            Scan::Partial => None,
            Scan::Done(_) => Some(self.lines.finished(msg, &self.fields)),
        })
    }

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
        self.lines.section.count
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
    /// Keep the index, including on an incremental read.
    #[inline]
    pub(crate) fn advance(
        &mut self,
        msg: &[u8],
        limits: &Limits,
        kind: HeadKind,
    ) -> Result<Scan, HttpRule> {
        self.lines.advance(msg, limits, kind, &mut self.fields)
    }

    /// Only trailers may be validated without retaining their fields.
    pub(crate) fn discard_trailers(
        &mut self,
        msg: &[u8],
        limits: &Limits,
    ) -> Result<Scan, HttpRule> {
        self.lines
            .advance(msg, limits, HeadKind::Trailer, &mut Discard)
    }
}

use crate::limits::section::{SectionBudget, start_budget};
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
    section: SectionBudget,
}

impl LineScan {
    pub(crate) fn scanned(&self) -> usize {
        self.scan
    }
    pub(crate) fn skipped(&self) -> usize {
        self.skipped
    }

    pub(crate) const fn new() -> Self {
        Self {
            scan: 0,
            line_start: 0,
            start_line: None,
            skipped: 0,
            section: SectionBudget::EMPTY,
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
            && !self.advance_start_line(msg, limits)?
        {
            return Ok(Scan::Partial);
        }
        let base = (kind == HeadKind::Head)
            .then(|| self.skipped + self.start_line.expect("a scanned start line") + b"\r\n".len());
        loop {
            let allowance = self.section.allowance(limits, base);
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
            let (field, next) = if let FieldScan::Complete(field, next) = seen {
                (Ok(field), next)
            } else {
                let too_long = || HttpRule::from(allowance.over);
                let Some(end) = find_line(msg, start, &mut self.scan, budget, too_long)? else {
                    return Ok(Scan::Partial);
                };
                if end == start {
                    self.step_over(end + 2);
                    return Ok(Scan::Done(end + 2));
                }
                // Where a line that is read ends the reader says, also if the
                // bytes that were searched before are others now.
                match complete_field(&msg[..end + 2], start) {
                    Ok((field, next)) => (Ok(field), next),
                    Err(error) => (Err(error), end + 2),
                }
            };
            // Every field line must leave room for the blank line that ends
            // the section, so the section as a whole fits the budget.
            self.section
                .admit(limits, base, next - start)
                .map_err(HttpRule::from)?;
            sink.put(field?)?;

            self.step_over(next);
        }
    }

    /// Reads the start line. Returns whether it is complete.
    fn advance_start_line(&mut self, msg: &[u8], limits: &Limits) -> Result<bool, HttpRule> {
        let allowance = start_budget(limits, self.skipped);
        let budget = allowance.left;
        let too_long = || HttpRule::from(allowance.over);
        let Some(end) = find_line(msg, 0, &mut self.scan, budget, too_long)? else {
            return Ok(false);
        };
        let line = &msg[..end];
        if line.is_empty() {
            return Err(HttpRule::InvalidStartLine);
        }
        if find_byte(b'\r', line).is_some() {
            return Err(HttpRule::BareCr);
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
    let line = &msg[start..];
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

/// Reads a field line that ends in `msg`, which ends with a CR LF, and gives the
/// offset behind it. Names the rule it breaks when it is refused.
#[inline(never)]
fn complete_field(msg: &[u8], start: usize) -> Result<(Field, usize), HttpRule> {
    match field_line(msg, start) {
        FieldScan::Complete(field, next) => Ok((field, next)),
        FieldScan::BadValue(first) => Err(field_value_error(first).into()),
        // A line that ends in CR LF is never incomplete.
        FieldScan::BadName | FieldScan::Incomplete => {
            Err(field_name_error(&msg[start..msg.len() - 2]))
        }
    }
}

/// Why a line (without its CR LF) that does not start with a token and a
/// colon is refused.
#[cold]
fn field_name_error(line: &[u8]) -> HttpRule {
    let colon = find_byte(b':', line);
    let name = &line[..colon.unwrap_or(line.len())];
    if line.first().is_some_and(|&b| is_ows(b)) {
        HttpRule::ObsFold
    } else if colon.is_some() && name.last().is_some_and(|&b| is_ows(b)) {
        HttpRule::WhitespaceBeforeColon
    } else if find_byte(b'\r', name).is_some() {
        HttpRule::BareCr
    } else {
        HttpRule::InvalidHeaderName
    }
}

#[cfg(test)]
mod tests;
