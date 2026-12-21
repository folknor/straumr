//! Incremental scanning of message heads.
//!
//! The scanner finds one CRLF-terminated line at a time and remembers where
//! it stopped searching, so input that arrives one byte at a time is still
//! examined once: head parsing is linear in the head's length no matter how
//! it is split. Each line is fully validated when it completes; field
//! positions are stored as offsets from the message start so the head can be
//! read back without copying.

use alloc::vec::Vec;

use crate::{
    Limits, PeerError,
    grammar::{check_field_value, is_ows, is_tchar, is_token, printable_run, trim_ows},
    memchr::find_byte,
};

/// A byte range of a message head: `start..end`, as offsets into
/// [`RawHead::bytes`](crate::RawHead::bytes) (or into the input of a
/// stateless parser).
///
/// Offsets are `u32` because the head and trailer budgets in [`Limits`]
/// are each capped at 16 MiB, so
/// [`Limits::buffer_capacity`](crate::Limits::buffer_capacity) stays far
/// below `u32::MAX`; body bytes are counted in `u64` and never indexed.
/// Spans stay valid when the head
/// bytes are moved or copied, which is what makes a head cheap to copy into
/// a passport ([`crate::RequestHead::copy_into`]).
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
    pub fn get<'b>(&self, head: &'b [u8]) -> &'b [u8] {
        head.get(self.start as usize..self.end as usize)
            .unwrap_or(&[])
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

/// Removes the fields a trailer section may not carry and a recipient
/// could act on if it merged them into the head: framing
/// (`content-length`, `transfer-encoding`) and routing (`host`), RFC 9110
/// section 6.5.1. They never frame the message here; dropping them keeps a
/// proxy or an application from relaying or merging them.
pub(crate) fn drop_forbidden_trailers(head: &[u8], fields: &mut Vec<Field>) {
    fields.retain(|f| {
        let name = f.name.get(head);
        !(name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"host"))
    });
}

/// Where scanned field records go: the connection's reusable vector, a
/// caller's slice (the stateless parsers, which allocate nothing), or
/// nowhere (trailers that are validated and discarded).
pub(crate) trait FieldSink {
    fn put(&mut self, field: Field) -> Result<(), PeerError>;
}

impl FieldSink for Vec<Field> {
    #[inline]
    fn put(&mut self, field: Field) -> Result<(), PeerError> {
        self.push(field);
        Ok(())
    }
}

/// Validates fields without keeping them.
pub(crate) struct Discard;

impl FieldSink for Discard {
    #[inline]
    fn put(&mut self, _field: Field) -> Result<(), PeerError> {
        Ok(())
    }
}

/// Fills a caller's slice; a field that does not fit is `TooManyHeaders`.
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
    #[inline]
    fn put(&mut self, field: Field) -> Result<(), PeerError> {
        let slot = self
            .slots
            .get_mut(self.len)
            .ok_or(PeerError::TooManyHeaders)?;
        *slot = field;
        self.len += 1;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeadKind {
    Request,
    #[cfg(any(test, feature = "client"))]
    Response,
    Trailer,
    Upgrade,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Scan {
    Partial,
    /// The head is complete; the value is its length including the blank line.
    Done(usize),
}

/// Finds the next CRLF-terminated line starting at `line_start`, resuming
/// the search at `*scan`. Returns the end of the line content (the index of
/// its CR). `budget` bounds the line length including CRLF.
pub(crate) fn find_line(
    msg: &[u8],
    line_start: usize,
    scan: &mut usize,
    budget: usize,
    too_long: PeerError,
) -> Result<Option<usize>, PeerError> {
    let from = (*scan).max(line_start);
    let hay = msg.get(from..).unwrap_or(&[]);
    match find_byte(b'\n', hay) {
        Some(i) => {
            let lf = from + i;
            if lf + 1 - line_start > budget {
                return Err(too_long);
            }
            if lf == line_start || msg.get(lf - 1) != Some(&b'\r') {
                return Err(PeerError::BareLf);
            }
            *scan = lf + 1;
            Ok(Some(lf - 1))
        }
        None => {
            *scan = msg.len();
            if msg.len().saturating_sub(line_start) >= budget {
                Err(too_long)
            } else {
                Ok(None)
            }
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

    pub(crate) fn start_line(&self) -> Span {
        self.lines.start_line()
    }

    /// Scans `msg` (the bytes from the message start to the end of input).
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

/// The line-by-line state of a head scan: where the search stopped and
/// what has been counted. Shared by the connections and the stateless
/// parsers; the fields go to a [`FieldSink`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct LineScan {
    scan: usize,
    line_start: usize,
    start_line: Option<Span>,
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

    pub(crate) fn start_line(&self) -> Span {
        self.start_line.unwrap_or_default()
    }

    /// Scans `msg` (the bytes from the message start to the end of input),
    /// handing each validated field to `sink`.
    pub(crate) fn advance<S: FieldSink>(
        &mut self,
        msg: &[u8],
        limits: &Limits,
        kind: HeadKind,
        sink: &mut S,
    ) -> Result<Scan, PeerError> {
        let (section_bytes, section_fields) = if kind == HeadKind::Trailer {
            (limits.max_trailer_bytes(), limits.max_trailer_fields())
        } else {
            (limits.max_header_bytes(), limits.max_headers())
        };
        loop {
            let in_start = kind != HeadKind::Trailer && self.start_line.is_none();
            let (budget, too_long) = if in_start {
                (
                    limits.max_start_line().saturating_sub(self.skipped),
                    PeerError::StartLineTooLong,
                )
            } else {
                // One line may not exceed the field-line budget, nor what is
                // left of the section; whichever is smaller decides the error.
                let section = section_bytes.saturating_sub(self.field_bytes);
                if limits.max_field_line() < section {
                    (limits.max_field_line(), PeerError::FieldLineTooLong)
                } else {
                    (section, PeerError::HeadersTooLarge)
                }
            };
            // Count from the start of this message, including skipped CRLFs.
            // A separate line limit wins a tie. Never scan into a body or
            // pipeline beyond the combined budget, even on the fast path.
            let (budget, too_long, msg) = if matches!(kind, HeadKind::Request | HeadKind::Upgrade) {
                let cap = limits.max_head_bytes();
                let left = cap.saturating_sub(self.line_start);
                let msg = &msg[..msg.len().min(cap)];
                if left < budget {
                    (left, PeerError::HeadersTooLarge, msg)
                } else {
                    (budget, too_long, msg)
                }
            } else {
                (budget, too_long, msg)
            };
            // The common field line in one pass. Anything else, and a line
            // whose search already began on earlier input, takes the general
            // path below, which decides exactly as it always has.
            if !in_start
                && self.scan <= self.line_start
                && let Some((field, next)) = fast_field(msg, self.line_start)
            {
                let line_len = next - self.line_start;
                if line_len <= budget {
                    self.scan = next;
                    self.line_start = next;
                    self.field_bytes += line_len;
                    if self.field_bytes + 2 > section_bytes {
                        return Err(PeerError::HeadersTooLarge);
                    }
                    if self.count >= section_fields {
                        return Err(PeerError::TooManyHeaders);
                    }
                    self.count += 1;
                    sink.put(field)?;
                    continue;
                }
            }
            let Some(end) = find_line(msg, self.line_start, &mut self.scan, budget, too_long)?
            else {
                return Ok(Scan::Partial);
            };
            let start = self.line_start;
            let line = msg.get(start..end).unwrap_or(&[]);
            let line_len = self.scan - start;
            self.line_start = self.scan;

            if in_start {
                if line.is_empty() {
                    if kind == HeadKind::Request {
                        // RFC 9112 section 2.2: ignore empty lines before the
                        // request line. They count against its budget.
                        self.skipped += line_len;
                        continue;
                    }
                    return Err(PeerError::InvalidStartLine);
                }
                if find_byte(b'\r', line).is_some() {
                    return Err(PeerError::BareCr);
                }
                self.start_line = Some(Span::new(start, end));
                continue;
            }
            if line.is_empty() {
                return Ok(Scan::Done(self.scan));
            }
            self.field_bytes += line_len;
            // Every field line must leave room for the blank line that ends
            // the section, so the section as a whole fits the budget.
            if self.field_bytes + 2 > section_bytes {
                return Err(PeerError::HeadersTooLarge);
            }
            if self.count >= section_fields {
                return Err(PeerError::TooManyHeaders);
            }
            let field = parse_field(line, start)?;
            self.count += 1;
            sink.put(field)?;
        }
    }
}

/// Incremental HTTP/1 head parser for protocol upgrades. The caller
/// appends to the same buffer until completion and starts a new parser for
/// the next head. Leading blank lines and obsolete folding are errors.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpgradeHeadScan {
    lines: LineScan,
    fields: UpgradeFields,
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
    /// framing. The byte budget includes the terminating blank line.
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
        let head = crate::ParsedRequest::interpret(
            &bytes[..len],
            self.lines.start_line(),
            self.fields.fields(),
            &limits,
        )?;
        Ok(crate::Parsed::Complete { head, len })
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

    fn scan(
        &mut self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<Option<(usize, Limits)>, PeerError> {
        if max_bytes == 0 || bytes.len().min(max_bytes) < self.lines.scan {
            return Err(PeerError::HeadersTooLarge);
        }
        // The request parser has room for the HTTP/2 preface. An upgrade
        // caller can specify a smaller budget, enforced by the input slice.
        let parser_budget = max_bytes.clamp(24, crate::limits::HARD_CAP);
        let limits = Limits::new()
            .with_max_body(crate::BodyLimit(u64::MAX))
            .try_with_max_start_line(parser_budget)
            .and_then(|limits| limits.try_with_max_header_bytes(parser_budget))
            .and_then(|limits| limits.try_with_max_field_line(parser_budget))
            .and_then(|limits| limits.try_with_max_headers(max_bytes.min(65_536)))
            .and_then(|limits| {
                limits.try_with_max_head_bytes(max_bytes.clamp(24, 2 * crate::limits::HARD_CAP))
            })
            .map_err(|_| PeerError::HeadersTooLarge)?;
        let at_budget = bytes.len() >= max_bytes;
        let bytes = &bytes[..bytes.len().min(max_bytes)];
        let from = self.lines.scan.saturating_sub(1);
        match self
            .lines
            .advance(bytes, &limits, HeadKind::Upgrade, &mut self.fields)?
        {
            Scan::Done(len) => Ok(Some((len, limits))),
            Scan::Partial => {
                // Refuse a bare CR as soon as its following byte arrives.
                if bytes
                    .get(from..self.lines.scan)
                    .unwrap_or_default()
                    .windows(2)
                    .any(|w| w[0] == b'\r' && w[1] != b'\n')
                {
                    return Err(PeerError::BareCr);
                }
                if at_budget {
                    return Err(PeerError::HeadersTooLarge);
                }
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
#[test]
fn test_shared_upgrade_scanner_advances_once_per_byte() {
    let mut wire = alloc::vec::Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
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
        Err(PeerError::HeadersTooLarge)
    );
}

/// Validates one field line (`line` starts at offset `base` in the head).
// Forced inline: the scanner is compiled once per field sink, and without
// it this per-field call stays out of line (about 8% on the head
// benchmark, 12% on client response parsing).
#[inline(always)]
fn parse_field(line: &[u8], base: usize) -> Result<Field, PeerError> {
    if line.first().is_some_and(|&b| is_ows(b)) {
        return Err(PeerError::ObsFold);
    }
    let Some(colon) = find_byte(b':', line) else {
        return Err(if find_byte(b'\r', line).is_some() {
            PeerError::BareCr
        } else {
            PeerError::InvalidHeaderName
        });
    };
    let name = &line[..colon];
    if name.last().is_some_and(|&b| is_ows(b)) {
        return Err(PeerError::WhitespaceBeforeColon);
    }
    if !is_token(name) {
        return Err(if find_byte(b'\r', name).is_some() {
            PeerError::BareCr
        } else {
            PeerError::InvalidHeaderName
        });
    }
    let raw = &line[colon + 1..];
    let lead = raw.iter().take_while(|&&b| is_ows(b)).count();
    let value = trim_ows(raw);
    check_field_value(value)?;
    let value_start = base + colon + 1 + lead;
    Ok(Field {
        name: Span::new(base, base + colon),
        value: Span::new(value_start, value_start + value.len()),
    })
}

/// The common field line in one pass, the way it nearly always arrives: a
/// token name, a colon, spaces, a value of printable ASCII, and CR LF, all
/// in `msg` from `start`. Returns the field and the offset after its LF.
///
/// `None` for anything else (a tab, obs-text, a control byte, a bare CR or
/// LF, a fold, a missing colon) and for a line not yet complete: the caller
/// then takes the general path from the line's start, which accepts and
/// refuses exactly as before. On every line this accepts, the general path
/// gives the same field (`tests` below and the fuzz targets check it).
#[inline(always)]
fn fast_field(msg: &[u8], start: usize) -> Option<(Field, usize)> {
    let line = msg.get(start..)?;
    let colon = line.iter().position(|&b| !is_tchar(b))?;
    if colon == 0 || line[colon] != b':' {
        return None;
    }
    let mut value = colon + 1;
    while line.get(value) == Some(&b' ') {
        value += 1;
    }
    let cr = value + printable_run(&line[value..]);
    if line.get(cr) != Some(&b'\r') || line.get(cr + 1) != Some(&b'\n') {
        return None;
    }
    let mut value_end = cr;
    while value_end > value && line[value_end - 1] == b' ' {
        value_end -= 1;
    }
    Some((
        Field {
            name: Span::new(start, start + colon),
            value: Span::new(start + value, start + value_end),
        },
        start + cr + 2,
    ))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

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
        // the deciding bytes mixed in now and then, so lines land on both
        // sides of what the fast path accepts.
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
    fn test_fast_field_agrees_with_the_general_path() {
        let mut fast = 0;
        for line in random_lines(300_000).into_iter().chain([
            b"Host: a\r\n".to_vec(),
            b"X:\r\n".to_vec(),
            b"X:   \r\n".to_vec(),
            b"X:  a  b  \r\n".to_vec(),
            b"X: a\tb\r\n".to_vec(),
            b"X: a\r".to_vec(),
            b"X: a\n".to_vec(),
            b" X: a\r\n".to_vec(),
            b"X : a\r\n".to_vec(),
            b"X: \x80\r\n".to_vec(),
            b"X: a\rb\r\n".to_vec(),
        ]) {
            let Some((field, next)) = fast_field(&line, 0) else {
                continue;
            };
            fast += 1;
            // The general path on the same line: the LF it finds, then the
            // field it parses.
            let lf = find_byte(b'\n', &line).expect("an accepted line has an LF");
            assert_eq!(next, lf + 1, "{line:?}");
            assert_eq!(line[lf - 1], b'\r', "{line:?}");
            assert_eq!(parse_field(&line[..lf - 1], 0), Ok(field), "{line:?}");
        }
        assert!(fast > 1_000, "the fast path accepted only {fast} lines");
    }

    #[test]
    fn test_scan_with_and_without_the_fast_path_agree_at_every_split() {
        // Whole input takes the fast path; one byte at a time cannot (a
        // line is never complete when its search starts), so it exercises
        // the general path. Both must report the same fields and errors.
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
            let whole_result = whole.advance(head, &Limits::new(), HeadKind::Request, true);
            let mut split = HeadScanner::new();
            let mut split_result = Ok(Scan::Partial);
            for end in 1..=head.len() {
                split_result = split.advance(&head[..end], &Limits::new(), HeadKind::Request, true);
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
        let msg = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut s = HeadScanner::new();
        for end in 1..msg.len() {
            assert!(matches!(
                s.advance(&msg[..end], &Limits::new(), HeadKind::Request, true),
                Ok(Scan::Partial)
            ));
        }
        assert!(matches!(
            s.advance(msg, &Limits::new(), HeadKind::Request, true),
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
            assert_eq!(scan(msg, HeadKind::Request).err(), Some(*err), "{msg:?}");
        }
    }

    #[test]
    fn test_scanner_skips_leading_empty_lines_for_requests_only() {
        assert!(scan(b"\r\n\r\nGET / HTTP/1.1\r\n\r\n", HeadKind::Request).is_ok());
        assert_eq!(
            scan(b"\r\nHTTP/1.1 200 OK\r\n\r\n", HeadKind::Response).err(),
            Some(PeerError::InvalidStartLine)
        );
    }

    #[test]
    fn test_scanner_enforces_limits_at_boundaries() {
        let limits = Limits::new().try_with_max_start_line(16).unwrap();
        // "GET / HTTP/1.1\r\n" is exactly 16 bytes.
        let mut s = HeadScanner::new();
        assert!(
            s.advance(b"GET / HTTP/1.1\r\n\r\n", &limits, HeadKind::Request, true)
                .is_ok()
        );
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(b"GET /a HTTP/1.1\r\n\r\n", &limits, HeadKind::Request, true)
                .err(),
            Some(PeerError::StartLineTooLong)
        );
        // Partial input already at the budget fails without waiting for LF.
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(b"GET /aaaaaaaaaaaa", &limits, HeadKind::Request, true)
                .err(),
            Some(PeerError::StartLineTooLong)
        );

        let limits = Limits::new().try_with_max_headers(1).unwrap();
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(
                b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n",
                &limits,
                HeadKind::Request,
                true
            )
            .err(),
            Some(PeerError::TooManyHeaders)
        );

        // "A: 1\r\n" is 6 bytes; with 8 the final CRLF still fits.
        let limits = Limits::new().try_with_max_header_bytes(8).unwrap();
        let mut s = HeadScanner::new();
        assert!(
            s.advance(
                b"GET / HTTP/1.1\r\nA: 1\r\n\r\n",
                &limits,
                HeadKind::Request,
                true
            )
            .is_ok()
        );
        let mut s = HeadScanner::new();
        assert_eq!(
            s.advance(
                b"GET / HTTP/1.1\r\nA: 12\r\nB: 1\r\n\r\n",
                &limits,
                HeadKind::Request,
                true
            )
            .err(),
            Some(PeerError::HeadersTooLarge)
        );
    }
}
