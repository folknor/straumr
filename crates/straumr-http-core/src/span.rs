//! Places in the bytes of a head.

/// A byte range of a message head: `start..end`, as offsets into
/// [`RawHead::bytes`](crate::h1::RawHead::bytes), whichever parser made it: empty
/// lines before a request are not part of its head and are not counted.
///
/// Offsets are `u32` because the start line, header and trailer budgets in
/// [`Limits`](crate::Limits) are each capped at 16 MiB, so
/// [`Limits::buffer_capacity`](crate::Limits::buffer_capacity) stays far
/// below `u32::MAX`; body bytes are counted in `u64` and never indexed.
/// Spans stay valid when the head
/// bytes are moved or copied, which is what makes a head cheap to copy into
/// a pooled buffer ([`crate::h1::RequestHead::copy_into`]).
///
/// Bounds cannot identify a head. Use the original bytes or an exact copy.
/// A different head can have unrelated bytes at the same offsets.
///
/// ```
/// use straumr_http_core::h1::{ServerConn, ServerEvent};
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else {panic!()};
/// let raw = req.raw();
/// let host = raw.fields()[0].name;
/// assert_eq!(host.end() - host.start(), host.len());
/// assert_eq!(host.get(raw.bytes()), Some(&b"Host"[..]));
/// assert_eq!(host.get(b"short"), None);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Span {
    /// The first byte.
    pub(crate) start: u32,
    /// One past the last byte.
    pub(crate) end: u32,
}

impl Span {
    /// First byte relative to the original head.
    #[must_use]
    pub const fn start(self) -> u32 {
        self.start
    }

    /// One past the last byte relative to the original head.
    #[must_use]
    pub const fn end(self) -> u32 {
        self.end
    }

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
    #[inline]
    #[must_use]
    pub fn get<'b>(&self, head: &'b [u8]) -> Option<&'b [u8]> {
        head.get(self.start as usize..self.end as usize)
    }

    /// The bytes of `head`, the one that this span was made for. Out of bounds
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
    #[inline]
    #[must_use]
    pub const fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// Whether the span covers no bytes.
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
/// use straumr_http_core::h1::{ServerConn, ServerEvent};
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_span_get_and_len_never_panic() {
        let head = b"abc";
        assert_eq!(Span { start: 0, end: 3 }.get(head), Some(&b"abc"[..]));
        assert_eq!(Span { start: 2, end: 9 }.get(head), None);
        assert_eq!(Span { start: 3, end: 1 }.get(head), None);
        assert_eq!(Span { start: 3, end: 1 }.len(), 0);
        assert_eq!(
            Span {
                start: u32::MAX,
                end: u32::MAX
            }
            .get(head),
            None
        );
        assert!(Span { start: 1, end: 1 }.is_empty());
    }
}
