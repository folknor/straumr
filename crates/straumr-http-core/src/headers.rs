//! Field storage and iteration over indexed HTTP heads.
use crate::{
    Span, UsageError,
    grammar::{ListSplit, is_h2c, list_elements},
    parse::scanner::Field,
    redact::{FieldName, FieldValue},
    wire::write_field,
};
use alloc::vec::Vec;
use core::{fmt, slice};

/// The bytes may include a start line and final CRLF on parsed heads.
/// Only builders append or compact fields, always in canonical wire form.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct FieldBlock {
    pub(crate) bytes: Vec<u8>,
    pub(crate) fields: Vec<Field>,
}

impl FieldBlock {
    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.fields.clear();
    }

    /// The caller validates the field and any message-specific rules.
    pub(crate) fn push(
        &mut self,
        name: &str,
        value: &[u8],
        limit: usize,
    ) -> Result<(), UsageError> {
        let start = self.bytes.len();
        let length = name
            .len()
            .checked_add(value.len())
            .and_then(|n| n.checked_add(4))
            .ok_or(UsageError::HeadersTooLarge)?;
        // Outgoing messages have no parser budget but still need u32 offsets.
        if length > limit.min(u32::MAX as usize).saturating_sub(start) {
            return Err(UsageError::HeadersTooLarge);
        }
        write_field(&mut self.bytes, name, value);
        self.fields.push(Field {
            name: Span::new(start, start + name.len()),
            value: Span::new(start + name.len() + 2, self.bytes.len() - 2),
        });
        Ok(())
    }

    pub(crate) fn push_upgrade(&mut self, protocol: &str) -> Result<(), UsageError> {
        self.push("connection", b"upgrade", usize::MAX)?;
        self.push("upgrade", protocol.as_bytes(), usize::MAX)
    }

    pub(crate) fn remove(&mut self, name: &str) {
        let mut dest = 0;
        self.fields.retain_mut(|field| {
            if field
                .name
                .get(&self.bytes)
                .eq_ignore_ascii_case(name.as_bytes())
            {
                return false;
            }
            let start = field.name.start as usize;
            let end = field.value.end as usize + 2;
            if dest != start {
                self.bytes.copy_within(start..end, dest);
                let name_end = dest + field.name.len() as usize;
                field.name = Span::new(dest, name_end);
                field.value = Span::new(name_end + 2, name_end + 2 + field.value.len() as usize);
            }
            dest += end - start;
            true
        });
        self.bytes.truncate(dest);
    }

    pub(crate) fn iter(&self) -> Headers<'_> {
        Headers::new(&self.bytes, &self.fields)
    }

    pub(crate) fn get(&self, name: &str) -> Option<&[u8]> {
        find_header(&self.bytes, &self.fields, name)
    }

    pub(crate) fn all<'a, 'n>(&'a self, name: &'n str) -> HeaderValues<'a, 'n> {
        header_values(&self.bytes, &self.fields, name)
    }

    pub(crate) fn list<'a, 'n>(&'a self, name: &'n str) -> ListElements<'a, 'n> {
        self.all(name).elements()
    }
}

impl fmt::Debug for FieldBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.iter().fmt(f)
    }
}

/// Iterator over a head's fields as `(name, value)` pairs, in arrival order.
///
/// Names are returned as received (field names are case-insensitive; compare
/// with `eq_ignore_ascii_case`). Values have surrounding whitespace removed
/// and may contain any byte RFC 9110 allows, including `obs-text` above
/// 0x7F, so they are bytes rather than `str`.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nX-One: 1\r\n\r\n");
/// if let ServerEvent::Request(req) = conn.poll().unwrap() {
///     let names: Vec<&str> = req.headers().map(|(n, _)| n).collect();
///     assert_eq!(names, ["Host", "X-One"]);
/// }
/// ```
#[derive(Clone)]
pub struct Headers<'a> {
    head: &'a [u8],
    fields: slice::Iter<'a, Field>,
}

impl<'a> Headers<'a> {
    pub(crate) fn new(head: &'a [u8], fields: &'a [Field]) -> Self {
        Self {
            head,
            fields: fields.iter(),
        }
    }
}

impl<'a> Iterator for Headers<'a> {
    type Item = (&'a str, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let field = self.fields.next()?;
        Some((
            core::str::from_utf8(field.name.get(self.head)).unwrap_or(""),
            field.value.get(self.head),
        ))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.fields.size_hint()
    }
}

impl ExactSizeIterator for Headers<'_> {}

/// Shows the fields as `(name, value)` pairs; the values of credential
/// fields (`authorization`, `proxy-authorization`, `cookie`, `set-cookie`)
/// are replaced by `<redacted N bytes>`.
impl fmt::Debug for Headers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = self.head;
        f.debug_list()
            .entries(self.fields.clone().map(|field| {
                let name = field.name.get(head);
                (
                    FieldName(name),
                    FieldValue {
                        name,
                        value: field.value.get(head),
                    },
                )
            }))
            .finish()
    }
}

/// Iterator over the values of every field with one name, in arrival
/// order, as returned by [`crate::RequestHead::header_all`]. Each repeated field is
/// its own field and its own item; nothing is comma-joined.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nVia: 1.1 p1\r\nVia: 1.1 p2\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// let vias: Vec<&[u8]> = req.header_all("via").collect();
/// assert_eq!(vias, [&b"1.1 p1"[..], &b"1.1 p2"[..]]);
/// ```
///
/// The values borrow the head (`'a`), not the name (`'n`), so they outlive
/// a temporary name used for the lookup.
#[derive(Clone)]
pub struct HeaderValues<'a, 'n> {
    lines: Headers<'a>,
    name: &'n [u8],
}

impl<'a, 'n> HeaderValues<'a, 'n> {
    pub(crate) fn elements(self) -> ListElements<'a, 'n> {
        ListElements {
            values: self,
            current: list_elements(&[]),
            skip_h2c: false,
        }
    }

    pub(crate) fn upgrade_protocols(self) -> ListElements<'a, 'n> {
        ListElements {
            skip_h2c: true,
            ..self.elements()
        }
    }
}

impl<'a> Iterator for HeaderValues<'a, '_> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.lines
            .fields
            .find(|f| f.name.get(self.lines.head).eq_ignore_ascii_case(self.name))
            .map(|f| f.value.get(self.lines.head))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.lines.len()))
    }
}

impl fmt::Debug for HeaderValues<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.name;
        f.debug_list()
            .entries(self.clone().map(|value| FieldValue { name, value }))
            .finish()
    }
}

/// Iterator over the elements of a list field (`#rule`) across every line
/// with one name: what [`crate::RequestHead::header_list`],
/// [`crate::RequestHead::upgrade_protocols`], and
/// [`crate::RequestHead::connection_options`] return. Elements are trimmed of whitespace, empty ones are skipped, and
/// a comma inside a quoted string does not split an element.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, X-Trace\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// let options: Vec<&[u8]> = req.header_list("connection").collect();
/// assert_eq!(options, [&b"keep-alive"[..], b"X-Trace"]);
/// ```
#[derive(Clone)]
pub struct ListElements<'a, 'n> {
    values: HeaderValues<'a, 'n>,
    current: ListSplit<'a>,
    skip_h2c: bool,
}

impl<'a> Iterator for ListElements<'a, '_> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(e) = self.current.next() {
                if self.skip_h2c && is_h2c(e) {
                    continue;
                }
                return Some(e);
            }
            self.current = list_elements(self.values.next()?);
        }
    }
}

impl fmt::Debug for ListElements<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.values.name;
        f.debug_list()
            .entries(self.clone().map(|value| FieldValue { name, value }))
            .finish()
    }
}

pub(crate) fn find_header<'a>(head: &'a [u8], fields: &[Field], name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|f| f.name.get(head).eq_ignore_ascii_case(name.as_bytes()))
        .map(|f| f.value.get(head))
}

pub(crate) fn header_values<'a, 'n>(
    head: &'a [u8],
    fields: &'a [Field],
    name: &'n str,
) -> HeaderValues<'a, 'n> {
    HeaderValues {
        lines: Headers::new(head, fields),
        name: name.as_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Response, ServerConn, ServerEvent};

    #[test]
    fn compact_fields_in_place_without_changing_the_remaining_lines() {
        let mut block = FieldBlock::default();
        for (name, value) in [("a", "1"), ("B", ""), ("A", "2"), ("b", "a:b"), ("a", "3")] {
            block.push(name, value.as_bytes(), usize::MAX).unwrap();
        }
        let storage = (block.bytes.as_ptr(), block.fields.as_ptr());
        block.remove("A");
        assert_eq!(storage, (block.bytes.as_ptr(), block.fields.as_ptr()));
        assert_eq!(block.bytes, b"B: \r\nb: a:b\r\n");
        assert_eq!(block.all("B").collect::<Vec<_>>(), [b"".as_slice(), b"a:b"]);
        block.push("X", b"\xff", usize::MAX).unwrap();
        assert_eq!(block.get("x"), Some(b"\xff".as_slice()));
        block.remove("absent");
        block.remove("b");
        assert_eq!(block.bytes, b"X: \xff\r\n");
        block.remove("x");
        assert!(block.bytes.is_empty() && block.fields.is_empty());
    }

    #[test]
    fn field_limit_covers_the_whole_line_before_writing() {
        let mut block = FieldBlock::default();
        block.push("x", b"1", 6).unwrap();
        assert_eq!(block.push("y", b"", 10), Err(UsageError::HeadersTooLarge));
        assert_eq!(block.bytes, b"x: 1\r\n");
        assert_eq!(block.iter().len(), 1);
    }

    fn check(list: ListElements<'_, '_>) {
        assert!(!format!("{list:?}").contains("secret"));
        let values: Vec<_> = list.collect();
        assert_eq!(values, [&b"a"[..], br#"b="secret\",c""#, b"d"]);
    }

    #[test]
    fn list_elements_agree_across_stores_and_redact_credentials() {
        let first = r#"a, , b="secret\",c""#;
        let response = Response::new(crate::FinalStatus::OK)
            .header("X-Key", first)
            .header("x-key", ", d");
        let expected = [first.as_bytes(), b", d"];
        assert_eq!(response.header_all("x-key").collect::<Vec<_>>(), expected);
        check(response.header_list("X-KEY"));
        #[cfg(feature = "client")]
        {
            let request = crate::Request::get("/")
                .header("x-Key", first)
                .header("X-Key", ", d");
            assert_eq!(request.header_all("x-key").collect::<Vec<_>>(), expected);
            check(request.header_list("x-key"));
        }
        let wire = format!("GET / HTTP/1.1\r\nHost: a\r\nX-Key: {first}\r\nx-key: , d\r\n\r\n");
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        check(head.header_list("x-KEY"));
        let owned = head.to_owned();
        assert_eq!(
            owned.view().header_all("x-key").collect::<Vec<_>>(),
            expected
        );
        check(owned.view().header_list("x-KEY"));
    }
}
