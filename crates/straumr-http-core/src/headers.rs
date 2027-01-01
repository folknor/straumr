//! Field storage and iteration over indexed HTTP heads.
use crate::{
    FieldRule, FieldSpan,
    field_line::{field_layout, write_field},
    grammar::{ListSplit, is_upgrade_protocol, list_elements},
    redact::{Hidden, Name},
};
use std::{fmt, slice};

/// A field index and the storage it addresses, shared with a decoded list.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct IndexedHead {
    pub(crate) bytes: std::sync::Arc<Vec<u8>>,
    pub(crate) fields: Vec<FieldSpan>,
}

impl fmt::Debug for IndexedHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexedHead")
            .field("bytes", &self.bytes.len())
            .field("fields", &self.fields.len())
            .finish()
    }
}

impl IndexedHead {
    pub(crate) fn clear(&mut self) {
        if let Some(bytes) = std::sync::Arc::get_mut(&mut self.bytes) {
            bytes.clear();
        } else {
            self.bytes = Default::default();
        }
        self.fields.clear();
    }
}
/// Canonical field lines only. Appending and compaction rely on this layout.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct FieldLines {
    pub(crate) bytes: Vec<u8>,
    pub(crate) fields: Vec<FieldSpan>,
}

impl FieldLines {
    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.fields.clear();
    }

    /// The caller validates the field and any message-specific rules.
    pub(crate) fn push(&mut self, name: &str, value: &[u8]) -> Result<(), FieldRule> {
        self.push_with_limit(name, value, usize::MAX)
    }

    fn push_with_limit(&mut self, name: &str, value: &[u8], limit: usize) -> Result<(), FieldRule> {
        let (field, _) = field_layout(self.bytes.len(), name.len(), value.len(), limit)?;
        if self.fields.len() >= isize::MAX as usize / size_of::<FieldSpan>() {
            return Err(crate::FieldRule::HeadersTooLarge);
        }
        write_field(&mut self.bytes, name, value);
        self.fields.push(field);
        Ok(())
    }

    pub(crate) fn remove(&mut self, name: &str) {
        let mut dest = 0;
        self.fields.retain_mut(|field| {
            if field
                .name
                .of(&self.bytes)
                .eq_ignore_ascii_case(name.as_bytes())
            {
                return false;
            }
            let start = field.name.start as usize;
            let (moved, next) = field_layout(
                dest,
                field.name.len() as usize,
                field.value.len() as usize,
                self.bytes.len(),
            )
            .expect("compacting canonical lines only moves them earlier");
            if dest != start {
                self.bytes.copy_within(start..start + (next - dest), dest);
                *field = moved;
            }
            dest = next;
            true
        });
        self.bytes.truncate(dest);
    }

    /// How many fields there are.
    pub(crate) fn count(&self) -> u32 {
        // Each takes more than four bytes of a block that `push` keeps within u32.
        u32::try_from(self.fields.len()).expect("fields of a block within u32")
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

impl fmt::Debug for FieldLines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.iter().fmt(f)
    }
}

/// Fields whose names are in lowercase, as HTTP/2 sends them. Only this makes sure of that: a
/// [`FieldLines`] has them as they were written.
#[derive(Clone, Debug)]
#[cfg(feature = "h2")]
pub(crate) struct LowercaseFields(FieldLines);

#[cfg(feature = "h2")]
impl LowercaseFields {
    /// Room for so many `bytes` of lines, and `fields`. More than that is no error.
    pub(crate) fn with_capacity(bytes: usize, fields: usize) -> Self {
        Self(FieldLines {
            bytes: Vec::with_capacity(bytes),
            fields: Vec::with_capacity(fields),
        })
    }

    /// As [`FieldLines::push`], with whatever case the name has.
    pub(crate) fn push(&mut self, name: &str, value: &[u8]) -> Result<(), FieldRule> {
        let start = self.0.bytes.len();
        self.0.push(name, value)?;
        self.0.bytes[start..start + name.len()].make_ascii_lowercase();
        Ok(())
    }

    pub(crate) fn iter(&self) -> Headers<'_> {
        self.0.iter()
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
/// use straumr_http_core::h1::{ServerConn, ServerEvent};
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
    fields: slice::Iter<'a, FieldSpan>,
}

impl<'a> Headers<'a> {
    pub(crate) fn new(head: &'a [u8], fields: &'a [FieldSpan]) -> Self {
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
        Some((field.name.text(self.head), field.value.of(self.head)))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.fields.size_hint()
    }
}

impl ExactSizeIterator for Headers<'_> {}

/// Shows the name of each field and the length of its value.
impl fmt::Debug for Headers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = self.head;
        crate::redact::preview(
            f,
            self.fields
                .clone()
                .map(|field| (Name(field.name.of(head)), Hidden(field.value.of(head)))),
        )
    }
}

/// Iterator over the values of every field with one name, in arrival
/// order, as returned by [`crate::RequestMessage::header_all`]. Each repeated field is
/// its own field and its own item; nothing is comma-joined.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{ServerConn, ServerEvent};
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
            connection: matches!(
                crate::fields::Role::of(self.name),
                crate::fields::Role::Connection | crate::fields::Role::ProxyConnection
            ),
            values: self,
            current: list_elements(&[]),
            protocols_only: false,
        }
    }

    pub(crate) fn upgrade_protocols(self) -> ListElements<'a, 'n> {
        ListElements {
            protocols_only: true,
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
            .find(|f| f.name.of(self.lines.head).eq_ignore_ascii_case(self.name))
            .map(|f| f.value.of(self.lines.head))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.lines.len()))
    }
}

/// Shows the length of each value.
impl fmt::Debug for HeaderValues<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::redact::preview(f, self.clone().map(Hidden))
    }
}

/// Iterator over the elements of a list field (`#rule`) across every line
/// with one name: what [`crate::RequestMessage::header_list`],
/// [`crate::h1::RequestHead::upgrade_protocols`], and
/// [`crate::RequestMessage::connection_options`] return. Elements are trimmed of whitespace, empty ones are skipped, and
/// a comma inside a quoted string does not split an element.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{ServerConn, ServerEvent};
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
    protocols_only: bool,
    connection: bool,
}

impl<'a> Iterator for ListElements<'a, '_> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(e) = self.current.next() {
                if self.protocols_only && !is_upgrade_protocol(e) {
                    continue;
                }
                return Some(e);
            }
            let value = self.values.next()?;
            self.current = if self.connection {
                crate::grammar::connection_options(value)
            } else {
                list_elements(value)
            };
        }
    }
}

/// Shows the length of each element.
impl fmt::Debug for ListElements<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::redact::preview(f, self.clone().map(Hidden))
    }
}

pub(crate) fn header_text(value: Option<&[u8]>) -> Result<Option<&str>, std::str::Utf8Error> {
    value.map(std::str::from_utf8).transpose()
}

pub(crate) fn find_header<'a>(
    head: &'a [u8],
    fields: &[FieldSpan],
    name: &str,
) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|f| f.name.of(head).eq_ignore_ascii_case(name.as_bytes()))
        .map(|f| f.value.of(head))
}

pub(crate) fn header_values<'a, 'n>(
    head: &'a [u8],
    fields: &'a [FieldSpan],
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
    use crate::{
        Response,
        h1::{ServerConn, ServerEvent},
    };

    #[test]
    fn compact_fields_in_place_without_changing_the_remaining_lines() {
        let mut block = FieldLines::default();
        for (name, value) in [("a", "1"), ("B", ""), ("A", "2"), ("b", "a:b"), ("a", "3")] {
            block.push(name, value.as_bytes()).unwrap();
        }
        let storage = (block.bytes.as_ptr(), block.fields.as_ptr());
        block.remove("A");
        assert_eq!(storage, (block.bytes.as_ptr(), block.fields.as_ptr()));
        assert_eq!(block.bytes, b"B: \r\nb: a:b\r\n");
        assert_eq!(block.all("B").collect::<Vec<_>>(), [b"".as_slice(), b"a:b"]);
        block.push("X", b"\xff").unwrap();
        assert_eq!(block.get("x"), Some(b"\xff".as_slice()));
        block.remove("absent");
        block.remove("b");
        assert_eq!(block.bytes, b"X: \xff\r\n");
        block.remove("x");
        assert!(block.bytes.is_empty() && block.fields.is_empty());
    }

    #[test]
    fn field_limit_covers_the_whole_line_before_writing() {
        let mut block = FieldLines::default();
        block.push_with_limit("x", b"1", 6).unwrap();
        assert_eq!(
            block.push_with_limit("y", b"", 10),
            Err(crate::FieldRule::HeadersTooLarge)
        );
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
        {
            let request = crate::h1::Request::get("/")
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
