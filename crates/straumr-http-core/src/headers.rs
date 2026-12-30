//! Field storage and iteration over indexed HTTP heads.
use crate::{
    UsageError,
    grammar::{ListSplit, is_upgrade_protocol, list_elements},
    parse::scanner::Field,
    redact::{Hidden, Name},
    wire::{field_layout, write_field},
};
use std::{fmt, slice};

pub(crate) fn upgrade_fields(protocol: &str) -> [(&'static str, &[u8]); 2] {
    [("connection", b"upgrade"), ("upgrade", protocol.as_bytes())]
}

/// A complete head with a start line and final CRLF. Its offsets are
/// relative to the beginning of the start line.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct IndexedHead {
    pub(crate) bytes: Vec<u8>,
    pub(crate) fields: Vec<Field>,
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
        self.bytes.clear();
        self.fields.clear();
    }
}
/// Canonical field lines only. Appending and compaction rely on this layout.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct FieldLines {
    pub(crate) bytes: Vec<u8>,
    pub(crate) fields: Vec<Field>,
}

impl FieldLines {
    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.fields.clear();
    }

    /// The caller validates the field and any message-specific rules.
    pub(crate) fn push(&mut self, name: &str, value: &[u8]) -> Result<(), UsageError> {
        self.push_with_limit(name, value, usize::MAX)
    }

    fn push_with_limit(
        &mut self,
        name: &str,
        value: &[u8],
        limit: usize,
    ) -> Result<(), UsageError> {
        let (field, _) = field_layout(self.bytes.len(), name.len(), value.len(), limit)?;
        if self.fields.len() >= isize::MAX as usize / size_of::<Field>() {
            return Err(UsageError::HeadersTooLarge);
        }
        write_field(&mut self.bytes, name, value);
        self.fields.push(field);
        Ok(())
    }

    /// Adds `connection: upgrade` and the `upgrade` that it names, or neither: one
    /// alone would say something else.
    pub(crate) fn push_upgrade(&mut self, protocol: &str) -> Result<(), UsageError> {
        self.upgrade_with_limit(protocol, usize::MAX)
    }

    fn upgrade_with_limit(&mut self, protocol: &str, limit: usize) -> Result<(), UsageError> {
        let (bytes, fields) = (self.bytes.len(), self.fields.len());
        upgrade_fields(protocol)
            .into_iter()
            .try_for_each(|(name, value)| self.push_with_limit(name, value, limit))
            .inspect_err(|_| {
                self.bytes.truncate(bytes);
                self.fields.truncate(fields);
            })
    }

    /// Takes back all that [`push_upgrade`](Self::push_upgrade) added.
    pub(crate) fn remove_upgrade(&mut self) {
        self.remove("connection");
        self.remove("upgrade");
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
pub(crate) struct LowercaseFields(FieldLines);

impl LowercaseFields {
    /// Room for so many `bytes` of lines, and `fields`. More than that is no error.
    pub(crate) fn with_capacity(bytes: usize, fields: usize) -> Self {
        Self(FieldLines {
            bytes: Vec::with_capacity(bytes),
            fields: Vec::with_capacity(fields),
        })
    }

    /// As [`FieldLines::push`], with whatever case the name has.
    pub(crate) fn push(&mut self, name: &str, value: &[u8]) -> Result<(), UsageError> {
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
        Some((field.name.text(self.head), field.value.get(self.head)))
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
                .map(|field| (Name(field.name.get(head)), Hidden(field.value.get(head)))),
        )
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
            .find(|f| f.name.get(self.lines.head).eq_ignore_ascii_case(self.name))
            .map(|f| f.value.get(self.lines.head))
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
            Err(UsageError::HeadersTooLarge)
        );
        assert_eq!(block.bytes, b"x: 1\r\n");
        assert_eq!(block.iter().len(), 1);
    }

    #[test]
    fn an_upgrade_is_both_fields_or_neither() {
        const PAIR: &[u8] = b"connection: upgrade\r\nupgrade: a\r\n";
        let mut block = FieldLines::default();
        block.push("x", b"1").unwrap();
        let before = block.clone();
        for limit in 0..before.bytes.len() + PAIR.len() {
            let refused = block.upgrade_with_limit("a", limit);
            assert_eq!(refused, Err(UsageError::HeadersTooLarge), "{limit}");
            assert!(block == before, "{limit}");
        }
        let whole = before.bytes.len() + PAIR.len();
        block.upgrade_with_limit("a", whole).unwrap();
        assert_eq!(block.bytes, [&before.bytes, PAIR].concat());
        block.remove_upgrade();
        assert!(block == before);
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
