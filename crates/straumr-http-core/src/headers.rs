//! Field iteration over parsed spans and serialized outgoing lines.
use crate::{
    grammar::{ListSplit, is_h2c, list_elements},
    parse::scanner::Field,
    redact::{FieldName, FieldValue},
};
use core::{fmt, slice};

#[derive(Clone)]
pub(crate) struct Serialized<'a>(&'a [u8]);

pub(crate) fn serialized_fields(fields: &[u8]) -> Serialized<'_> {
    Serialized(fields)
}

impl<'a> Iterator for Serialized<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        // Builders write validated fields in exactly "name: value\r\n" form.
        let end = crate::memchr::find_byte(b'\n', self.0)?;
        let line = self.0[..end].strip_suffix(b"\r")?;
        self.0 = &self.0[end + 1..];
        let colon = crate::memchr::find_byte(b':', line)?;
        Some((&line[..colon], line.get(colon + 2..)?))
    }
}

#[derive(Clone)]
enum Lines<'a> {
    Parsed(Headers<'a>),
    Outgoing(Serialized<'a>),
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
    lines: Lines<'a>,
    name: &'n [u8],
}

impl<'a, 'n> HeaderValues<'a, 'n> {
    pub(crate) fn outgoing(fields: &'a [u8], name: &'n str) -> Self {
        Self {
            lines: Lines::Outgoing(serialized_fields(fields)),
            name: name.as_bytes(),
        }
    }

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
        match &mut self.lines {
            Lines::Parsed(headers) => headers
                .fields
                .find(|f| f.name.get(headers.head).eq_ignore_ascii_case(self.name))
                .map(|f| f.value.get(headers.head)),
            Lines::Outgoing(fields) => fields
                .find(|(n, _)| n.eq_ignore_ascii_case(self.name))
                .map(|(_, v)| v),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.lines {
            Lines::Parsed(headers) => (0, Some(headers.len())),
            Lines::Outgoing(_) => (0, None),
        }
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
        lines: Lines::Parsed(Headers::new(head, fields)),
        name: name.as_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Response, ServerConn, ServerEvent};

    fn check(list: ListElements<'_, '_>) {
        assert!(!format!("{list:?}").contains("secret"));
        let values: Vec<_> = list.collect();
        assert_eq!(values, [&b"a"[..], br#"b="secret\",c""#, b"d"]);
    }

    #[test]
    fn list_elements_agree_across_stores_and_redact_credentials() {
        let first = r#"a, , b="secret\",c""#;
        let response = Response::new(200)
            .header("X-Key", first)
            .header("x-key", ", d");
        check(response.header_list("X-KEY"));
        #[cfg(feature = "client")]
        {
            let request = crate::Request::get("/")
                .header("x-Key", first)
                .header("X-Key", ", d");
            check(request.header_list("x-key"));
        }
        let wire = format!("GET / HTTP/1.1\r\nHost: a\r\nX-Key: {first}\r\nx-key: , d\r\n\r\n");
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request")
        };
        check(head.header_list("x-KEY"));
    }
}
