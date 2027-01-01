//! What `Debug` shows of a message.
//!
//! `Debug` of a message, and of whatever holds or processes one, may show
//! methods, field names, protocol metadata, lengths and counts. It shows no
//! request target, reason phrase, field value, opaque payload or buffer. A
//! list of the names that hold secrets would never be complete: a signed URL
//! is in `Location`, the token in its path is in the target of the request
//! that follows it, and an application names its own fields. The accessors
//! return the real bytes, for a caller that has decided what to log.

use std::fmt;

use crate::grammar::is_token;

use crate::tuning::{PREVIEW, PREVIEW_NAME_BYTES};

/// Show up to eight names, never field values. Each pair supplies the raw
/// name and whether the field is sensitive. The total counts repeated fields.
/// Supplying a fresh iterator keeps pretty printing and repeated formatting
/// independent, even for maps whose iterators cannot be cloned.
pub fn header_names<'a, I: Iterator<Item = (&'a [u8], bool)>>(
    total: usize,
    fields: impl Fn() -> I,
) -> impl fmt::Debug {
    fmt::from_fn(move |f| {
        let mut list = f.debug_list();
        for (bytes, sensitive) in fields().take(PREVIEW) {
            if sensitive {
                list.entry(&"..");
            } else {
                list.entry(&Name(bytes));
            }
        }
        if total > PREVIEW {
            list.entry(&format_args!("{} omitted", total - PREVIEW));
        }
        list.finish()
    })
}

pub(crate) fn preview<T: fmt::Debug>(
    f: &mut fmt::Formatter<'_>,
    mut items: impl Iterator<Item = T>,
) -> fmt::Result {
    let mut list = f.debug_list();
    list.entries(items.by_ref().take(PREVIEW));
    if items.next().is_some() {
        list.finish_non_exhaustive()
    } else {
        list.finish()
    }
}

pub(crate) struct Method<'a>(pub(crate) &'a crate::Method);
impl fmt::Debug for Method<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.as_str().len() > PREVIEW_NAME_BYTES {
            Hidden(self.0.as_str().as_bytes()).fmt(f)
        } else {
            self.0.fmt(f)
        }
    }
}

/// Text or bytes of a message, shown as their length.
pub struct Hidden<'a>(pub &'a [u8]);

impl fmt::Debug for Hidden<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// The name of a field or pseudo-field. Not everything that is formatted has
/// been checked, and what is no name is shown as its length.
pub(crate) struct Name<'a>(pub(crate) &'a [u8]);

impl<'a> Name<'a> {
    pub(crate) fn text(&self) -> Option<&'a str> {
        if self.0.len() > PREVIEW_NAME_BYTES {
            return None;
        }
        is_token(self.0.strip_prefix(b":").unwrap_or(self.0))
            .then(|| std::str::from_utf8(self.0).ok())
            .flatten()
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.text() {
            Some(name) => fmt::Debug::fmt(name, f),
            None => Hidden(self.0).fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn previews_bound_names_and_hide_marked_fields() {
        let names = [
            (b"visible".as_slice(), false),
            (b"x-private", true),
            (b"bad\nname", false),
            (b"\xff", false),
            (&[b'x'; 64], false),
            (&[b'y'; 65], false),
            (b"", false),
            (b"last", false),
            (b"ninth", false),
        ];
        let shown = header_names(names.len(), || names.iter().copied());
        for text in [format!("{shown:?}"), format!("{shown:#?}")] {
            for present in [
                "visible",
                "<8 bytes>",
                "<1 bytes>",
                &"x".repeat(64),
                "<65 bytes>",
                "<0 bytes>",
                "last",
                "1 omitted",
            ] {
                assert!(text.contains(present), "{text}");
            }
            for absent in ["private", "bad", "yyy", "ninth"] {
                assert!(!text.contains(absent), "{text}");
            }
        }
    }

    #[test]
    fn a_name_is_shown_only_if_it_is_one() {
        for (name, shown) in [
            (&b"Location"[..], "\"Location\""),
            (b":path", "\":path\""),
            (b"", "<0 bytes>"),
            (b":", "<1 bytes>"),
            (b"::a", "<3 bytes>"),
            (b"a: b", "<4 bytes>"),
            (b"a\n", "<2 bytes>"),
            (b"\xff", "<1 bytes>"),
        ] {
            assert_eq!(format!("{:?}", Name(name)), shown);
        }
        assert_eq!(format!("{:?}", Hidden(b"/reset/1")), "<8 bytes>");
    }

    #[test]
    fn test_field_block_debug_keeps_order_and_hides_values() {
        let mut block = crate::headers::FieldLines::default();
        for (name, value) in [("set-cookie", "a=1"), ("x-id", "7"), ("location", "/a?b")] {
            block.push(name, value.as_bytes()).unwrap();
        }
        assert_eq!(
            format!("{block:?}"),
            "[(\"set-cookie\", <3 bytes>), (\"x-id\", <1 bytes>), (\"location\", <4 bytes>)]"
        );
    }
}
