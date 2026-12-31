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

pub(crate) fn preview<T: fmt::Debug>(
    f: &mut fmt::Formatter<'_>,
    mut items: impl Iterator<Item = T>,
) -> fmt::Result {
    let mut list = f.debug_list();
    list.entries(items.by_ref().take(8));
    if items.next().is_some() {
        list.finish_non_exhaustive()
    } else {
        list.finish()
    }
}

#[cfg(any(feature = "client", feature = "h2"))]
pub(crate) struct Method<'a>(pub(crate) &'a crate::Method);
#[cfg(any(feature = "client", feature = "h2"))]
impl fmt::Debug for Method<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.as_str().len() > 64 {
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
        if self.0.len() > 64 {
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
