use crate::{ContentCoding, Hidden};
use std::borrow::Cow;

/// An HTTP entity tag, weak or strong, as it is written in a field: with its quotes, and `W/`
/// ahead of a weak one. `as_ref` gives these bytes for a header. They need not be text.
///
/// `==` asks for the same strength and the same tag. Conditions on requests are judged with
/// [`strong_eq`](Self::strong_eq) or [`weak_eq`](Self::weak_eq).
#[derive(Clone, Eq, PartialEq)]
pub struct EntityTag<'a>(Cow<'a, [u8]>);

/// An [`EntityTag`] without `W/`, which can pin an exact representation, as for a download that
/// is resumed.
///
/// The type says how the tag is written. That it also stands for the very same bytes each time
/// is up to whoever hands it out.
///
/// ```
/// use straumr_http_core::StrongTag;
///
/// const PAGE: StrongTag<'static> = StrongTag::parse(b"\"page-1\"").unwrap();
/// assert_eq!(PAGE.as_bytes(), b"\"page-1\"");
/// assert!(StrongTag::parse(b"W/\"page-1\"").is_none());
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct StrongTag<'a>(EntityTag<'a>);

enum Strength {
    Weak,
    Strong,
}

/// The grammar of RFC 9110 section 8.8.3. It looks only at the slice, since a constant cannot
/// drop a tag that it has made and then refused.
const fn strength(value: &[u8]) -> Option<Strength> {
    let (strength, quoted) = match value {
        [b'W', b'/', rest @ ..] => (Strength::Weak, rest),
        _ => (Strength::Strong, value),
    };
    let [b'"', opaque @ .., b'"'] = quoted else {
        return None;
    };
    let mut at = 0;
    while at < opaque.len() {
        if !matches!(opaque[at], 0x21 | 0x23..=0x7e | 0x80..=0xff) {
            return None;
        }
        at += 1;
    }
    Some(strength)
}

/// With the length of the tag alone, as every field value.
impl std::fmt::Debug for EntityTag<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntityTag")
            .field("weak", &self.is_weak())
            .field("value", &Hidden(&self.0))
            .finish()
    }
}
impl std::fmt::Debug for StrongTag<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<'a> EntityTag<'a> {
    /// Parse an entity tag field value without surrounding whitespace.
    pub const fn parse(value: &'a [u8]) -> Option<Self> {
        match strength(value) {
            Some(_) => Some(Self(Cow::Borrowed(value))),
            None => None,
        }
    }

    pub fn into_owned(self) -> EntityTag<'static> {
        EntityTag(Cow::Owned(self.0.into_owned()))
    }

    /// The tag as it is written in a field.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn is_weak(&self) -> bool {
        self.0.starts_with(b"W/")
    }

    /// Whether both are strong and the same.
    pub fn strong_eq(&self, other: &EntityTag<'_>) -> bool {
        !self.is_weak() && !other.is_weak() && self.weak_eq(other)
    }

    /// Whether they are the same but for their strength.
    pub fn weak_eq(&self, other: &EntityTag<'_>) -> bool {
        self.quoted() == other.quoted()
    }

    fn quoted(&self) -> &[u8] {
        self.0.strip_prefix(b"W/").unwrap_or(&self.0)
    }
}
impl AsRef<[u8]> for EntityTag<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<'a> StrongTag<'a> {
    /// Parse a strong entity tag without surrounding whitespace.
    pub const fn parse(value: &'a [u8]) -> Option<Self> {
        match strength(value) {
            Some(Strength::Strong) => Some(Self(EntityTag(Cow::Borrowed(value)))),
            Some(Strength::Weak) | None => None,
        }
    }

    pub fn into_owned(self) -> StrongTag<'static> {
        StrongTag(self.0.into_owned())
    }
}
impl StrongTag<'static> {
    /// The tag of one version of a resource in one content coding: the name of the coding and
    /// `version` in hexadecimal. The variants of a version get tags of their own, as RFC 9110
    /// section 8.8.3.3 asks.
    ///
    /// For one resource, `version` has to change whenever the bytes that are sent in this coding
    /// do, on every replica and for good. So it has to change with another encoder if that writes
    /// other bytes, and tell apart what else is negotiated, such as the language. A digest of
    /// the encoded bytes does all that.
    ///
    /// ```
    /// use straumr_http_core::{ContentCoding, StrongTag};
    ///
    /// let tag = StrongTag::for_coding(ContentCoding::Gzip, &[1, 0xab]);
    /// assert_eq!(tag.as_bytes(), b"\"gzip-01ab\"");
    /// ```
    pub fn for_coding(coding: ContentCoding, version: &[u8]) -> Self {
        let digit = |nibble: u8| b"0123456789abcdef"[usize::from(nibble)];
        let mut tag = vec![b'"'];
        tag.extend_from_slice(coding.token().as_bytes());
        tag.push(b'-');
        for byte in version {
            tag.extend([digit(byte >> 4), digit(byte & 15)]);
        }
        tag.push(b'"');
        Self(EntityTag(Cow::Owned(tag)))
    }
}
impl<'a> std::ops::Deref for StrongTag<'a> {
    type Target = EntityTag<'a>;
    fn deref(&self) -> &EntityTag<'a> {
        &self.0
    }
}
impl AsRef<[u8]> for StrongTag<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_tag_octets_and_strength() {
        for byte in 0..=255 {
            let valid = byte > 32 && byte != b'"' && byte != 127;
            let tag = [b'"', byte, b'"'];
            let weak = [b'W', b'/', b'"', byte, b'"'];
            assert_eq!(StrongTag::parse(&tag).is_some(), valid);
            assert!(StrongTag::parse(&weak).is_none());
            for (value, is_weak) in [(&tag[..], false), (&weak[..], true)] {
                let read = EntityTag::parse(value);
                assert_eq!(read.is_some(), valid);
                if let Some(read) = read {
                    assert_eq!(read.is_weak(), is_weak);
                    assert_eq!(read.clone().into_owned(), read);
                    assert_eq!(read.into_owned().as_bytes(), value);
                }
            }
        }
        assert!(StrongTag::parse(b"\"\"").is_some());
        for bad in [
            &b""[..],
            b"\"",
            b"W/",
            b"W/\"",
            b"w/\"\"",
            b"bare",
            b"\"bad tag\"",
            b"\"a\" ",
        ] {
            assert!(EntityTag::parse(bad).is_none(), "{bad:?}");
            assert!(StrongTag::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn comparisons_go_by_strength() {
        let strong = EntityTag::parse(b"\"x\"").unwrap();
        let weak = EntityTag::parse(b"W/\"x\"").unwrap();
        let other = EntityTag::parse(b"\"y\"").unwrap();
        for (a, b, equal, strongly, weakly) in [
            (&strong, &strong, true, true, true),
            (&weak, &weak, true, false, true),
            (&strong, &weak, false, false, true),
            (&weak, &strong, false, false, true),
            (&strong, &other, false, false, false),
            (&weak, &other, false, false, false),
        ] {
            assert_eq!(
                (a == b, a.strong_eq(b), a.weak_eq(b)),
                (equal, strongly, weakly),
                "{a:?} {b:?}"
            );
        }
    }

    #[test]
    fn a_tag_that_is_made_reads_as_itself() {
        for coding in ContentCoding::ALL {
            for version in [&[][..], &[0, 1, 0x9a, 0xff]] {
                let made = StrongTag::for_coding(coding, version);
                assert_eq!(StrongTag::parse(made.as_bytes()).as_ref(), Some(&made));
            }
        }
    }

    #[test]
    fn debug_shows_no_tag() {
        let tag = StrongTag::parse(b"\"secret\"").unwrap();
        assert!(!format!("{tag:?}").contains("secret"));
    }
}
