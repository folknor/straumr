use crate::Hidden;

/// An HTTP entity tag, borrowing its opaque bytes without the quotes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EntityTag<'a> {
    weak: bool,
    opaque: &'a [u8],
}

/// With the length of the tag alone, as every field value.
impl std::fmt::Debug for EntityTag<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntityTag")
            .field("weak", &self.weak)
            .field("opaque", &Hidden(self.opaque))
            .finish()
    }
}

impl<'a> EntityTag<'a> {
    /// Parse an entity tag field value without surrounding whitespace.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (weak, value) = match value.strip_prefix(b"W/") {
            Some(value) => (true, value),
            None => (false, value),
        };
        let opaque = value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        opaque
            .iter()
            .all(|b| matches!(b, 0x21 | 0x23..=0x7e | 0x80..=0xff))
            .then_some(Self { weak, opaque })
    }

    /// Only a strong tag can pin an exact representation for a resumed download.
    pub fn strong(value: &'a [u8]) -> Option<Self> {
        Self::parse(value).filter(|tag| !tag.weak)
    }

    pub fn strong_eq(self, other: Self) -> bool {
        !self.weak && !other.weak && self.weak_eq(other)
    }

    pub fn weak_eq(self, other: Self) -> bool {
        self.opaque == other.opaque
    }
}

#[test]
fn opaque_tag_octets_and_strength() {
    for byte in 0..=255 {
        let valid = byte > 32 && byte != b'"' && byte != 127;
        let tag = [b'"', byte, b'"'];
        let weak = [b'W', b'/', b'"', byte, b'"'];
        assert_eq!(EntityTag::strong(&tag).is_some(), valid);
        assert_eq!(EntityTag::parse(&weak).is_some(), valid);
        assert!(EntityTag::strong(&weak).is_none());
    }
    assert!(EntityTag::strong(b"\"\"").is_some());
    assert!(EntityTag::parse(b"w/\"\"").is_none());
}
