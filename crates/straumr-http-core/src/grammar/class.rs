const TCHAR: u32 = 1 << 0;
const FIELD_TEXT: u32 = 1 << 3;
const QDTEXT: u32 = 1 << 4;
const HEXDIG: u32 = 1 << 14;

const fn one_of(c: u8, set: &[u8]) -> bool {
    let mut rest = set;
    while let [first, tail @ ..] = rest {
        if *first == c {
            return true;
        }
        rest = tail;
    }
    false
}

const fn classify(c: u8) -> u32 {
    let alpha = c.is_ascii_alphabetic();
    let digit = c.is_ascii_digit();
    let alnum = alpha || digit;
    let vchar = c >= 0x21 && c <= 0x7e;
    let obs = c >= 0x80;
    let sp_ht = c == b' ' || c == b'\t';
    let mut class = 0u32;

    // RFC 9110 section 5.6.2.
    if alnum || one_of(c, b"!#$%&'*+-.^_`|~") {
        class |= TCHAR;
    }
    // RFC 9110 section 5.5: field-vchar / SP / HTAB.
    if vchar || obs || sp_ht {
        class |= FIELD_TEXT;
    }
    // RFC 9110 section 5.6.4: HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text.
    if sp_ht || c == 0x21 || (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e) || obs {
        class |= QDTEXT;
    }
    if c.is_ascii_hexdigit() {
        class |= HEXDIG;
    }
    class
}

const fn build() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut b: u8 = 0;
    loop {
        // `b` is a u8, so the index is always below 256.
        #[allow(clippy::indexing_slicing)]
        {
            table[b as usize] = classify(b);
        }
        if b == u8::MAX {
            break;
        }
        b += 1;
    }
    table
}

static CLASSES: [u32; 256] = build();

#[inline]
const fn has(b: u8, bit: u32) -> bool {
    // A u8 index into a 256-entry table cannot be out of bounds.
    #[allow(clippy::indexing_slicing)]
    let entry = CLASSES[b as usize];
    entry & bit != 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Class(u32);

impl Class {
    pub const TCHAR: Self = Self(TCHAR);
    #[cfg(any(test, feature = "client"))]
    pub const FIELD_TEXT: Self = Self(FIELD_TEXT);

    #[inline]
    #[must_use]
    #[cfg(test)]
    pub const fn contains(self, b: u8) -> bool {
        has(b, self.0)
    }
}

#[inline]
#[must_use]
pub const fn all(s: &[u8], class: Class) -> bool {
    // An indexed loop: the compiler drops the bounds check for `i < len`,
    // which the slice-pattern form does not get as reliably.
    let mut i = 0;
    while i < s.len() {
        // `i < s.len()` was just checked.
        #[allow(clippy::indexing_slicing)]
        let b = s[i];
        if !has(b, class.0) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
pub(super) const fn is_field_text(b: u8) -> bool {
    has(b, FIELD_TEXT)
}

#[inline]
pub(super) const fn is_hexdig(b: u8) -> bool {
    has(b, HEXDIG)
}

#[inline]
pub(crate) const fn is_qdtext(b: u8) -> bool {
    has(b, QDTEXT)
}

/// Whether `b` is a `tchar`, a byte allowed in a token (RFC 9110 section
/// 5.6.2).
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_tchar;
///
/// assert!(is_tchar(b'~'));
/// assert!(!is_tchar(b'('));
/// ```
#[inline]
#[must_use]
pub const fn is_tchar(b: u8) -> bool {
    has(b, TCHAR)
}

/// The value of a `HEXDIG` in either case, as in a `pct-encoded` triple or a
/// chunk size. `None` for any other byte.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::hex_value;
///
/// assert_eq!(hex_value(b'f'), Some(15));
/// assert_eq!(hex_value(b'F'), Some(15));
/// assert_eq!(hex_value(b'g'), None);
/// ```
#[inline]
#[must_use]
pub const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
