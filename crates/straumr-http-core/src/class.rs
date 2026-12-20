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

macro_rules! predicate {
    ($(#[$doc:meta])* $name:ident, $bit:ident, $example_yes:literal, $example_no:literal) => {
        $(#[$doc])*
        #[inline]
        #[must_use]
        pub const fn $name(b: u8) -> bool {
            has(b, $bit)
        }
    };
}

predicate!(is_tchar, TCHAR, b'~', b'(');
predicate!(is_field_text, FIELD_TEXT, b'\t', b'\r');
predicate!(is_qdtext, QDTEXT, b' ', b'"');
predicate!(is_hexdig, HEXDIG, b'F', b'g');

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
