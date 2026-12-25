//! Text that this crate did not write, and how it is printed.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

/// Maximum input bytes quoted in one diagnostic field.
pub(crate) const QUOTED_TEXT: usize = 120;

/// Text from the server or from `ssh`.
///
/// `Display` puts it on one line: control characters, line breaks and the
/// characters that turn the direction of writing are escaped, and what is not
/// UTF-8 is replaced. Beyond 120 bytes the middle is elided with a byte count.
/// So it can go into a log or to a terminal, but any of it
/// can still be a lie. The bytes themselves are safe for neither.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ForeignText(Vec<u8>);

impl ForeignText {
    pub(crate) fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The bytes, with nothing escaped or replaced.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The text with nothing escaped, line breaks included.
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }

    /// Whether there is any.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ForeignText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Line(&self.0).fmt(f)
    }
}

impl fmt::Debug for ForeignText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.to_string_lossy())
    }
}

impl PartialEq<str> for ForeignText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl PartialEq<&str> for ForeignText {
    fn eq(&self, other: &&str) -> bool {
        *self == **other
    }
}

/// Prints bytes as [`ForeignText`] does. Paths and names too: the server chooses many of
/// them, and one can be as long as a packet.
pub(crate) struct Line<'a>(pub(crate) &'a [u8]);

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() > QUOTED_TEXT {
            let end = QUOTED_TEXT / 2;
            Line(&self.0[..end]).fmt(f)?;
            write!(f, "...[{} bytes omitted]...", self.0.len() - QUOTED_TEXT)?;
            return Line(&self.0[self.0.len() - end..]).fmt(f);
        }
        for c in String::from_utf8_lossy(self.0).chars() {
            if c.is_control() || breaks_or_turns(c) {
                write!(f, "{}", c.escape_default())?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// The separators of lines and paragraphs, and what sets the direction of the
/// text after it. None of them is a control character to Unicode.
fn breaks_or_turns(c: char) -> bool {
    matches!(
        c,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_messages_keep_both_ends_and_all_original_bytes() {
        let text = ForeignText::new(format!("start{}end", "\n".repeat(10_000)));
        let line = text.to_string();
        assert!(line.starts_with("start"));
        assert!(line.ends_with("end"));
        assert!(line.contains("[9888 bytes omitted]"));
        assert!(!line.contains('\n'));
        assert_eq!(text.as_bytes().len(), 10_008);
    }

    #[test]
    fn foreign_text_is_one_harmless_line() {
        let text = ForeignText::new("a\r\nb\t\x1b[2J\u{2028}c\u{202e}d\u{2066}e æ");
        assert_eq!(
            text.to_string(),
            "a\\r\\nb\\t\\u{1b}[2J\\u{2028}c\\u{202e}d\\u{2066}e æ"
        );
        assert!(format!("{text:?}").starts_with("\"a\\r\\n"));
        assert_eq!(ForeignText::new(b"\xffx".to_vec()).to_string(), "\u{fffd}x");
        assert_eq!(text.as_bytes()[1..3], *b"\r\n");
    }
}
