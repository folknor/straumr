//! Text that this crate did not write, and how it is printed.

use std::borrow::Cow;
use std::fmt;

use crate::limits::QUOTED_TEXT;

/// Text from the server or from `ssh`.
///
/// `Display` puts it on one line: control characters, line breaks and the
/// characters that turn the direction of writing are escaped, and what is not
/// UTF-8 is replaced. Beyond 120 bytes the middle is elided with a byte count.
/// So it can go into a log or to a terminal, but any of it
/// can still be a lie. The bytes themselves are safe for neither.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ForeignText(Vec<u8>);

pub(crate) static EMPTY: ForeignText = ForeignText(Vec::new());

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
        fmt::Debug::fmt(&Line(&self.0), f)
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

/// Bounded display for bytes supplied by the peer or ssh.
pub(crate) struct Line<'a>(pub(crate) &'a [u8]);

impl Line<'_> {
    fn excerpt(&self, budget: usize) -> Cow<'_, str> {
        if self.0.len() <= budget {
            return String::from_utf8_lossy(self.0);
        }
        let end = budget / 2;
        let first = boundary_before(self.0, end);
        let last = self.0.len() - (budget - end);
        let last = (last..=(last + 3).min(self.0.len()))
            .find(|&i| boundary_before(self.0, i) == i)
            .unwrap_or(last);
        Cow::Owned(format!(
            "{}...[{} bytes omitted]...{}",
            String::from_utf8_lossy(&self.0[..first]),
            last - first,
            String::from_utf8_lossy(&self.0[last..])
        ))
    }
}

impl fmt::Debug for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.excerpt(QUOTED_TEXT), f)
    }
}

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        escaped(&self.excerpt(QUOTED_TEXT), f)
    }
}

// Only a valid sequence spanning the cut can be split. Inspect at most
// three preceding bytes even when the rest of the message is malformed.
fn boundary_before(bytes: &[u8], cut: usize) -> usize {
    for start in (cut.saturating_sub(3)..cut).rev() {
        let width = match bytes[start] {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => continue,
        };
        if start + width > cut
            && bytes
                .get(start..start + width)
                .is_some_and(|s| str::from_utf8(s).is_ok())
        {
            return start;
        }
    }
    cut
}

/// Caller paths retain every component, with the same escaping as peer text.
pub(crate) struct WholeLine<'a>(pub(crate) &'a [u8]);

impl fmt::Display for WholeLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        escaped(&String::from_utf8_lossy(self.0), f)
    }
}

fn escaped(text: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    straumr_base::write_escaped(text, |piece| f.write_str(piece))
}

/// The length of something, in place of its bytes.
pub(crate) struct Hidden(pub(crate) usize);

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_excerpt() {
        assert_eq!(
            Line(b"abcdefghij").excerpt(9),
            "abcd...[1 bytes omitted]...fghij"
        );
        assert_eq!(
            Line("abc€€€def".as_bytes()).excerpt(9),
            "abc...[9 bytes omitted]...def"
        );
    }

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
    fn debug_elides_the_same_peer_bytes_as_display() {
        let side = "a".repeat(59);
        // Four bytes each, so that neither cut at 60 bytes falls between characters.
        let raw = format!("{side}\u{1f600}middle\u{1f600}{side}");
        let text = ForeignText::new(raw.as_bytes());
        let name = crate::model::RemoteName::new(&raw).unwrap();
        let error = crate::client::Error::UnsafeName(
            crate::model::RemotePath::new("/").unwrap(),
            text.clone(),
            crate::model::PathFault::InvalidComponent,
        );
        let expected = format!(r#""{side}...[14 bytes omitted]...{side}""#);
        assert_eq!(format!("{name:?}"), expected);
        assert_eq!(format!("{text:?}"), expected);
        assert!(format!("{error:#?}").contains(&expected));
        assert_eq!(text.as_bytes(), raw.as_bytes());
        assert_eq!(name.as_bytes(), raw.as_bytes());
    }

    #[test]
    fn cuts_preserve_valid_characters() {
        let side = "a".repeat(59);
        let text = format!("{side}\u{1f980}\u{1f980}{side}");
        assert_eq!(
            Line(text.as_bytes()).to_string(),
            format!("{side}...[8 bytes omitted]...{side}")
        );
    }

    #[test]
    fn both_displays_escape_direction_marks() {
        let text = ForeignText::new("\u{61c}\u{200e}\u{200f}");
        let expected = r"\u{61c}\u{200e}\u{200f}";
        assert_eq!(text.to_string(), expected);
        assert_eq!(WholeLine(text.as_bytes()).to_string(), expected);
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
