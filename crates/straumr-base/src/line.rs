use std::fmt::{self, Write};

/// A single diagnostic line of at most 512 UTF-8 bytes, including the omission marker.
/// This limits output. Only pass formatters trusted to return and to omit sensitive data.
#[doc(hidden)]
pub struct Line<T>(pub T);

struct Budget<'a, 'b> {
    output: &'a mut fmt::Formatter<'b>,
    left: usize,
    full: bool,
}

/// Controls, line and paragraph separators, and marks and formatting
/// characters that can change the direction of the surrounding text.
fn is_unsafe_in_line(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// Emit each character as one piece so a byte limit never splits an escape.
#[doc(hidden)]
pub fn write_escaped(text: &str, mut emit: impl FnMut(&str) -> fmt::Result) -> fmt::Result {
    for c in text.chars() {
        let mut bytes = [0; 12];
        if is_unsafe_in_line(c) {
            let mut len = 0;
            for byte in c.escape_default() {
                bytes[len] = byte as u8;
                len += 1;
            }
            emit(std::str::from_utf8(&bytes[..len]).map_err(|_| fmt::Error)?)?;
        } else {
            emit(c.encode_utf8(&mut bytes))?;
        }
    }
    Ok(())
}

impl Write for Budget<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.full {
            return Err(fmt::Error);
        }
        write_escaped(text, |piece| {
            if piece.len() > self.left {
                self.full = true;
                return Err(fmt::Error);
            }
            self.left -= piece.len();
            self.output.write_str(piece)
        })
    }
}

impl<T: fmt::Display> fmt::Display for Line<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut budget = Budget {
            output: f,
            left: 509,
            full: false,
        };
        let result = write!(budget, "{}", self.0);
        if budget.full {
            f.write_str("...")
        } else {
            result
        }
    }
}

#[test]
fn a_line_ends_between_characters() {
    let line = Line(format!("\n\u{2028}{}", "ø".repeat(500))).to_string();
    assert!(line.starts_with(r"\n\u{2028}"));
    assert!(line.ends_with("..."));
    assert!(line.len() <= 512);
}

#[test]
fn direction_marks_are_escaped() {
    assert_eq!(
        Line("\u{61c}\u{200e}\u{200f}").to_string(),
        r"\u{61c}\u{200e}\u{200f}"
    );
}

#[test]
fn swallowing_an_error_cannot_fill_the_gap_after_a_cut() {
    let prefix = "x".repeat(508);
    let line = Line(fmt::from_fn(|f| {
        f.write_str(&prefix)?;
        assert!(f.write_str("\u{200e}").is_err());
        f.write_str("y")
    }));
    assert_eq!(line.to_string(), format!("{prefix}..."));
}
