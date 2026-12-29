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

impl Write for Budget<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            let mut bytes = [0; 12];
            let text = if c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                let mut len = 0;
                for byte in c.escape_default() {
                    bytes[len] = byte as u8;
                    len += 1;
                }
                std::str::from_utf8(&bytes[..len]).map_err(|_| fmt::Error)?
            } else {
                c.encode_utf8(&mut bytes)
            };
            if text.len() > self.left {
                self.full = true;
                return Err(fmt::Error);
            }
            self.left -= text.len();
            self.output.write_str(text)?;
        }
        Ok(())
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
