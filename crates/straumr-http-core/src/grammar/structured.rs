//! Structured Field dictionaries (RFC 9651 section 4.2, which adds dates and
//! display strings to RFC 8941).

use super::{is_ows, is_tchar};

/// The value of a member. Only the types that some field here uses have a
/// variant of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Int(i64),
    Bool(bool),
    /// Any other type, an inner list included.
    Other,
}

/// Gives `member` each member of the dictionary in order, with what the ones
/// before it have led to. `None` if any part of `value` is not well formed: then
/// the whole field is ignored, so nothing can come of the members before the
/// fault. A key can come more than once, and its last value is the one that
/// counts. Parameters are read and dropped.
pub(crate) fn dictionary<A>(
    value: &[u8],
    mut so_far: A,
    mut member: impl FnMut(A, &[u8], Item) -> A,
) -> Option<A> {
    let mut s = DictionaryCursor { b: value, at: 0 };
    s.skip_sp();
    if s.done() {
        return Some(so_far);
    }
    loop {
        let key = s.key()?;
        let item = if s.eat(b'=') {
            s.member()?
        } else {
            Item::Bool(true)
        };
        s.params()?;
        so_far = member(so_far, key, item);
        s.skip_ows();
        if s.done() {
            return Some(so_far);
        }
        if !s.eat(b',') {
            return None;
        }
        s.skip_ows();
        if s.done() {
            // A trailing comma.
            return None;
        }
    }
}

struct DictionaryCursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> DictionaryCursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.at += 1;
        Some(b)
    }

    fn done(&self) -> bool {
        self.at >= self.b.len()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    fn skip_ows(&mut self) {
        while self.peek().is_some_and(is_ows) {
            self.at += 1;
        }
    }

    fn take_while(&mut self, f: impl Fn(u8) -> bool) -> &'a [u8] {
        let start = self.at;
        while self.peek().is_some_and(&f) {
            self.at += 1;
        }
        &self.b[start..self.at]
    }

    /// `key = ( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" / "." / "*" )`
    fn key(&mut self) -> Option<&'a [u8]> {
        if !matches!(self.peek(), Some(b'a'..=b'z' | b'*')) {
            return None;
        }
        Some(
            self.take_while(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*')),
        )
    }

    /// `;key[=bare-item]` parameters, read and dropped.
    fn params(&mut self) -> Option<()> {
        while self.eat(b';') {
            self.skip_sp();
            let _ = self.key()?;
            if self.eat(b'=') {
                let _ = self.bare_item()?;
            }
        }
        Some(())
    }

    /// An item or an inner list (section 4.2.1.2). Only items can appear inside
    /// a list.
    fn member(&mut self) -> Option<Item> {
        if !self.eat(b'(') {
            return self.bare_item();
        }
        loop {
            self.skip_sp();
            if self.eat(b')') {
                return Some(Item::Other);
            }
            let _ = self.bare_item()?;
            self.params()?;
            if !matches!(self.peek(), Some(b' ' | b')')) {
                return None;
            }
        }
    }

    fn bare_item(&mut self) -> Option<Item> {
        match self.peek()? {
            b'-' | b'0'..=b'9' => self.number(),
            b'?' => {
                self.at += 1;
                match self.next()? {
                    b'0' => Some(Item::Bool(false)),
                    b'1' => Some(Item::Bool(true)),
                    _ => None,
                }
            }
            b'"' => {
                self.at += 1;
                loop {
                    match self.next()? {
                        b'"' => return Some(Item::Other),
                        b'\\' if !matches!(self.next()?, b'"' | b'\\') => return None,
                        b'\\' | 0x20..=0x7e => {}
                        _ => return None,
                    }
                }
            }
            b':' => {
                self.at += 1;
                // Section 4.2.7 permits missing base64 padding.
                // Check the final quantum without materializing the bytes.
                let data =
                    self.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'));
                let padding = self.take_while(|c| c == b'=');
                let valid = match data.len() % 4 {
                    0 => padding.is_empty(),
                    2 => padding.len() <= 2,
                    3 => padding.len() <= 1,
                    _ => false,
                };
                (valid && self.eat(b':')).then_some(Item::Other)
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'*' => {
                let _ = self.take_while(|c| is_tchar(c) || matches!(c, b':' | b'/'));
                Some(Item::Other)
            }
            // A date is an integer behind a sign of its own, and no integer.
            b'@' => {
                self.at += 1;
                matches!(self.number()?, Item::Int(_)).then_some(Item::Other)
            }
            b'%' => {
                self.at += 1;
                self.display_string()
            }
            _ => None,
        }
    }

    /// An integer (at most 15 digits) or a decimal (at most 12 digits, a
    /// dot, and 1 to 3 more).
    fn number(&mut self) -> Option<Item> {
        let negative = self.eat(b'-');
        let int = self.take_while(|c| c.is_ascii_digit());
        if int.is_empty() {
            return None;
        }
        if self.eat(b'.') {
            let frac = self.take_while(|c| c.is_ascii_digit());
            if int.len() > 12 || frac.is_empty() || frac.len() > 3 {
                return None;
            }
            return Some(Item::Other);
        }
        if int.len() > 15 {
            return None;
        }
        let mut v: i64 = 0;
        for d in int {
            v = v * 10 + i64::from(d - b'0');
        }
        Some(Item::Int(if negative { -v } else { v }))
    }

    /// What follows the `%`: a quoted string in which `%` and two lowercase hex
    /// digits stand for a byte. All of it together has to be UTF-8, which is
    /// checked one character at a time, without room for the text.
    fn display_string(&mut self) -> Option<Item> {
        if !self.eat(b'"') {
            return None;
        }
        // The character that has begun: its bytes, how many there are and how
        // many it takes.
        let mut character = [0; 4];
        let (mut have, mut width) = (0, 0);
        loop {
            let byte = match self.next()? {
                b'"' => return (have == 0).then_some(Item::Other),
                b'%' => lowercase_hex(self.next()?)? << 4 | lowercase_hex(self.next()?)?,
                b @ 0x20..=0x7e => b,
                _ => return None,
            };
            if have == 0 {
                width = match byte {
                    0..=0x7f => 1,
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    _ => return None,
                };
            }
            character[have] = byte;
            have += 1;
            if have == width {
                std::str::from_utf8(&character[..width]).ok()?;
                have = 0;
            }
        }
    }
}

fn lowercase_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(value: &[u8]) -> Option<Vec<(String, Item)>> {
        dictionary(value, Vec::new(), |mut all, key, item| {
            all.push((String::from_utf8(key.to_vec()).unwrap(), item));
            all
        })
    }

    #[test]
    fn a_dictionary_has_every_member_or_none() {
        let expected = [
            ("a", Item::Int(-7)),
            ("b", Item::Other),
            ("a", Item::Bool(true)),
            ("*c", Item::Bool(false)),
        ];
        let expected = expected.map(|(key, item)| (key.to_owned(), item));
        assert_eq!(
            members(b" a=-7;x=1,\tb=(1 \"q\");y , a, *c=?0"),
            Some(expected.to_vec())
        );
        assert_eq!(members(b""), Some(Vec::new()));
        for bad in [
            &b"a=1,"[..],
            b"a=1, b=",
            b"a=1 b",
            b"a=1, B",
            b"a=1;",
            b"a=(1",
        ] {
            assert_eq!(members(bad), None, "{bad:?}");
        }
    }

    /// RFC 9651, sections 4.2.9 and 4.2.10.
    #[test]
    fn dates_and_display_strings_are_values_wherever_an_item_is() {
        let texts: [&[u8]; 9] = [
            b"@0",
            b"@-1659578233",
            b"@999999999999999",
            b"%\"\"",
            b"%\"plain 'text' \\ \"",
            b"%\"%00%25%22\"",
            b"%\"f%c3%bc%e2%82%ac\"",
            b"%\"%f0%9f%98%80\"",
            b"%\"%f4%8f%bf%bf\"",
        ];
        let bad: [&[u8]; 18] = [
            b"@",
            b"@-",
            b"@1.5",
            b"@+1",
            b"@1234567890123456",
            b"%",
            b"%a",
            b"%\"a",
            b"%\"%C3%BC\"",
            b"%\"%c3\"",
            b"%\"%c3a\"",
            b"%\"%bc\"",
            b"%\"%c0%80\"",
            b"%\"%ed%a0%80\"",
            b"%\"%f4%90%80%80\"",
            b"%\"%f0%9f%98\"",
            b"%\"%2\"",
            b"%\"\xc3\xbc\"",
        ];
        for (all, good) in [(&texts[..], true), (&bad[..], false)] {
            for text in all {
                for (before, behind) in [("x=", ""), ("x=(1 ", " 2)"), ("x;y=", "")] {
                    let value = [b"u=1, ", before.as_bytes(), text, behind.as_bytes(), b", i"];
                    let read = members(&value.concat());
                    let text = text.escape_ascii();
                    assert_eq!(read.is_some(), good, "{before}{text}{behind}");
                    let Some(read) = read else { continue };
                    assert_eq!(read.len(), 3);
                    let item = if before == "x;y=" {
                        Item::Bool(true)
                    } else {
                        Item::Other
                    };
                    assert_eq!(read[1], ("x".to_owned(), item));
                }
            }
        }
    }
}
