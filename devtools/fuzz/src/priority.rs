//! The `priority` of RFC 9218 against a second reading of a dictionary by RFC 9651, section 4.2.
//! That one makes a value of every member and looks at `u` and `i` only then.
use std::collections::BTreeMap;

use straumr_fuzz_engine::{Marks, Seed, Target, turn};
use straumr_http_core::h2::conn::PriorityParams;
use straumr_test_support::http1::is_tchar;

#[derive(Debug, PartialEq)]
enum Item {
    Integer(i64),
    Boolean(bool),
    /// A type that no priority has.
    Other,
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn run(&mut self, of: impl Fn(u8) -> bool) -> &'a [u8] {
        let end = self.0.iter().position(|&b| !of(b)).unwrap_or(self.0.len());
        let (run, rest) = self.0.split_at(end);
        self.0 = rest;
        run
    }
    fn next(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }
    fn take(&mut self, b: u8) -> bool {
        let there = self.0.first() == Some(&b);
        if there {
            self.0 = &self.0[1..];
        }
        there
    }

    fn key(&mut self) -> Option<&'a [u8]> {
        let key =
            self.run(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.*".contains(&b));
        let first = key.first()?;
        (first.is_ascii_lowercase() || *first == b'*').then_some(key)
    }

    fn bare(&mut self) -> Option<Item> {
        match *self.0.first()? {
            b'?' => {
                self.next();
                match self.next()? {
                    b'0' => Some(Item::Boolean(false)),
                    b'1' => Some(Item::Boolean(true)),
                    _ => None,
                }
            }
            b'"' => {
                self.next();
                loop {
                    turn();
                    match self.next()? {
                        b'"' => return Some(Item::Other),
                        b'\\' if !matches!(self.next()?, b'"' | b'\\') => return None,
                        b'\\' | b' '..=b'~' => {}
                        _ => return None,
                    }
                }
            }
            b':' => {
                self.next();
                let data = self.run(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b));
                let padding = self.run(|b| b == b'=');
                // It can be missing (section 4.2.7), and there cannot be too much of it.
                let most = [0, 0, 2, 1][data.len() % 4];
                let whole = data.len() % 4 != 1 && padding.len() <= most;
                (self.next()? == b':' && whole).then_some(Item::Other)
            }
            b'@' => {
                self.next();
                matches!(self.number()?, Item::Integer(_)).then_some(Item::Other)
            }
            b'%' => {
                self.next();
                self.take(b'"').then_some(())?;
                let mut text = Vec::new();
                loop {
                    turn();
                    match self.next()? {
                        b'"' => return String::from_utf8(text).ok().map(|_| Item::Other),
                        b'%' => {
                            let (two, rest) = self.0.split_at_checked(2)?;
                            self.0 = rest;
                            let two = std::str::from_utf8(two).ok()?;
                            let hex = |c: char| c.is_ascii_hexdigit() && !c.is_ascii_uppercase();
                            two.chars().all(hex).then_some(())?;
                            text.push(u8::from_str_radix(two, 16).ok()?);
                        }
                        b @ b' '..=b'~' => text.push(b),
                        _ => return None,
                    }
                }
            }
            b'*' | b'a'..=b'z' | b'A'..=b'Z' => {
                self.run(|b| is_tchar(b) || b":/".contains(&b));
                Some(Item::Other)
            }
            _ => self.number(),
        }
    }

    fn number(&mut self) -> Option<Item> {
        let minus = self.take(b'-');
        let whole = self.run(|b| b.is_ascii_digit());
        if whole.is_empty() {
            return None;
        }
        if self.take(b'.') {
            let part = self.run(|b| b.is_ascii_digit());
            let fits = whole.len() <= 12 && (1..=3).contains(&part.len());
            return fits.then_some(Item::Other);
        }
        if whole.len() > 15 {
            return None;
        }
        let digits = std::str::from_utf8(whole).expect("digits");
        let number: i64 = digits.parse().expect("at most 15 of them");
        Some(Item::Integer(if minus { -number } else { number }))
    }

    fn parameters(&mut self) -> Option<()> {
        while self.take(b';') {
            turn();
            self.run(|b| b == b' ');
            self.key()?;
            if self.take(b'=') {
                self.bare()?;
            }
        }
        Some(())
    }

    fn list(&mut self) -> Option<Item> {
        loop {
            turn();
            self.run(|b| b == b' ');
            if self.take(b')') {
                return Some(Item::Other);
            }
            self.bare()?;
            self.parameters()?;
            if !matches!(self.0.first(), Some(b' ' | b')')) {
                return None;
            }
        }
    }
}

/// The last value of each member. `None` if it is no dictionary.
fn dictionary(text: &[u8]) -> Option<BTreeMap<&[u8], Item>> {
    let mut at = Cursor(text);
    let mut members = BTreeMap::new();
    at.run(|b| b == b' ');
    while !at.0.is_empty() {
        turn();
        let key = at.key()?;
        let item = if !at.take(b'=') {
            Item::Boolean(true)
        } else if at.take(b'(') {
            at.list()?
        } else {
            at.bare()?
        };
        at.parameters()?;
        let _before = members.insert(key, item);
        at.run(|b| matches!(b, b' ' | b'\t'));
        if at.0.is_empty() {
            break;
        }
        if at.next()? != b',' {
            return None;
        }
        at.run(|b| matches!(b, b' ' | b'\t'));
        if at.0.is_empty() {
            return None;
        }
    }
    Some(members)
}

fn priority(data: &[u8], marks: &mut Marks) {
    let read = PriorityParams::try_parse(data);
    let read = read.map(|p| (p.urgency.index(), p.incremental));
    let members = dictionary(data);
    let expected = members.as_ref().map(|members| {
        let urgency = match members.get(&b"u"[..]) {
            Some(&Item::Integer(n @ 0..=7)) => usize::try_from(n).expect("up to 7"),
            _ => 3,
        };
        let incremental = members.get(&b"i"[..]) == Some(&Item::Boolean(true));
        (urgency, incremental)
    });
    assert_eq!(read, expected);
    let always = PriorityParams::parse(data);
    let always = (always.urgency.index(), always.incremental);
    assert_eq!(always, expected.unwrap_or((3, false)));
    match expected {
        Some((3, false)) => {}
        Some(_) => marks.reached("priority"),
        None => marks.reached("no dictionary"),
    }
    if members.is_some_and(|members| members.keys().any(|key| !matches!(*key, b"u" | b"i"))) {
        marks.reached("another member");
    }
}

pub const TARGETS: &[Target] = &[Target {
    name: "priority",
    run: priority,
    words: &[
        b"u=0",
        b"u=7",
        b"u=8",
        b"u=-0",
        b"i",
        b"i=?0",
        b"i=?1",
        b", ",
        b",\t",
        b";q=1.5",
        b"(1 a)",
        b"(\"b\";c  2 )",
        b"=:aGk=:",
        b"=:aGk:",
        b"=tok/en:",
        b"=\"a\\\"b\"",
        b"999999999999999",
        b"123456789012.125",
        b"*a_b-c.d",
        b"=@-15",
        b"=%\"%c3%bc\"",
        b"%e2%82%ac",
    ],
    seeds: || {
        vec![
            Seed::new("both", b"u=5, i", &["priority"]),
            Seed::new("the last one counts", b"  u=1,\tu=7, i=?0", &["priority"]),
            Seed::new(
                "every type of the others",
                b"x=\"a,\\\"b\", u=4;q=1.5; r, y=:aGk=:, z=tok/en, l=(1 a;b=?1  -2.5 );c, i=?1",
                &["priority", "another member"],
            ),
            Seed::new(
                "a date and a display string",
                b"u=4, d=@1659578233, s=%\"f%c3%bc\", l=(@-1 %\"%f0%9f%98%80\"), i",
                &["priority", "another member"],
            ),
            Seed::new("half a character", b"s=%\"%e2%82\"", &["no dictionary"]),
            Seed::new("uppercase hex", b"s=%\"%C3%BC\"", &["no dictionary"]),
            Seed::new("out of range", b"u=9, i=3", &[]),
            Seed::new("a comma at the end", b"u=1,", &["no dictionary"]),
            Seed::new(
                "too long a number",
                b"u=1234567890123456",
                &["no dictionary"],
            ),
            Seed::new("a list without a space", b"a=(1\"b\")", &["no dictionary"]),
            Seed::new("too much padding", b"a=:aGk==:", &["no dictionary"]),
        ]
    },
    mutate: None,
}];
