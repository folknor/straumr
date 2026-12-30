//! A whole-body multipart reading for comparison with streaming readers.
use std::ops::Range;

use crate::http1::is_token;

#[derive(Clone, Copy)]
pub struct Limits {
    pub parts: usize,
    pub header: usize,
    pub part: u64,
    pub total: u64,
}

/// Additional constraints imposed by collecting a part or requesting text.
#[derive(Default)]
pub struct Collection {
    pub cap: Option<usize>,
    pub text: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Good,
    Malformed,
    TooLarge,
    /// Of the body and not of the form.
    Upload,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
}

pub struct Part {
    pub head: Head,
    /// All of it, or what cannot be anything else if its end is not there.
    pub content: Vec<u8>,
    /// It ends well, and is what was wished for.
    pub good: bool,
}
pub struct Form {
    pub parts: Vec<Part>,
    pub end: End,
    /// The boundaries behind the first one, with the two bytes that follow them.
    pub boundaries: Vec<Range<usize>>,
}

fn ends(behind: &[u8]) -> bool {
    matches!(behind, b"--" | b"\r\n" | [b' ' | b'\t', _])
}
/// It can still turn out to be a boundary, whatever follows.
fn may_be(rest: &[u8], marker: &[u8]) -> bool {
    marker.starts_with(rest)
        || rest
            .strip_prefix(marker)
            .is_some_and(|behind| matches!(behind, [b'-' | b'\r' | b' ' | b'\t']))
}

pub fn read(
    body: &[u8],
    boundary: &str,
    limits: Limits,
    collection: impl Fn(usize) -> Collection,
) -> Form {
    let mut form = Form {
        parts: Vec::new(),
        end: End::Good,
        boundaries: Vec::new(),
    };
    form.end = form.fill(body, boundary, limits, collection);
    form
}

impl Form {
    fn fill(
        &mut self,
        body: &[u8],
        boundary: &str,
        limits: Limits,
        collection: impl Fn(usize) -> Collection,
    ) -> End {
        let total = usize::try_from(limits.total).unwrap_or(usize::MAX);
        let all = &body[..body.len().min(total)];
        // What becomes of a form that wants more than there is.
        let missing = if all.len() < body.len() {
            End::TooLarge
        } else {
            End::Malformed
        };
        let marker = format!("\r\n--{boundary}").into_bytes();
        let first = marker.len();
        if all.len() < first {
            return missing;
        }
        if !all.starts_with(&marker[2..]) {
            return End::Malformed;
        }
        let mut at = first;
        loop {
            match &all[at - 2..at] {
                b"\r\n" => {}
                b"--" => break,
                _ => return End::Malformed,
            }
            // The headers of a part.
            let rest = &all[at..];
            let Some(len) = rest.windows(4).position(|four| four == b"\r\n\r\n") else {
                return if rest.len() > limits.header.saturating_add(3) {
                    End::TooLarge
                } else {
                    missing
                };
            };
            if len > limits.header || self.parts.len() == limits.parts {
                return End::TooLarge;
            }
            let Some(head) = head(&rest[..len]) else {
                return End::Malformed;
            };
            at += len + 4;
            // And its content.
            let rest = &all[at..];
            let mut places = rest.windows(marker.len() + 2);
            let found = places
                .position(|w| w.starts_with(&marker) && ends(&w[marker.len()..]))
                .map(|len| (len, at + len..at + len + marker.len() + 2));
            let len = found.as_ref().map_or_else(
                || {
                    let mut from = 0..rest.len();
                    let held = from.find(|&from| may_be(&rest[from..], &marker));
                    held.unwrap_or(rest.len())
                },
                |(len, _)| *len,
            );
            let request = collection(self.parts.len());
            let most = usize::try_from(limits.part).unwrap_or(usize::MAX);
            let most = most.min(request.cap.unwrap_or(usize::MAX));
            self.parts.push(Part {
                head,
                content: rest[..len].to_vec(),
                good: false,
            });
            if len > most {
                return End::TooLarge;
            }
            let Some((_, boundary)) = found else {
                return missing;
            };
            let white = matches!(all[boundary.end - 2], b' ' | b'\t');
            let text = !request.text || std::str::from_utf8(&rest[..len]).is_ok();
            at = boundary.end;
            self.boundaries.push(boundary);
            if white || !text {
                return End::Malformed;
            }
            self.parts.last_mut().expect("this one").good = true;
        }
        match &all[at..] {
            [_, _, _, ..] => End::Malformed,
            _ if all.len() < body.len() => End::TooLarge,
            b"" | b"\r\n" => End::Good,
            _ => End::Malformed,
        }
    }
}

fn head(block: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(block).ok()?;
    let (mut dispositions, mut types) = (Vec::new(), Vec::new());
    for line in text.split("\r\n") {
        let (key, value) = line.split_at(line.find(':')?);
        let value = &value[1..];
        let control = |c| matches!(c, '\0'..='\x08' | '\x0a'..='\x1f' | '\x7f'..='\u{9f}');
        if !is_token(key.as_bytes()) || value.contains(control) {
            return None;
        }
        let bare = value.trim_matches([' ', '\t']);
        match key.to_ascii_lowercase().as_str() {
            "content-disposition" => dispositions.push(disposition(value)?),
            "content-type" => types.push(bare),
            "content-transfer-encoding" => {
                let known = ["binary", "7bit", "8bit"];
                if !known.iter().any(|known| known.eq_ignore_ascii_case(bare)) {
                    return None;
                }
            }
            _ => {}
        }
    }
    let ([(name, filename)], [] | [_]) = (&dispositions[..], &types[..]) else {
        return None;
    };
    let content_type = types.first().map(|&kind| kind.to_owned());
    if let Some(kind) = &content_type
        && kind.to_ascii_lowercase().starts_with("multipart/")
    {
        return None;
    }
    Some(Head {
        name: name.clone(),
        filename: filename.clone(),
        content_type,
    })
}

/// The name and the file name.
fn disposition(value: &str) -> Option<(String, Option<String>)> {
    let (kind, rest) = value.split_once(';').unwrap_or((value, ""));
    if !kind
        .trim_matches([' ', '\t'])
        .eq_ignore_ascii_case("form-data")
    {
        return None;
    }
    // One slot for each semicolon that is not between quotes.
    let mut slots = vec![String::new()];
    let (mut quoted, mut escaped) = (false, false);
    for c in rest.chars() {
        if c == ';' && !quoted {
            slots.push(String::new());
            continue;
        }
        if c == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = quoted && c == '\\' && !escaped;
        slots.last_mut()?.push(c);
    }
    if quoted {
        return None;
    }
    let (mut names, mut files) = (Vec::new(), Vec::new());
    for slot in &slots {
        let slot = slot.trim_matches([' ', '\t']);
        if slot.is_empty() {
            continue;
        }
        let (key, value) = slot.split_once('=')?;
        let value = if value.starts_with('"') {
            unquoted(value)?
        } else {
            is_token(value.as_bytes()).then(|| value.to_owned())?
        };
        match key.to_ascii_lowercase().as_str() {
            _ if !is_token(key.as_bytes()) => return None,
            "name" => names.push(value),
            "filename" => files.push(value),
            _ => {}
        }
    }
    let ([name], [] | [_]) = (&names[..], &files[..]) else {
        return None;
    };
    (!name.is_empty()).then(|| (name.clone(), files.pop()))
}

/// What is between two quotes that are the first and the last character.
fn unquoted(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut text = String::new();
    let mut escaped = false;
    for c in inner.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' => {
                escaped = true;
                continue;
            }
            '"' => return None,
            _ => {}
        }
        text.push(c);
    }
    (!escaped).then_some(text)
}

/// RFC 2046 section 5.1.1.
pub fn is_boundary(text: &str) -> bool {
    let known = |b: u8| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b);
    (1..=70).contains(&text.len()) && !text.ends_with(' ') && text.bytes().all(known)
}
