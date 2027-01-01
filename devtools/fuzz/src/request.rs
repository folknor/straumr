//! What straumr-server makes of the parts of a request that it reads for an application: parameters
//! in a form, a query and a path, JSON, the type of the content, cookies, who sent it through
//! proxies, and the conditions and the range for a representation.
//!
//! Each has a second reading here. Where a specification leaves something open, that states what
//! straumr-server does.
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use futures_lite::future::block_on;
use straumr_base::time::UnixSecond;
use straumr_fuzz_engine::{MAX_INPUT, Marks, Seed, Target, turn};
use straumr_http_core::EntityTag;
use straumr_server::{
    BodyError, BodyLimit, FieldError, Method,
    web::{
        RawPath, Request,
        conditional::{Extent, Plan, Selected, plan},
        forwarded::{ClientAddress, Forwarding, Policy, WalkProblem},
        headers,
        multipart::{HeaderBytes, Limits, PartCount},
    },
};
use straumr_test_wire::{
    http_date::date,
    http1::{is_token, target_ok},
};

use crate::fields::{self, bare};

const ALL: BodyLimit = BodyLimit(MAX_INPUT as u64);

/// A request with this content of this type.
fn with_content(kind: &[&[u8]], content: &[u8]) -> Request {
    let mut request = Request::build(Method::POST, "/").header("host", "a");
    for kind in kind {
        request = request.header("content-type", kind);
    }
    request.body(content).expect("a sound request")
}

// Parameters.

fn nibble(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .map(|digit| u8::try_from(digit).expect("below 16"))
}

/// With every `%` and two digits as a byte. What only looks like that stays, or refuses all of it.
fn unescaped(text: &[u8], strict: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        turn();
        let digits = text.get(at + 1..at + 3).filter(|_| text[at] == b'%');
        let byte = digits.and_then(|d| Some(nibble(d[0])? << 4 | nibble(d[1])?));
        if text[at] == b'%' && byte.is_none() && strict {
            return None;
        }
        out.push(byte.unwrap_or(text[at]));
        at += if byte.is_some() { 3 } else { 1 };
    }
    Some(out)
}

/// The parser of `application/x-www-form-urlencoded` in the URL standard.
fn pairs(text: &[u8]) -> Vec<(String, String)> {
    let decoded = |part: &[u8]| {
        let spaced: Vec<u8> = part
            .iter()
            .map(|&b| if b == b'+' { b' ' } else { b })
            .collect();
        let bytes = unescaped(&spaced, false).expect("nothing is refused");
        String::from_utf8_lossy(&bytes).into_owned()
    };
    text.split(|&b| b == b'&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let end = part.iter().position(|&b| b == b'=');
            let value = end.map_or(&[][..], |end| &part[end + 1..]);
            (decoded(&part[..end.unwrap_or(part.len())]), decoded(value))
        })
        .collect()
}

fn urlencoded(data: &[u8], marks: &mut Marks) {
    const FORM: &[&[u8]] = &[b"application/x-www-form-urlencoded"];
    if data.len() > MAX_INPUT {
        return;
    }
    let expected = pairs(data);
    let read = block_on(with_content(FORM, data).form::<Vec<(String, String)>>(ALL));
    assert_eq!(read.expect("every text is a form"), expected);
    if expected
        .iter()
        .any(|(name, value)| !name.is_empty() && !value.is_empty())
    {
        marks.reached("form");
    }

    let text = crate::text::text(data);
    let target = format!("/?{text}");
    let request = Request::build(Method::GET, &target).header("host", "a");
    let request = request.body(Vec::new());
    assert_eq!(request.is_ok(), target_ok(b"GET", target.as_bytes()));
    if let Ok(request) = request {
        let read = request.query::<Vec<(String, String)>>();
        assert_eq!(read.expect("every query is one"), pairs(text.as_bytes()));
        if !text.is_empty() {
            marks.reached("query");
        }
    }

    let decoded = unescaped(text.as_bytes(), true).and_then(|bytes| String::from_utf8(bytes).ok());
    assert_eq!(RawPath::new(text).decode(), decoded);
    if decoded.is_some_and(|decoded| decoded != text) {
        marks.reached("path");
    }
}

// JSON.

struct Json<'a>(&'a [u8]);
impl Json<'_> {
    fn blank(&mut self) {
        while let [b' ' | b'\t' | b'\n' | b'\r', rest @ ..] = self.0 {
            turn();
            self.0 = rest;
        }
    }
    fn take(&mut self, word: &[u8]) -> bool {
        let rest = self.0.strip_prefix(word);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }
    fn digits(&mut self) -> usize {
        let n = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
        self.0 = &self.0[n..];
        n
    }
    fn number(&mut self) -> bool {
        self.take(b"-");
        if !self.take(b"0") && self.digits() == 0 {
            return false;
        }
        if self.take(b".") && self.digits() == 0 {
            return false;
        }
        if self.take(b"e") || self.take(b"E") {
            if !self.take(b"+") {
                self.take(b"-");
            }
            return self.digits() > 0;
        }
        true
    }
    /// Behind its first quotation mark.
    fn string(&mut self) -> bool {
        loop {
            turn();
            let rest = match self.0 {
                [b'"', rest @ ..] => {
                    self.0 = rest;
                    return true;
                }
                [b'\\', b'u', a, b, c, d, rest @ ..]
                    if [a, b, c, d].iter().all(|b| b.is_ascii_hexdigit()) =>
                {
                    rest
                }
                [
                    b'\\',
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't',
                    rest @ ..,
                ] => rest,
                [b' '..=b'[' | b']'.., rest @ ..] => rest,
                _ => return false,
            };
            self.0 = rest;
        }
    }
    /// Whether all of it is one value, by RFC 8259.
    fn is_value(&mut self) -> bool {
        // What is open: an object, or else an array.
        let mut open: Vec<bool> = Vec::new();
        loop {
            turn();
            self.blank();
            let begun = if self.take(b"{") {
                open.push(true);
                self.blank();
                !self.take(b"}")
            } else if self.take(b"[") {
                open.push(false);
                self.blank();
                !self.take(b"]")
            } else {
                let word = self.take(b"null") || self.take(b"true") || self.take(b"false");
                if !word
                    && !(if self.take(b"\"") {
                        self.string()
                    } else {
                        self.number()
                    })
                {
                    return false;
                }
                open.push(false);
                false
            };
            // The value that was open last is whole, and so may be those around it.
            let mut whole = !begun;
            while whole {
                turn();
                open.pop();
                self.blank();
                let Some(&object) = open.last() else {
                    return self.0.is_empty();
                };
                if !self.take(if object { b"}" } else { b"]" }) {
                    if !self.take(b",") {
                        return false;
                    }
                    whole = false;
                }
            }
            if open.last() == Some(&true) {
                self.blank();
                if !self.take(b"\"") || !self.string() {
                    return false;
                }
                self.blank();
                if !self.take(b":") {
                    return false;
                }
            }
        }
    }
}

/// The numbers in an array of nothing else.
fn numbers(text: &str) -> Option<Vec<u32>> {
    let blank = [' ', '\t', '\n', '\r'];
    let inner = text
        .trim_matches(blank)
        .strip_prefix('[')?
        .strip_suffix(']')?;
    if inner.trim_matches(blank).is_empty() {
        return Some(Vec::new());
    }
    let number = |part: &str| {
        let digits = part.trim_matches(blank);
        let short = digits == "0" || !digits.starts_with('0');
        let good = short && digits.bytes().all(|b| b.is_ascii_digit());
        digits.parse().ok().filter(|_| good)
    };
    inner.split(',').map(number).collect()
}

fn json(data: &[u8], marks: &mut Marks) {
    if data.len() > MAX_INPUT {
        return;
    }
    let read = block_on(with_content(&[b"application/json"], data).json::<Vec<u32>>(ALL));
    let text = std::str::from_utf8(data);
    let is_json = text.is_ok() && Json(data).is_value();
    match (read, text.ok().and_then(numbers)) {
        (read, Some(numbers)) => {
            assert!(is_json);
            assert_eq!(read.expect("numbers"), numbers);
            marks.reached("numbers");
        }
        (Err(BodyError::Content(error)), None) => {
            assert_eq!(error.is_malformed(), !is_json);
            marks.reached(if is_json { "other JSON" } else { "malformed" });
        }
        (other, None) => panic!("{other:?}"),
    }
    if let Err(error) = text {
        // It says where the first byte is that is none of a text.
        let before = &data[..error.valid_up_to()];
        let line = 1 + before.iter().filter(|&&b| b == b'\n').count();
        let begin = before
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |at| at + 1);
        let read = block_on(with_content(&[b"application/json"], data).json::<Vec<u32>>(ALL));
        let Err(BodyError::Content(straumr_server::ContentError::Json { position, .. })) = read
        else {
            panic!("another error than before");
        };
        assert_eq!(
            (position.line, position.column),
            (line, std::num::NonZeroUsize::new(before.len() - begin + 1))
        );
    }
}

// The type of the content.

const HTTP_BLANK: [char; 2] = [' ', '\t'];

/// The type and the subtype in lower case, and how many parameters there are. RFC 9110 sections 8.3.1
/// and 5.6.6.
fn media(field: &str) -> Option<(String, String, usize)> {
    let (essence, mut rest) = field.split_at(field.find(';').unwrap_or(field.len()));
    let (kind, subtype) = essence.trim_matches(HTTP_BLANK).split_once('/')?;
    let named = is_token(kind.as_bytes()) && is_token(subtype.as_bytes());
    let mut count = 0;
    while let Some(behind) = rest.strip_prefix(';') {
        turn();
        rest = behind.trim_start_matches(HTTP_BLANK);
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let (name, value) = rest.split_once('=')?;
        if !is_token(name.as_bytes()) {
            return None;
        }
        let mut chars = value.char_indices();
        let end = if value.starts_with('"') {
            chars.next();
            let mut escaped = false;
            let close = chars.find(|&(_, c)| {
                let closes = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                closes
            });
            close?.0 + 1
        } else {
            let end = value.find(';').unwrap_or(value.len());
            if !is_token(value[..end].trim_end_matches(HTTP_BLANK).as_bytes()) {
                return None;
            }
            end
        };
        count += 1;
        rest = value[end..].trim_start_matches(HTTP_BLANK);
    }
    (named && rest.is_empty()).then(|| {
        (
            kind.to_ascii_lowercase(),
            subtype.to_ascii_lowercase(),
            count,
        )
    })
}

/// Why a body with these types is not read, for a reader of the types that `fits` names.
fn declared(kinds: &[&[u8]], fits: impl Fn(&str, &str) -> bool) -> Option<FieldError> {
    let kind = match kinds {
        [] => return Some(FieldError::Missing),
        [kind] => std::str::from_utf8(kind),
        _ => return Some(FieldError::Duplicate),
    };
    let Ok(kind) = kind else {
        return Some(FieldError::NonText);
    };
    match media(kind) {
        None => Some(FieldError::Malformed),
        Some((kind, subtype, _)) if fits(&kind, &subtype) => None,
        Some(_) => Some(FieldError::Unsupported),
    }
}

fn media_type(data: &[u8], marks: &mut Marks) {
    let Some(lines) = fields::lines(data) else {
        return;
    };
    let kinds: Vec<_> = lines.into_iter().map(bare).collect();
    fn reason<T>(read: &Result<T, BodyError>) -> Option<FieldError> {
        match read {
            Err(BodyError::UnsupportedType(error)) => Some(error.reason),
            _ => None,
        }
    }
    let is_json = |kind: &str, subtype: &str| {
        let name = subtype.strip_suffix("+json");
        kind == "application" && (subtype == "json" || name.is_some_and(|name| !name.is_empty()))
    };
    let read = block_on(with_content(&kinds, b"").json::<Vec<u32>>(ALL));
    let json = declared(&kinds, is_json);
    assert_eq!(reason(&read), json);
    let read = block_on(with_content(&kinds, b"").form::<Vec<(String, String)>>(ALL));
    let form = declared(&kinds, |kind, subtype| {
        (kind, subtype) == ("application", "x-www-form-urlencoded")
    });
    assert_eq!(reason(&read), form);
    let limits = Limits {
        parts: PartCount(1),
        header: HeaderBytes(1),
        part: ALL,
        total: ALL,
    };
    let read = with_content(&kinds, b"").multipart(limits);
    let multipart = declared(&kinds, |kind, subtype| {
        (kind, subtype) == ("multipart", "form-data")
    });
    assert_eq!(reason(&read), multipart);

    if [&json, &form, &multipart].contains(&&None) {
        let kind = std::str::from_utf8(kinds[0]).expect("it was read");
        let count = media(kind).expect("it was read").2;
        marks.reached(if count > 0 { "parameters" } else { "type" });
    } else if json == Some(FieldError::Unsupported) {
        marks.reached("another type");
    }
}

// Cookies.

/// Name and value of each pair with an equals sign and a name that is text, and whether it is sound.
/// RFC 6265 section 4.1.1, without the quotation marks around a value.
fn crumbs<'a>(lines: &[&'a [u8]]) -> Vec<(&'a str, Option<&'a str>)> {
    let octet = |b: &u8| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\');
    let mut found = Vec::new();
    for pair in lines.iter().flat_map(|line| line.split(|&b| b == b';')) {
        let pair = bare(pair);
        let Some(end) = pair.iter().position(|&b| b == b'=') else {
            continue;
        };
        let (name, value) = (&pair[..end], &pair[end + 1..]);
        let sound = is_token(name) && value.iter().all(octet);
        if let Ok(name) = std::str::from_utf8(bare(name)) {
            let value = std::str::from_utf8(value).ok().filter(|_| sound);
            found.push((name, value));
        }
    }
    found
}

fn cookies(data: &[u8], marks: &mut Marks) {
    let Some(lines) = fields::lines(data) else {
        return;
    };
    let crumbs = crumbs(&lines);
    fields::request("Cookie", &lines, |head| {
        let sound = crumbs
            .iter()
            .filter_map(|&(name, value)| Some((name, value?)));
        assert!(headers::cookies(head).eq(sound));
        let names: BTreeSet<_> = crumbs.iter().map(|(name, _)| *name).collect();
        if !names.contains("absent") {
            assert_eq!(headers::cookie(head, "absent"), Ok(None));
        }
        for name in names {
            let mut own = crumbs.iter().filter(|(other, _)| *other == name);
            let expected = match (own.next(), own.next()) {
                (_, Some(_)) => Err(FieldError::Duplicate),
                (Some((_, Some(value))), None) => Ok(Some(*value)),
                _ => Err(FieldError::Malformed),
            };
            assert_eq!(headers::cookie(head, name), expected);
            marks.reached(match expected {
                Ok(_) => "cookie",
                Err(FieldError::Duplicate) => "twice",
                Err(_) => "bad cookie",
            });
        }
    });
}

// Who sent it.

/// The elements of a line, the last one first. A comma parts two of them if the quotation marks
/// behind it come in pairs: whoever has added what is there has seen to that, and nobody vouches
/// for what is in front.
fn elements(line: &[u8], quotes: bool) -> Vec<Option<&[u8]>> {
    if quotes && line.contains(&b'\\') {
        return vec![None];
    }
    let even = |rest: &[u8]| !quotes || rest.iter().filter(|&&b| b == b'"').count() % 2 == 0;
    let (mut found, mut end) = (Vec::new(), line.len());
    for at in (0..line.len()).rev() {
        if line[at] == b',' && even(&line[at..end]) {
            found.push(Some(bare(&line[at + 1..end])));
            end = at;
        }
    }
    found.push(even(&line[..end]).then(|| bare(&line[..end])));
    found.retain(|element| *element != Some(b""));
    found
}

/// Without a port, a zone or a name.
fn address(text: &str) -> Option<IpAddr> {
    let inner = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    match inner {
        Some(v6) => v6.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        None => text.parse().ok(),
    }
}

/// A node of RFC 7239, section 6, that is an address.
fn node(text: &str) -> Option<IpAddr> {
    let behind = text.rfind(']').map_or(0, |at| at + 1);
    let colon = text[behind..].find(':').map(|at| behind + at);
    let (host, port) = text.split_at(colon.unwrap_or(text.len()));
    let port_good = match port.strip_prefix(':') {
        None => true,
        Some(port) => match port.strip_prefix('_') {
            Some(name) => {
                let good = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
                !name.is_empty() && name.bytes().all(good)
            }
            None => {
                let digits =
                    (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
                digits && port.parse::<u32>().is_ok_and(|port| port <= 65_535)
            }
        },
    };
    let address = if host.starts_with('[') {
        address(host)
    } else {
        host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    };
    address.filter(|_| port_good)
}

/// The address in the `for` of an element. The parameters have to be sound, each of them there
/// once and none of them empty.
/// Only the comma list permits surrounding whitespace. Each pair must match
/// token "=" (token / quoted-string) exactly.
fn sender(element: &[u8]) -> Option<IpAddr> {
    let mut names = BTreeSet::new();
    let (mut found, mut begin) = (None, 0);
    let ends: Vec<_> = (0..=element.len())
        .filter(|&at| at == element.len() || element[at] == b';')
        .filter(|&at| element[..at].iter().filter(|&&b| b == b'"').count() % 2 == 0)
        .collect();
    for end in ends {
        let pair = &element[begin..end];
        begin = end + 1;
        let equals = pair.iter().position(|&b| b == b'=')?;
        let (name, value) = (&pair[..equals], &pair[equals + 1..]);
        let value = match value {
            [b'"', inner @ .., b'"'] if !inner.contains(&b'"') => inner,
            value if is_token(value) => value,
            _ => return None,
        };
        if !is_token(name) || !names.insert(name.to_ascii_lowercase()) {
            return None;
        }
        if name.eq_ignore_ascii_case(b"for") {
            found = Some(node(std::str::from_utf8(value).ok()?)?);
        }
    }
    found.filter(|_| begin > element.len())
}

fn forwarded(data: &[u8], marks: &mut Marks) {
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let Some(lines) = fields::lines(data) else {
        return;
    };
    let lines: Vec<_> = lines.into_iter().map(bare).collect();
    let most = usize::from(choice >> 2 & 7);
    let (field, name) = [
        (Forwarding::Forwarded, "Forwarded"),
        (Forwarding::XForwardedFor, "X-Forwarded-For"),
        (Forwarding::RealIp, "X-Real-IP"),
    ][usize::from(choice % 4 % 3)];
    let trusted = |ip: IpAddr| matches!(ip, IpAddr::V4(ip) if ip.octets()[0] == 10);
    let quotes = field == Forwarding::Forwarded;

    let alone = field != Forwarding::RealIp || (lines.len() == 1 && !lines[0].contains(&b','));
    let walk = || {
        if lines.is_empty() {
            return Err(WalkProblem::Missing);
        }
        if !alone {
            return Err(WalkProblem::Malformed);
        }
        let (mut hops, mut last) = (0, None);
        for line in lines.iter().rev() {
            if line.is_empty() {
                return Err(WalkProblem::Malformed);
            }
            for element in elements(line, quotes) {
                if hops == most {
                    return Err(WalkProblem::TooManyHops);
                }
                hops += 1;
                let found = element.and_then(|element| match quotes {
                    true => sender(element),
                    false => address(std::str::from_utf8(element).ok()?),
                });
                let found = found.ok_or(WalkProblem::Malformed)?.to_canonical();
                last = Some((found, hops));
                if !trusted(found) {
                    return last.ok_or(WalkProblem::Malformed);
                }
            }
        }
        last.ok_or(WalkProblem::Malformed)
    };
    let expected = walk();
    let policy = Policy::new(
        field,
        most,
        |peer| matches!(peer,straumr_server::web::Peer::Tcp(s) if trusted(s.ip())),
        trusted,
    );
    fields::request(name, &lines, |head| {
        let peer = |ip| straumr_server::web::Peer::Tcp(std::net::SocketAddr::new(ip, 80));
        let read = policy.resolve(head, peer(IpAddr::from([10, 0, 0, 1])));
        let read = read.map(|client| match client {
            ClientAddress::Header {
                address,
                field: own,
                hops,
            } if own == field => (address, hops),
            other => panic!("{other:?}"),
        });
        assert_eq!(read.map_err(|error| error.problem), expected);
        // Whoever is not trusted is the client, whatever it says.
        let stranger = IpAddr::from([192, 0, 2, 1]);
        let read = policy.resolve(head, peer(stranger)).expect("no walk");
        assert!(matches!(read, ClientAddress::Transport(_)));
        assert_eq!(read.ip(), Some(stranger));
    });
    match expected {
        Ok((_, 1)) => marks.reached("header"),
        Ok(_) => marks.reached("hops"),
        Err(WalkProblem::Malformed) => marks.reached("malformed"),
        Err(WalkProblem::TooManyHops) => marks.reached("too many hops"),
        Err(_) => {}
    }
}

// Conditions and ranges.

/// 2020-01-01T00:00:00Z.
const NOW: u64 = 1_577_836_800;
/// Sunday, 6 November 1994, 08:49:37, as in RFC 9110.
const CHANGED: u64 = 784_111_777;

/// Whether it is weak, and what is between the quotation marks.
fn tag(text: &[u8]) -> Option<(bool, &[u8])> {
    let opaque = text.strip_prefix(b"W/").unwrap_or(text);
    let inner = opaque.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let good = |b: &u8| *b > b' ' && *b != b'"' && *b != 0x7f;
    let weak = opaque.len() < text.len();
    inner.iter().all(good).then_some((weak, inner))
}

/// What the lines of a list of tags say of `own`. `None` if they are no such list.
fn listed(lines: &[&[u8]], own: Option<(bool, &[u8])>, strong: bool) -> Option<bool> {
    if matches!(lines, [b"*"]) {
        return Some(true);
    }
    let mut found = false;
    for line in lines {
        // A tag has no quotation mark in it, so every second one ends one.
        let marks: Vec<_> = (0..line.len()).filter(|&at| line[at] == b'"').collect();
        let commas = (0..line.len()).filter(|&at| line[at] == b',');
        let outside = |at: &usize| marks.partition_point(|mark| mark < at) % 2 == 0;
        let mut begin = 0;
        for end in commas.filter(outside).chain([line.len()]) {
            let member = bare(&line[begin..end]);
            begin = end + 1;
            if !member.is_empty() {
                let (weak, opaque) = tag(member)?;
                found |= own.is_some_and(|own| own.1 == opaque && !(strong && (weak || own.0)));
            }
        }
    }
    Some(found)
}

/// As a number of any size, by its digits: the longer one is the larger one.
fn size(digits: &str) -> Option<(usize, &str)> {
    let good = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    let short = digits.trim_start_matches('0');
    good.then_some((short.len(), short))
}

/// RFC 9110 section 14.1.2, with one range. `None` if it is to be ignored.
fn spanned(field: &str, len: u64) -> Option<Plan> {
    let (unit, set) = field.split_once('=')?;
    let one = set.trim_matches([',', ' ', '\t']);
    let (from, to) = one
        .split_once('-')
        .filter(|_| unit.eq_ignore_ascii_case("bytes"))?;
    let len_digits = len.to_string();
    let end = size(&len_digits)?;
    // Of one that is below the length.
    let value = |(_, digits): (usize, &str)| {
        let digits = digits.bytes().map(|b| u64::from(b - b'0'));
        digits.fold(0, |n, digit| n * 10 + digit)
    };
    let (first, last) = if from.is_empty() {
        let count = size(to)?;
        if count.0 == 0 || len == 0 {
            return Some(Plan::Unsatisfiable);
        }
        (len - if count < end { value(count) } else { len }, len - 1)
    } else {
        let first = size(from)?;
        let last = if to.is_empty() { None } else { Some(size(to)?) };
        if last.is_some_and(|last| last < first) {
            return None;
        }
        if first >= end {
            return Some(Plan::Unsatisfiable);
        }
        let last = last.filter(|last| *last < end);
        (value(first), last.map_or(len - 1, value))
    };
    Some(partial(first, last))
}

fn conditions<'a>(
    head: &straumr_server::RequestMessage<'a>,
) -> straumr_server::web::conditional::Conditions<'a> {
    straumr_server::web::conditional::Conditions::new(
        *head,
        &straumr_server::Clocks {
            wall: straumr_base::Shared::new(straumr_test_support::HandClock::dated(
                UnixSecond::new(NOW.cast_signed()),
            )),
            ..Default::default()
        },
    )
}
/// There is no other way to make one.
fn partial(first: u64, last: u64) -> Plan {
    let field = format!("bytes={first}-{last}");
    let plan = fields::request("Range", &[field.as_bytes()], |head| {
        plan(
            conditions(head),
            Selected {
                tag: None,
                modified: None,
                extent: Some(Extent(u64::MAX)),
            },
        )
    });
    let Plan::Partial(range) = plan else {
        panic!("{plan:?}");
    };
    assert_eq!((range.start(), range.end_inclusive()), (first, last));
    assert_eq!(range.count(), last - first + 1);
    plan
}

const CONDITIONS: [(u8, &str); 6] = [
    (b'm', "If-Match"),
    (b'n', "If-None-Match"),
    (b'u', "If-Unmodified-Since"),
    (b's', "If-Modified-Since"),
    (b'g', "If-Range"),
    (b'r', "Range"),
];

/// An input is a byte for the method and the representation, and lines. The first letter of each
/// says which field it is.
fn conditional(data: &[u8], marks: &mut Marks) {
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let Some(lines) = fields::lines(data) else {
        return;
    };
    let method = ["GET", "HEAD", "PUT", "QUERY"][usize::from(choice & 3)];
    let tags: [Option<&[u8]>; 4] = [None, Some(b"\"a\""), Some(b"W/\"a\""), Some(b"\"a,\\\"")];
    let own = tags[usize::from(choice >> 2 & 3)];
    let modified = (choice >> 4 & 1 != 0).then_some(CHANGED);
    let len = [None, Some(0), Some(10), Some(u64::MAX)][usize::from(choice >> 5 & 3)];
    let sent: Vec<(&str, &[u8])> = lines
        .iter()
        .filter_map(|line| {
            let (letter, value) = line.split_first()?;
            let (_, name) = CONDITIONS.iter().find(|(own, _)| own == letter)?;
            Some((*name, bare(value)))
        })
        .collect();
    let of = |name: &str| -> Vec<&[u8]> {
        let same = sent.iter().filter(|(own, _)| *own == name);
        same.map(|(_, value)| *value).collect()
    };
    let text = |name: &str| match of(name)[..] {
        [value] => std::str::from_utf8(value).ok(),
        _ => None,
    };
    let time = |name| Some((modified?, date(text(name)?.as_bytes(), Some(NOW))?.1));

    // RFC 9110 section 13.2.2.
    let expected = || {
        let read = own.map(|own| tag(own).expect("a tag"));
        let (matches, others) = (of("If-Match"), of("If-None-Match"));
        let failed = if matches.is_empty() {
            time("If-Unmodified-Since").is_some_and(|(own, since)| own > since)
        } else {
            listed(&matches, read, true) != Some(true)
        };
        if failed {
            return Plan::PreconditionFailed;
        }
        let looks = method != "PUT";
        if others.is_empty() {
            let old = time("If-Modified-Since").is_some_and(|(own, since)| own <= since);
            if looks && old {
                return Plan::NotModified;
            }
        } else {
            match (listed(&others, read, false), looks) {
                (Some(true), true) => return Plan::NotModified,
                (Some(true) | None, false) => return Plan::PreconditionFailed,
                _ => {}
            }
        }
        let Some(len) = len.filter(|_| matches!(method, "GET" | "QUERY")) else {
            return Plan::Full;
        };
        // Only a strong tag says that the rest belongs to the part that is there.
        let current = match of("If-Range")[..] {
            [] => true,
            [value] => read.is_some_and(|own| !own.0 && tag(value) == Some(own)),
            _ => false,
        };
        let range = text("Range").filter(|_| current);
        range
            .and_then(|range| spanned(range, len))
            .unwrap_or(Plan::Full)
    };
    let expected = expected();
    let selected_tag = own.map(|own| EntityTag::parse(own).expect("a tag"));
    let at = |second: u64| UnixSecond::new(second.cast_signed());
    let read = fields::request_with(method, &sent, |head| {
        let selected = Selected {
            tag: selected_tag.as_ref(),
            modified: modified.map(at),
            extent: len.map(Extent),
        };
        plan(conditions(head), selected)
    });
    assert_eq!(read, expected);
    for (_, value) in &sent {
        assert_eq!(EntityTag::parse(value).is_some(), tag(value).is_some());
    }
    match expected {
        Plan::Full => {}
        Plan::Partial(_) => marks.reached("range"),
        Plan::Unsatisfiable => marks.reached("unsatisfiable"),
        Plan::NotModified => marks.reached("not modified"),
        Plan::PreconditionFailed => marks.reached("failed"),
    }
    if sent.iter().any(|(_, value)| tag(value).is_some()) {
        marks.reached("tag");
    }
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "urlencoded",
        run: urlencoded,
        words: &[
            b"a=b",
            b"&",
            b"=",
            b"+",
            b"%20",
            b"%",
            b"%2",
            b"%2B",
            b"%26",
            b"%3d",
            b"%C3%A5",
            b"%ff",
            b"%%",
            b"\xc3\xa5",
            b"/",
            b"?",
            b"#",
        ],
        seeds: || {
            vec![
                Seed::new("pairs", b"a=b+c&d=%26%3D&&e&=f", &["form", "query", "path"]),
                Seed::new("what only looks escaped", b"a=%2&b=%zz%", &["form"]),
                Seed::new("no text", b"%ff=\xffa", &["form", "query"]),
                Seed::new("a path", b"a%20b/%C3%A5+", &["query", "path"]),
                Seed::new("a space", b"a= b", &["form"]),
                Seed::new("nothing", b"", &[]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "json",
        run: json,
        words: &[
            b"[",
            b"]",
            b"{",
            b"}",
            b",",
            b":",
            b"\"a\"",
            b"\"\\u00e5\"",
            b"\"\\ud800\"",
            b"-0",
            b"0",
            b"1e5",
            b"1E-400",
            b".5",
            b"4294967295",
            b"4294967296",
            b"null",
            b"true",
            b"false",
            b" \n\t\r",
            b"\\",
            b"\x0b",
            b"\xff",
            b"\xc3\xa5",
        ],
        seeds: || {
            vec![
                Seed::new("numbers", b" [1, 20 ,4294967295]\n", &["numbers"]),
                Seed::new("no numbers", b"[ ]", &["numbers"]),
                Seed::new("too large", b"[4294967296]", &["other JSON"]),
                Seed::new(
                    "every kind",
                    b"{\"a\\n\\u00e5\": [null, true, {}, [], -0.5e+3], \"b\":\"\xc3\xa5\"}",
                    &["other JSON"],
                ),
                Seed::new("a comma too many", b"[1,]", &["malformed"]),
                Seed::new("a zero in front", b"[01]", &["malformed"]),
                Seed::new("two values", b"[1] 2", &["malformed"]),
                Seed::new("an object without a value", b"{\"a\"}", &["malformed"]),
                Seed::new("no text", b"[1,\n 2\xff]", &["malformed"]),
                Seed::new("deep", b"[".repeat(3000), &["malformed"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "media_type",
        run: media_type,
        words: &[
            b"application/json",
            b"APPLICATION/",
            b"+json",
            b"application/x-www-form-urlencoded",
            b"multipart/form-data",
            b"text/plain",
            b"; charset=utf-8",
            b"; a=\"b;c\\\"\"",
            b";",
            b" ;\t",
            b"=",
            b"\"",
            b"\\",
            b"/",
            b",",
            b"\n",
            b"\xc3\xa5",
            b"\xff",
        ],
        seeds: || {
            vec![
                Seed::new("JSON", b"Application/JSON", &["type"]),
                Seed::new("with a suffix", b"application/problem+json", &["type"]),
                Seed::new("only a suffix", b"application/+json", &["another type"]),
                Seed::new(
                    "parameters",
                    b"application/x-www-form-urlencoded ; ;charset=utf-8 ; a=\"b;\\\"c\"\t;",
                    &["parameters"],
                ),
                Seed::new(
                    "a form in parts",
                    b"multipart/form-data; boundary=\"\xc3\xa5\"",
                    &["parameters"],
                ),
                Seed::new("another", b"text/plain; charset=utf-8", &["another type"]),
                Seed::new("two in one", b"application/json, text/plain", &[]),
                Seed::new("two of them", b"application/json\napplication/json", &[]),
                Seed::new("no end of a text", b"application/json; a=\"b\\\"", &[]),
                Seed::new("a space before the value", b"application/json; a= b", &[]),
                Seed::new("no text", b"application/json; a=\"\xff\"", &[]),
                Seed::new("none", b"", &[]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "cookies",
        run: cookies,
        words: &[
            b"a=b",
            b"; ",
            b";",
            b"=",
            b"\"",
            b" ",
            b"\t",
            b",",
            b"\\",
            b"\n",
            b"\xc3\xa5",
            b"\xff",
        ],
        seeds: || {
            vec![
                Seed::new("some", b"a=b; c==d;e=", &["cookie"]),
                Seed::new("twice", b"a=b\na=c", &["twice"]),
                Seed::new(
                    "a space in front of the sign",
                    b"a =b; \xc3\xa5=c",
                    &["bad cookie"],
                ),
                Seed::new("a quoted value", b"a=\"b\"; c", &["bad cookie"]),
                Seed::new("a name that is no text", b"\xff=a", &[]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "forwarded",
        run: forwarded,
        words: &[
            b"for=",
            b"for=10.0.0.2",
            b"FOR=\"[2001:db8::1]:80\"",
            b"by=\"a, b\"",
            b"proto=https",
            b"for=unknown",
            b"for=_a",
            b":_p",
            b":65535",
            b":65536",
            b"[::ffff:10.0.0.1]",
            b"192.0.2.9",
            b"10.1.1.1",
            b";",
            b",",
            b", ",
            b"\"",
            b"\\",
            b"\n",
            b"\t",
        ],
        seeds: || {
            // The field, and at most so many hops.
            let choice = |field: u8, most: u8| field | most << 2;
            let seed = |name, choice: u8, lines: &[u8], reaches| {
                Seed::new(name, [&[choice][..], lines].concat(), reaches)
            };
            vec![
                seed("one", choice(0, 7), b"for=192.0.2.9;proto=https", &["header"]),
                seed(
                    "through others",
                    choice(0, 7),
                    b"for=1.2.3.4, For=\"[2001:db8::1]:_p\"\nby=\"a, b\";for=10.0.0.2, for=\"10.0.0.3:80\"",
                    &["hops"],
                ),
                seed("too many", choice(0, 1), b"for=10.0.0.2, for=10.0.0.3", &["too many hops"]),
                seed("before equals", choice(0, 7), b"for =1.2.3.4", &["malformed"]),
                seed("after equals", choice(0, 7), b"for= 1.2.3.4", &["malformed"]),
                seed("inside token", choice(0, 7), b"for=1.2.3.4;x=a\tb", &["malformed"]),
                seed("before semicolon", choice(0, 7), b"for=1.2.3.4 ;x=a", &["malformed"]),
                seed("after semicolon", choice(0, 7), b"for=1.2.3.4; x=a", &["malformed"]),
                seed("a name", choice(0, 7), b"for=unknown", &["malformed"]),
                seed("twice", choice(0, 7), b"for=192.0.2.9;for=192.0.2.9", &["malformed"]),
                seed("a mark that a client has left open", choice(0, 7), b"for=\"x, for=192.0.2.9", &["header"]),
                seed("and nobody behind it", choice(0, 7), b"for=\"x, for=10.0.0.2", &["malformed"]),
                seed("a list", choice(1, 7), b"192.0.2.9, ,[::ffff:10.0.0.1], 10.0.0.2", &["hops"]),
                seed("a port in the list", choice(1, 7), b"192.0.2.9:80", &["malformed"]),
                seed("a single one", choice(2, 7), b"2001:db8::1", &["header"]),
                seed("two for a single one", choice(2, 7), b"192.0.2.9\n192.0.2.9", &["malformed"]),
                seed("no field", choice(0, 7), b"", &[]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "conditional",
        run: conditional,
        words: &[
            b"m\"a\"",
            b"nW/\"a\"",
            b"n*",
            b"m*",
            b"g\"a\"",
            b"rbytes=",
            b"rbytes=0-1",
            b"rbytes=-5",
            b"rbytes=5-",
            b"-18446744073709551616",
            b"18446744073709551615-",
            b", ",
            b"\n",
            b"\"",
            b"\\\"",
            b"000",
            b"uSun, 06 Nov 1994 08:49:37 GMT",
            b"sSun, 06 Nov 1994 08:49:36 GMT",
            b"sSunday, 06-Nov-94 08:49:37 GMT",
            b"\xff",
        ],
        seeds: || {
            const GET: u8 = 0;
            const PUT: u8 = 2;
            const STRONG: u8 = 1 << 2;
            const WEAK: u8 = 2 << 2;
            const COMMA: u8 = 3 << 2;
            const DATED: u8 = 1 << 4;
            const TEN: u8 = 2 << 5;
            const MOST: u8 = 3 << 5;
            let seed = |name, choice: u8, lines: &[u8], reaches| {
                Seed::new(name, [&[choice][..], lines].concat(), reaches)
            };
            vec![
                seed(
                    "a part",
                    GET | TEN,
                    b"rBytes=, 02-18446744073709551616 ,",
                    &["range"],
                ),
                seed(
                    "the last ones",
                    GET | MOST,
                    b"rbytes=-18446744073709551616",
                    &["range"],
                ),
                seed(
                    "behind the end",
                    GET | TEN,
                    b"rbytes=10-",
                    &["unsatisfiable"],
                ),
                seed(
                    "the other way round",
                    GET | TEN,
                    b"rbytes=18446744073709551617-18446744073709551616",
                    &[],
                ),
                seed("two parts", GET | TEN, b"rbytes=0-1,3-4", &[]),
                seed(
                    "of the same",
                    GET | TEN | STRONG,
                    b"g\"a\"\nrbytes=1-2",
                    &["range", "tag"],
                ),
                seed(
                    "of a weak one",
                    GET | TEN | WEAK,
                    b"gW/\"a\"\nrbytes=1-2",
                    &["tag"],
                ),
                seed(
                    "a tag in a list",
                    GET | COMMA,
                    b"n\"b\", W/\"a,\\\"",
                    &["not modified"],
                ),
                seed("any", PUT | STRONG, b"n*", &["failed"]),
                seed(
                    "any beside a tag",
                    PUT | STRONG,
                    b"n*\nn\"b\"",
                    &["failed", "tag"],
                ),
                seed(
                    "a weak tag for a change",
                    PUT | WEAK,
                    b"mW/\"a\"",
                    &["failed", "tag"],
                ),
                seed(
                    "not newer",
                    GET | DATED,
                    b"sSunday, 06-Nov-94 08:49:37 GMT",
                    &["not modified"],
                ),
                seed(
                    "newer",
                    PUT | DATED,
                    b"uSun, 06 Nov 1994 08:49:36 GMT",
                    &["failed"],
                ),
            ]
        },
        mutate: None,
    },
];
