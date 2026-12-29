//! What a server makes of `Accept-Encoding`: the order it prefers the codings in, and how it sends
//! a reply that it can compress. The lines of an input are fields of one request.
//!
//! Where RFC 9110 leaves something open, this states what straumr-server does. Of several weights
//! for a coding the least counts. One that is malformed is 0. The codings of the same weight go by
//! [`CODINGS`]. A quotation mark, or an element that is not UTF-8, refuses everything.
use crate::fields::{self, bare};
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http_core::ContentCoding;
use straumr_server::{
    FinalStatus, Response,
    web::{Compression, Reply, coding},
};

/// The best first, with the other name that one has.
const CODINGS: [(&str, &str); 4] = [
    ("zstd", "zstd"),
    ("br", "br"),
    ("gzip", "x-gzip"),
    ("identity", "identity"),
];
const NONE: &str = "0.000";

/// The weight written with all of its digits, so that the order of the texts is the one of the
/// numbers.
fn weight(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    let full = match text.len() {
        1 => format!("{text}.000"),
        2..=5 => format!("{text:0<5}"),
        _ => return None,
    };
    let (whole, rest) = full.split_at_checked(1)?;
    let digits = rest.strip_prefix('.')?;
    let valid = match whole {
        "0" => digits.bytes().all(|b| b.is_ascii_digit()),
        "1" => digits == "000",
        _ => false,
    };
    valid.then_some(full)
}

/// The names and the weights in the fields. `None` if everything is refused.
fn elements(values: &[&[u8]]) -> Option<Vec<(String, String)>> {
    let all = values.join(&b","[..]);
    if all.contains(&b'"') {
        return None;
    }
    let mut found = Vec::new();
    for element in all.split(|&b| b == b',').map(bare) {
        if element.is_empty() {
            continue;
        }
        let element = std::str::from_utf8(element).ok()?.to_ascii_lowercase();
        let (name, parameter) = match element.split_once(';') {
            Some((name, parameter)) => (name, Some(bare(parameter.as_bytes()))),
            None => (&element[..], None),
        };
        let weight = match parameter {
            None => Some("1.000".to_owned()),
            Some(parameter) => parameter.strip_prefix(b"q=").and_then(weight),
        };
        let name = bare(name.as_bytes()).to_vec();
        let name = String::from_utf8(name).expect("a part of a text");
        found.push((name, weight.unwrap_or(NONE.to_owned())));
    }
    Some(found)
}

fn ranking(values: &[&[u8]], marks: &mut Marks) -> Vec<&'static str> {
    if values.is_empty() {
        // Anything will do, and the plain form is the safest.
        return vec!["identity", "gzip", "br", "zstd"];
    }
    let Some(elements) = elements(values) else {
        return Vec::new();
    };
    let least = |names: &[&str]| {
        let of = elements
            .iter()
            .filter(|(name, _)| names.contains(&&name[..]));
        of.map(|(_, weight)| weight.clone()).min()
    };
    let any = least(&["*"]);
    let mut ranked: Vec<_> = CODINGS
        .iter()
        .map(|&(name, other)| {
            let weight = least(&[name, other]).unwrap_or_else(|| match &any {
                // It is acceptable unless it is refused, and still the last choice.
                any if name == "identity" && any.as_deref() != Some(NONE) => "0.001".to_owned(),
                Some(any) => any.clone(),
                None => NONE.to_owned(),
            });
            (weight, name)
        })
        .filter(|(weight, _)| weight != NONE)
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0));
    if any.is_some() && !ranked.is_empty() {
        marks.reached("wildcard");
    }
    ranked.into_iter().map(|(_, name)| name).collect()
}

/// The status and the coding of a reply that is as long as compression asks for, or is not. It gets
/// shorter by it in any case.
fn sent(values: &[&[u8]], long: bool) -> (u16, Option<Vec<u8>>) {
    fields::request("Accept-Encoding", values, |head| {
        let options = Compression {
            min_length: if long { 0 } else { u64::MAX },
            ..Compression::default()
        };
        let reply = Reply::from(Response::new(FinalStatus::OK).body(b"body".repeat(64)));
        let reply = reply.compress_with(head, &options);
        let response = reply.response();
        let coding = response
            .header_value("content-encoding")
            .map(<[u8]>::to_vec);
        (response.status().as_u16(), coding)
    })
}

fn accept_encoding(data: &[u8], marks: &mut Marks) {
    let Some(values) = fields::lines(data) else {
        return;
    };
    let expected = ranking(&values, marks);
    let read: Vec<_> = fields::request("Accept-Encoding", &values, |head| {
        coding::ranked(head).map(ContentCoding::token).collect()
    });
    assert_eq!(read, expected);
    if read.iter().any(|&name| name != "identity") {
        marks.reached("coding");
    }

    // There is no encoder for Brotli.
    let best = expected.iter().find(|&&name| name != "br");
    let chosen = match best {
        None => (406, None),
        Some(&"identity") => (200, None),
        Some(name) => (200, Some(name.as_bytes().to_vec())),
    };
    let short = if expected.contains(&"identity") {
        (200, None)
    } else {
        chosen.clone()
    };
    assert_eq!(sent(&values, true), chosen);
    assert_eq!(sent(&values, false), short);
    if best.is_none() {
        marks.reached("refused");
    }
    if short.1.is_some() {
        marks.reached("only coded");
    }
}

pub const TARGETS: &[Target] = &[Target {
    name: "accept_encoding",
    run: accept_encoding,
    words: &[
        b"gzip",
        b"X-GZIP",
        b"br",
        b"zstd",
        b"identity",
        b"*",
        b", ",
        b"\n",
        b";q=",
        b" ; Q=",
        b";q=0",
        b";q=0.",
        b";q=0.001",
        b";q=0.5",
        b";q=0.500",
        b";q=0.999",
        b";q=1.000",
        b";q=1.001",
        b"*;q=0",
        b"identity;q=0",
        b"\"",
        b"\xc2\xa0",
        b"\xff",
    ],
    seeds: || {
        vec![
            Seed::new("a browser", b"gzip, deflate, br, zstd", &["coding"]),
            Seed::new(
                "one weight in three forms",
                b"gzip;q=0.1, br;q=0.10, zstd;q=0.100",
                &["coding"],
            ),
            Seed::new(
                "a wildcard",
                b"*;q=0.8, gzip;q=0.2\nidentity ; Q=0.6",
                &["coding", "wildcard"],
            ),
            Seed::new("both names", b"gzip;q=0.5, X-GZIP;q=0", &[]),
            Seed::new("a tie with identity", b"gzip;q=0.001", &["coding"]),
            Seed::new("the shortest weights", b"gzip;q=0., br;q=1.", &["coding"]),
            Seed::new(
                "weights that are none",
                b"gzip;q=.5, br;q=1.001, zstd;",
                &[],
            ),
            Seed::new("nothing", b"*;q=0", &["refused"]),
            Seed::new(
                "only Brotli",
                b"br, *;q=0",
                &["coding", "wildcard", "refused"],
            ),
            Seed::new(
                "not as it is",
                b"gzip, identity;q=0",
                &["coding", "only coded"],
            ),
            Seed::new("a quotation mark", b"*, \"oops, gzip;q=0", &["refused"]),
            Seed::new("no field", b"", &["coding"]),
            Seed::new("an empty field", b" ", &[]),
            Seed::new("an empty field before another", b"\ngzip", &["coding"]),
        ]
    },
    mutate: None,
}];
