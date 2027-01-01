//! What a server says of an upload that is to go on, and the entity tag that a download goes on by.
//!
//! An input is a byte that chooses the response, one for the length of the whole, and lines. The
//! lines are the values of `Range` in the acknowledgement, the ranges that Microsoft Graph still
//! expects, and the first one is an entity tag.
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http::{
    HeaderMap, StatusCode,
    http::HeaderValue,
    resume::{
        ByteOffset, CompleteLength, download,
        drive::{Prefix, parse_acknowledgement},
        graph::next_expected,
    },
};
use straumr_http_core::{StrongTag, range::ContentRange};

use crate::fields;

/// Digits alone, for a number that fits.
fn decimal(text: &str) -> Option<u64> {
    let digits = text.trim_start_matches('0');
    let good = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) && digits.len() <= 20;
    let number: u128 = format!("0{digits}").parse().ok().filter(|_| good)?;
    u64::try_from(number).ok()
}

/// Canonical Content-Range using inclusive endpoints throughout.
fn content_range(text: &str) -> Option<String> {
    let text = text.to_ascii_lowercase();
    let (part, size) = text.strip_prefix("bytes ")?.split_once('/')?;
    if part == "*" {
        return Some(format!("bytes */{}", decimal(size)?));
    }
    let (a, b) = part.split_once('-')?;
    let (first, last) = (decimal(a)?, decimal(b)?);
    if first > last || last == u64::MAX {
        return None;
    }
    let size = if size == "*" {
        size.to_owned()
    } else {
        decimal(size).filter(|n| last < *n)?.to_string()
    };
    Some(format!("bytes {first}-{last}/{size}"))
}

/// How many bytes the server has, by `bytes=0-LAST`.
fn stored(ranges: &[&[u8]], total: u64) -> Option<u64> {
    let [range] = ranges else {
        return ranges.is_empty().then_some(0);
    };
    let text = std::str::from_utf8(range).ok()?;
    let (unit, last) = text.split_once("=0-")?;
    let last = decimal(last).filter(|_| unit.eq_ignore_ascii_case("bytes"))?;
    let count = u128::from(last) + 1;
    u64::try_from(count).ok().filter(|count| *count <= total)
}

/// Where the first hole begins. All of them have to be ranges in the whole.
fn earliest(ranges: &[&str], total: u64) -> Option<u64> {
    let starts: Option<Vec<_>> = ranges
        .iter()
        .map(|range| {
            let (start, last) = range.split_once('-')?;
            let start = decimal(start).filter(|start| *start < total)?;
            let good =
                last.is_empty() || decimal(last).is_some_and(|last| (start..total).contains(&last));
            good.then_some(start)
        })
        .collect();
    starts?.into_iter().min()
}

/// RFC 9110 section 8.8.3, without `W/`.
fn is_strong(tag: &[u8]) -> bool {
    let inner = tag
        .strip_prefix(b"\"")
        .and_then(|tag| tag.strip_suffix(b"\""));
    inner.is_some_and(|inner| {
        let good = |b: &u8| matches!(b, b'!' | b'#'..=b'~' | 0x80..);
        inner.iter().all(good)
    })
}

fn resume(data: &[u8], marks: &mut Marks) {
    let Some((&[choice, size], data)) = data.split_first_chunk() else {
        return;
    };
    let Some(lines) = fields::lines(data) else {
        return;
    };
    let lines: Vec<_> = lines.into_iter().map(fields::bare).collect();
    let total = match size {
        255 => u64::MAX,
        n => u64::from(n),
    };

    let status = if choice & 1 == 0 {
        StatusCode::PERMANENT_REDIRECT
    } else {
        StatusCode::OK
    };
    let moved = choice & 2 != 0;
    let mut headers = HeaderMap::new();
    for line in &lines {
        let value = HeaderValue::from_bytes(line).expect("the value of a field");
        headers.append("range", value);
    }
    if moved {
        headers.insert("location", HeaderValue::from_static("/other"));
    }
    let read = parse_acknowledgement(status, &headers, CompleteLength(total));
    let expected = stored(&lines, total).filter(|_| status != StatusCode::OK && !moved);
    let offset = |prefix: Prefix| prefix.next_offset().0;
    assert_eq!(read.ok().map(offset), expected);
    if expected.is_some_and(|count| count > 0) {
        marks.reached("acknowledged");
    }

    let texts: Option<Vec<_>> = lines
        .iter()
        .map(|line| std::str::from_utf8(line).ok())
        .collect();
    if let Some(texts) = texts {
        for text in &texts {
            let read = ContentRange::parse(text);
            assert_eq!(read.map(|range| range.to_string()), content_range(text));
            if read.is_some() {
                marks.reached("content range");
            }
        }
        let json = serde_json::json!({ "nextExpectedRanges": texts });
        let read = next_expected(&json, CompleteLength(total));
        let expected = earliest(&texts, total);
        assert_eq!(read.ok().map(|gap| gap.start.0), expected);
        if expected.is_some() {
            marks.reached("gap");
        }
    }

    let Some(tag) = lines.first() else {
        return;
    };
    let strong = is_strong(tag);
    assert_eq!(StrongTag::parse(tag).is_some(), strong);
    let request = download("https://a.example/", ByteOffset(total), *tag).build();
    assert_eq!(request.is_ok(), strong);
    if let Ok(request) = request {
        let sent = request.headers().get("if-range");
        assert_eq!(sent.map(HeaderValue::as_bytes), Some(*tag));
        marks.reached("tag");
    }
}

pub const TARGETS: &[Target] = &[Target {
    name: "resume",
    run: resume,
    words: &[
        b"bytes ",
        b"/*",
        b"bytes=0-",
        b"BYTES=0-",
        b"bytes=1-",
        b"0-",
        b"-",
        b"\n",
        b"\"",
        b"W/\"a\"",
        b"\"a\"",
        b"18446744073709551614",
        b"18446744073709551615",
        b"18446744073709551616",
        b"00",
        b"\xff",
    ],
    seeds: || {
        vec![
            Seed::new("selected", b"\0\x09Bytes 01-2/3", &["content range"]),
            Seed::new("empty", b"\0\x09bytes */0", &["content range"]),
            Seed::new("a part is stored", b"\0\x09Bytes=0-07", &["acknowledged"]),
            Seed::new(
                "all that can be",
                b"\0\xffbytes=0-18446744073709551614",
                &["acknowledged"],
            ),
            Seed::new("one byte too many", b"\0\x09bytes=0-9", &[]),
            Seed::new("not from the start", b"\0\x09bytes=1-3", &[]),
            Seed::new("two answers", b"\0\x09bytes=0-1\nbytes=0-1", &[]),
            Seed::new("it is elsewhere", b"\x02\x09bytes=0-1", &[]),
            Seed::new("no answer to it", b"\x01\x09bytes=0-1", &[]),
            Seed::new("two holes", b"\0\x095-\n2-3", &["gap"]),
            Seed::new("a hole behind the end", b"\0\x095-9", &[]),
            Seed::new("a tag", b"\0\x09\"\xc3\xa5\\\"", &["tag"]),
            Seed::new("a weak tag", b"\0\x09W/\"a\"", &[]),
        ]
    },
    mutate: None,
}];
