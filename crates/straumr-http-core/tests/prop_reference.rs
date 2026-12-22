#![cfg(feature = "client")]

//! Differential test against a reference parser.
//!
//! The reference (`tests/common/reference.rs`, shared with the fuzz
//! targets in `devtools/fuzz`) is written straight from the RFC 9112 / RFC 9110
//! ABNF, independently of the crate's code: it takes a complete message,
//! splits it into lines, and checks each rule in the most obvious way, with
//! no incremental state, no buffer management, and its own character
//! classes. Valid seed requests are mutated (bytes inserted, replaced, or
//! removed, biased towards the bytes that matter to framing) and both
//! parsers must agree on whether the first message is valid and, if it is,
//! on its method, target, version, fields, and body.

mod common;

use common::reference::{crate_first, ip_literal_ok, reference};
use proptest::prelude::*;
use straumr_http_core::{FieldSpan, Limits, Parsed, parse_request_head};

const SEEDS: &[&[u8]] = &[
    b"GET /index.html?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
    b"POST /form HTTP/1.1\r\nHost: a:8080\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
    b"POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4;x=\"y\"\r\nWiki\r\n5\r\npedia\r\n0\r\nT: v\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: [1:2:3:4:5::192.0.2.1]\r\n\r\n",
    b"CONNECT [v1.a:b]:443 HTTP/1.1\r\nHost: [V1.foo]:443\r\n\r\n",
    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    b"GET http://example.com/a%20b HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET / HTTP/1.0\r\nUser-Agent: test/1.0\r\n\r\n",
    b"\r\nPUT /x HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nX-A: 1\r\nX-B: \t2 \r\n\r\n",
];

const INTERESTING: &[u8] = b"\r\n \t:;,=\"\\\x00\x7f\x80\xffaZ09%/?*-";

#[derive(Clone, Debug)]
enum Op {
    Insert(usize, u8),
    Replace(usize, u8),
    Remove(usize),
}

fn op() -> impl Strategy<Value = Op> {
    let byte = prop_oneof![
        3 => proptest::sample::select(INTERESTING),
        1 => any::<u8>(),
    ];
    prop_oneof![
        (any::<usize>(), byte.clone()).prop_map(|(p, b)| Op::Insert(p, b)),
        (any::<usize>(), byte).prop_map(|(p, b)| Op::Replace(p, b)),
        any::<usize>().prop_map(Op::Remove),
    ]
}

fn mutate(seed: &[u8], ops: &[Op]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for op in ops {
        match *op {
            Op::Insert(p, b) => v.insert(p % (v.len() + 1), b),
            Op::Replace(p, b) if !v.is_empty() => {
                let i = p % v.len();
                v[i] = b;
            }
            Op::Remove(p) if !v.is_empty() => {
                let _ = v.remove(p % v.len());
            }
            _ => {}
        }
    }
    v
}

#[test]
fn test_seeds_are_valid_for_both() {
    for seed in SEEDS {
        let r = reference(seed);
        assert!(
            r.as_ref().is_some_and(|r| r.body.is_some()),
            "reference refuses {:?}",
            String::from_utf8_lossy(seed)
        );
        assert_eq!(r, crate_first(seed), "{:?}", String::from_utf8_lossy(seed));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8192))]

    #[test]
    fn prop_agrees_with_reference(
        seed in proptest::sample::select(SEEDS),
        ops in proptest::collection::vec(op(), 1..4),
    ) {
        let input = mutate(seed, &ops);
        prop_assert_eq!(
            reference(&input),
            crate_first(&input),
            "input {:?}",
            String::from_utf8_lossy(&input)
        );
    }

    /// Every parser of a field section reads one the way the reference does.
    #[test]
    fn prop_field_sections_agree_everywhere(
        lines in proptest::collection::vec(proptest::sample::select(FIELD_LINES), 0..5),
        end in proptest::sample::select(SECTION_ENDS),
        ops in proptest::collection::vec(op(), 0..4),
    ) {
        common::sections::check(&mutate(&[&lines.concat(), end].concat(), &ops));
    }
}

const SECTION_ENDS: &[&[u8]] = &[b"\r\n", b"", b"\r\nX", b"\r\n\r\n"];

const FIELD_LINES: &[&[u8]] = &[
    b"X-A: 1\r\n",
    b"X-B: \t two  words \t\r\n",
    b"Empty:\r\n",
    b"Blank: \t \r\n",
    b"Obs: caf\xc3\xa9\tau lait\r\n",
    b"Content-Length: 3\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Host: b\r\n",
    b"Connection: close, x-a\r\n",
];

/// Lines that break a rule, each in every place a field line can be.
#[test]
fn test_refused_field_lines_agree_everywhere() {
    for line in [
        &b" X: a"[..],
        b"X : a",
        b"X",
        b": a",
        b"X@: a\rb",
        b"X\ry: a",
        b"X: a\rb",
        b"X: \x00\ry",
        b"X: a\r",
        b"X: a\x7f",
    ] {
        for before in [&b""[..], b"A: 1\r\n"] {
            for after in [&b"\r\n\r\n"[..], b"\n", b"\r", b""] {
                common::sections::check(&[before, line, after].concat());
            }
        }
    }
}

fn accepted(input: &str) -> bool {
    let mut fields = [FieldSpan::default(); 4];
    matches!(
        parse_request_head(input.as_bytes(), &Limits::new(), &mut fields),
        Ok(Parsed::Complete { .. })
    )
}

/// What goes between the brackets of an IP literal, against a matcher of the
/// RFC 3986 grammar: every short string over the characters that decide it,
/// and every count of groups around a `::`.
#[test]
fn test_ip_literals_agree_with_the_grammar() {
    let check = |inner: &str| {
        let ok = ip_literal_ok(inner.as_bytes());
        let host = format!("GET / HTTP/1.1\r\nHost: [{inner}]:80\r\n\r\n");
        assert_eq!(accepted(&host), ok, "[{inner}]");
        ok
    };

    let (mut good, mut bad) = (0, 0);
    let mut strings = vec![String::new()];
    for _ in 0..=6 {
        for s in &strings {
            if check(s) {
                good += 1;
            } else {
                bad += 1;
            }
        }
        strings = strings
            .iter()
            .flat_map(|s| "1f:.v".chars().map(move |c| format!("{s}{c}")))
            .collect();
    }
    assert!(good > 500 && bad > 500, "accepted {good}, refused {bad}");

    let mut good = 0;
    for group in ["1", "fFfF", "0000", "12345", ""] {
        for tail in [
            "",
            "192.0.2.1",
            "255.255.255.255",
            "256.0.0.1",
            "1.2.3.04",
            "1.2.3",
        ] {
            for left in 0..=9 {
                for right in 0..=9 {
                    let mut after = vec![group; right];
                    if !tail.is_empty() {
                        after.push(tail);
                    }
                    let (before, after) = (vec![group; left].join(":"), after.join(":"));
                    for inner in [
                        format!("{before}::{after}"),
                        format!("{before}:{after}"),
                        format!("{before}::{after}::1"),
                        format!("{before}:{tail}::{after}"),
                    ] {
                        good += usize::from(check(&inner));
                    }
                }
            }
        }
    }
    assert!(good > 300, "accepted {good}");
}

/// The same literals are judged the same way in all three places that take
/// an authority.
#[test]
fn test_ip_literals_agree_in_every_position() {
    for inner in [
        "::1",
        "1:2:3:4:5::192.0.2.1",
        "1:2:3:4:5:6::192.0.2.1",
        "Vf.a!$&'()*+,;=:",
        "v1.",
        "abc",
        "fe80::1%25eth0",
        "",
    ] {
        let ok = ip_literal_ok(inner.as_bytes());
        for input in [
            format!("GET / HTTP/1.1\r\nHost: [{inner}]\r\n\r\n"),
            format!("CONNECT [{inner}]:443 HTTP/1.1\r\nHost: a\r\n\r\n"),
            format!("GET http://[{inner}]:80/x HTTP/1.1\r\nHost: a\r\n\r\n"),
        ] {
            assert_eq!(accepted(&input), ok, "{input}");
        }
    }
}

#[test]
fn test_every_single_byte_mutation_agrees() {
    // Exhaustive over one mutation: every position of every seed, every
    // interesting byte inserted and substituted, and every byte removed.
    let mut accepted = 0usize;
    let mut refused = 0usize;
    for seed in SEEDS {
        for pos in 0..=seed.len() {
            let mut ops: Vec<Op> = INTERESTING
                .iter()
                .flat_map(|&b| [Op::Insert(pos, b), Op::Replace(pos, b)])
                .collect();
            ops.push(Op::Remove(pos));
            for op in ops {
                if !matches!(op, Op::Insert(..)) && pos == seed.len() {
                    continue;
                }
                let input = mutate(seed, &[op]);
                let expected = reference(&input);
                assert_eq!(
                    expected,
                    crate_first(&input),
                    "input {:?}",
                    String::from_utf8_lossy(&input)
                );
                if expected.is_some_and(|r| r.body.is_some()) {
                    accepted += 1;
                } else {
                    refused += 1;
                }
            }
        }
    }
    // Both verdicts are well represented, so the comparison is not vacuous.
    assert!(
        accepted > 1000 && refused > 1000,
        "accepted {accepted}, refused {refused}"
    );
}

/// Chunk sizes at the top of the 16-digit range, whose sum with the body so
/// far overflowed the reference's arithmetic (found by the `reference_diff`
/// fuzz target in the 0.9.x pass; the crate already refused them). Both
/// sides refuse them as over the body budget.
#[test]
fn test_huge_chunk_sizes_agree() {
    for size in [
        "ffffffffffffffff",
        "fffffffffffffff",
        "8000000000000000",
        "100001",
    ] {
        let input = format!(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n{size}\r\n\r\n"
        );
        let input = input.as_bytes();
        // The head is accepted; the body is not.
        let request = reference(input).expect("a valid head");
        assert_eq!(request.body, None, "{size}");
        assert_eq!(reference(input), crate_first(input), "{size}");
    }
}
