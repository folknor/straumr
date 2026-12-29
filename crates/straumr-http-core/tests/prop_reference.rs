#![cfg(feature = "client")]

//! Differential test against a reference parser.
//!
//! The reference (`straumr_test_http1::reference`, shared with the fuzz
//! targets in `devtools/fuzz`) is written straight from the RFC 9112 / RFC 9110
//! ABNF, independently of the crate's code: it takes everything a connection
//! receives, splits it into lines, and checks each rule in the most obvious
//! way, with no incremental state, no buffer management, and its own
//! character classes. Valid seed requests are pipelined and mutated (bytes
//! inserted, replaced, or removed, biased towards the bytes that matter to
//! framing), and both must agree on every request: what its head says, its
//! body and trailers, where both end, whether another request may follow, and
//! why none does.

use proptest::prelude::*;
use straumr_http_core::{FieldSpan, Limits, Parsed, parse_request_head};
use straumr_test_http1::{
    observe_server,
    reference::{Seen, Stop, ip_literal_ok, reference},
};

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
    b"GET /k HTTP/1.0\r\nConnection: x, Keep-Alive\r\n\r\n",
    b"GET /c HTTP/1.1\r\nHost: a\r\nConnection: \"a,\\\"b\", close\r\n\r\n",
    b"GET /u HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: h2c/1, x/, y/2\r\nContent-Length: 1\r\n\r\nz",
];

/// What follows a seed on its connection.
const NEXT: &[u8] = b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n";

/// Both readings of `input`, which must agree.
fn agreed(input: &[u8]) -> Vec<Seen> {
    let seen = reference(input);
    assert_eq!(
        seen,
        observe_server(input),
        "input {:?}",
        String::from_utf8_lossy(input)
    );
    seen
}

/// How many requests arrived complete.
fn complete(seen: &[Seen]) -> usize {
    seen.iter().filter(|s| matches!(s, Seen::End(_))).count()
}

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
        let seen = agreed(seed);
        assert_eq!(complete(&seen), 1, "{seen:?}");
        assert!(
            matches!(
                seen.last(),
                Some(Seen::Stop(Stop::Closed | Stop::Tunnel | Stop::Upgraded(_)))
            ),
            "{seen:?}"
        );
    }
}

/// How a connection goes on after a request, and why it ends.
#[test]
fn test_what_follows_a_request_agrees() {
    let head = |fields: &str| format!("GET / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
    let fields = |n: usize| "A: 1\r\n".repeat(n);
    let chunked = |rest: &str| head("Transfer-Encoding: chunked\r\n") + rest;
    let upgraded = |p: &str| Stop::Upgraded(p.as_bytes().to_vec());
    for (first, requests, stop) in [
        (head(""), 2, Stop::Closed),
        // Empty lines between requests belong to neither.
        (head("") + "\r\n\r\n", 2, Stop::Closed),
        (head("Connection: close, keep-alive\r\n"), 1, Stop::Closed),
        (head("Connection: \"a,close\r\n"), 2, Stop::Closed),
        (head("Connection: \"a\\\",\", close\r\n"), 1, Stop::Closed),
        (head("Proxy-Connection: close\r\n"), 2, Stop::Closed),
        ("GET / HTTP/1.0\r\n\r\n".into(), 1, Stop::Closed),
        (
            "GET / HTTP/1.0\r\nConnection: keep-alive, upgrade\r\nUpgrade: x\r\n\r\n".into(),
            2,
            Stop::Closed,
        ),
        ("GET / HTTP/1.2\r\nHost: a\r\n\r\n".into(), 2, Stop::Closed),
        // Offers, with and without one a 101 can name.
        (head("Upgrade: x\r\n"), 2, Stop::Closed),
        (head("Connection: upgrade\r\n"), 2, Stop::Closed),
        (
            head("Connection: upgrade\r\nUpgrade: H2C, h2c/1\r\n"),
            2,
            Stop::Closed,
        ),
        (
            head("Connection: upgrade\r\nUpgrade: x/\r\n"),
            2,
            Stop::Closed,
        ),
        (
            head("Connection: close, Upgrade\r\nUpgrade: h2c, a/b/c\r\nUpgrade: x/1, y\r\n"),
            1,
            upgraded("x/1"),
        ),
        (
            "CONNECT a:1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nConnection: close\r\n\r\nzz"
                .into(),
            0,
            Stop::Refused,
        ),
        (
            "CONNECT a:1 HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nConnection: close\r\n\r\nzz"
                .into(),
            1,
            Stop::Tunnel,
        ),
        (
            "CONNECT a:1 HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n".into(),
            1,
            upgraded("x"),
        ),
        ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".into(), 0, Stop::Refused),
        // The count budgets, for heads and for trailers.
        (head(&fields(99)), 2, Stop::Closed),
        (head(&fields(100)), 0, Stop::Refused),
        (chunked("0\r\n") + &fields(100) + "\r\n", 2, Stop::Closed),
        (
            chunked("0\r\n") + &"Host: 1\r\n".repeat(101) + "\r\n",
            0,
            Stop::Refused,
        ),
        (chunked("1\r\nab"), 0, Stop::Refused),
        (chunked("100001\r\n"), 0, Stop::Refused),
    ] {
        let seen = agreed(&[first.as_bytes(), NEXT].concat());
        assert_eq!(complete(&seen), requests, "{first:?}: {seen:?}");
        assert_eq!(seen.last(), Some(&Seen::Stop(stop)), "{first:?}");
    }
    for (input, stop) in [
        (String::new(), Stop::Closed),
        // Empty lines are no request that could be cut off.
        ("\r".into(), Stop::Closed),
        ("\r\n\r".into(), Stop::Closed),
        (head("") + "\r\n", Stop::Closed),
        ("\r\nG".into(), Stop::Incomplete),
        ("\rG".into(), Stop::Incomplete),
        ("\r\n\n".into(), Stop::Refused),
        ("BAD\r\n".into(), Stop::Incomplete),
        ("BAD\n".into(), Stop::Refused),
        ("B\rAD\r\n".into(), Stop::Refused),
        ("PRI * HTTP/2".into(), Stop::Incomplete),
        (
            format!("GET / HTTP/1.1\r\n{}", fields(100)),
            Stop::Incomplete,
        ),
        (format!("GET / HTTP/1.1\r\n{}", fields(101)), Stop::Refused),
        (chunked("2\r\nab"), Stop::Incomplete),
        (chunked("2\r\nab\r"), Stop::Incomplete),
        (chunked("2\r\nabc"), Stop::Refused),
    ] {
        let seen = agreed(input.as_bytes());
        assert_eq!(seen.last(), Some(&Seen::Stop(stop)), "{input:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8192))]

    #[test]
    fn prop_agrees_with_reference(
        seeds in proptest::collection::vec(proptest::sample::select(SEEDS), 1..5),
        ops in proptest::collection::vec(op(), 1..4),
    ) {
        let _ = agreed(&mutate(&seeds.concat(), &ops));
    }

    #[test]
    fn prop_target_host_and_value_agree_with_reference(
        target in proptest::collection::vec(any::<u8>(), 0..32),
        host in proptest::collection::vec(any::<u8>(), 0..32),
        value in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        for (path, authority, field) in [
            (target.as_slice(), &b"a"[..], &b"v"[..]),
            (b"/", host.as_slice(), b"v"),
            (b"/", b"a", value.as_slice()),
        ] {
            let wire = [
                &b"GET /"[..],
                path,
                b" HTTP/1.1\r\nHost: ",
                authority,
                b"\r\nX: ",
                field,
                b"\r\n\r\n",
            ]
            .concat();
            let _ = agreed(&wire);
        }
    }

    /// Every parser of a field section reads one the way the reference does.
    #[test]
    fn prop_field_sections_agree_everywhere(
        lines in proptest::collection::vec(proptest::sample::select(FIELD_LINES), 0..5),
        end in proptest::sample::select(SECTION_ENDS),
        ops in proptest::collection::vec(op(), 0..4),
    ) {
        straumr_test_http1::sections::check(&mutate(&[&lines.concat(), end].concat(), &ops));
    }

    /// A client that undoes folds reads a section the way the reference reads
    /// the section without them.
    #[test]
    fn prop_folded_sections_agree_everywhere(
        lines in proptest::collection::vec(
            prop_oneof![
                proptest::sample::select(FIELD_LINES),
                proptest::sample::select(FOLDED_LINES),
            ],
            0..5,
        ),
        end in proptest::sample::select(SECTION_ENDS),
        ops in proptest::collection::vec(op(), 0..4),
    ) {
        straumr_test_http1::sections::check_folded(&mutate(&[&lines.concat(), end].concat(), &ops));
    }
}

/// Folded fields, and lines that continue the one before them.
const FOLDED_LINES: &[&[u8]] = &[
    b"X-F: one\r\n two\r\n",
    b"X-G:\r\n\tone \r\n\t\r\n  two\r\n",
    b"Content-Length:\r\n 3\r\n",
    b"Transfer-Encoding: chunked\r\n \r\n",
    b" more\r\n",
    b"\t: x\r\n",
    b" \r\n",
];

/// Folds in awkward places, each with what must become of it at the end of
/// the input.
#[test]
fn test_folded_sections_read_as_the_rules_say() {
    use straumr_http_core::PeerError;
    use straumr_test_http1::reference::{Section, field_section, name_values, unfold};
    let one = |value: &[u8]| Ok(Some(vec![(b"X".to_vec(), value.to_vec())]));
    for (data, expected) in [
        (&b"Bad\r\n"[..], Err(PeerError::InvalidHeaderName)),
        // The line may go on, so nothing is wrong with it yet.
        (b"Bad\r\n ", Ok(None)),
        (
            b"Bad\r\n : x\r\n\r\n",
            Err(PeerError::WhitespaceBeforeColon),
        ),
        (b"X: a\r\n\t\r\n b\r\n\r\n", one(b"a  \t   b")),
        (b"X:\r\n a \r\n \r\n\r\n", one(b"a")),
        (b"X: a\r\n\r\n b\r\n", one(b"a")),
        (b" X: a\r\n\r\n", Err(PeerError::ObsFold)),
        (b"X: a\n b\r\n\r\n", Err(PeerError::BareLf)),
        (b"X: a\r\r\n b\r\n\r\n", Err(PeerError::BareCr)),
        (b"X: a\r\n", Ok(None)),
        (b"X: a\r\n\r", Ok(None)),
    ] {
        let unfolded = unfold(data);
        let read = match field_section(&unfolded) {
            Section::Complete { fields, .. } => Ok(Some(name_values(&unfolded, &fields))),
            Section::Refused { error, .. } => Err(error),
            Section::Incomplete { .. } => Ok(None),
        };
        assert_eq!(read, expected, "{:?}", String::from_utf8_lossy(data));
        straumr_test_http1::sections::check_folded(data);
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
    b"COOKIE: a=1\r\n",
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
                let section = [before, line, after].concat();
                straumr_test_http1::sections::check(&section);
                straumr_test_http1::sections::check_folded(&section);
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
    let mut followed = 0usize;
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
                let mut input = mutate(seed, &[op]);
                let seen = agreed(&input);
                accepted += usize::from(complete(&seen) > 0);
                refused += usize::from(seen.last() == Some(&Seen::Stop(Stop::Refused)));
                // With another request behind it, a message that ends in the
                // wrong place shows in how that one is read.
                input.extend_from_slice(NEXT);
                followed += usize::from(complete(&agreed(&input)) > 1);
            }
        }
    }
    // Both verdicts are well represented, so the comparison is not vacuous.
    assert!(
        accepted > 1000 && refused > 1000 && followed > 1000,
        "accepted {accepted}, refused {refused}, followed {followed}"
    );
}

/// Chunk sizes at the top of the 16-digit range, whose sum with the body so
/// far overflowed the reference's arithmetic (found by the `reference_diff`
/// fuzz target; the crate already refused them). Both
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
        // The head and the first chunk are accepted; the size is not.
        let seen = agreed(input.as_bytes());
        assert!(
            matches!(&seen[..], [Seen::Head { .. }, Seen::Body(b), Seen::Stop(Stop::Refused)]
                if b == b"ab"),
            "{size}: {seen:?}"
        );
    }
}
