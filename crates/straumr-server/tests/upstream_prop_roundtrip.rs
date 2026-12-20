//! Incremental server invariants and date-cache parity.
mod common;
use common::{Ev, drive_server, split};
use proptest::prelude::*;
use straumr_server::Limits;

const DICTIONARY: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"CONNECT ",
    b"OPTIONS ",
    b"/",
    b"/a?b=c",
    b"*",
    b"a.b:80",
    b" HTTP/1.1",
    b" HTTP/1.0",
    b" HTTP/2.0",
    b"\r\n",
    b"\r",
    b"\n",
    b" ",
    b"\t",
    b":",
    b"Host: a",
    b"Host:",
    b"Content-Length: ",
    b"Transfer-Encoding: ",
    b"chunked",
    b"gzip",
    b",",
    b";",
    b"=",
    b"\"",
    b"\\",
    b"0",
    b"1",
    b"5",
    b"a",
    b"f",
    b"ff",
    b"10000000000000000",
    b"Connection: close",
    b"Connection: upgrade",
    b"Upgrade: x",
    b"\x00",
    b"\x7f",
    b"\xff",
    b"HTTP/1.1 ",
    b"200 OK",
    b"101 Switching",
    b"204",
    b"100 Continue",
];

fn dictionary_input() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop_oneof![
            4 => proptest::sample::select(DICTIONARY).prop_map(<[u8]>::to_vec),
            1 => proptest::collection::vec(any::<u8>(), 1..4),
        ],
        0..60,
    )
    .prop_map(|parts| parts.concat())
}

fn tiny_limits() -> impl Strategy<Value = Limits> {
    (16usize..200, 2usize..200, 0usize..6, 0u64..64).prop_map(|(line, head, count, body)| {
        Limits::new()
            .with_max_start_line(line)
            .with_max_header_bytes(head)
            .with_max_headers(count)
            .with_max_body(body)
    })
}

#[test]
fn test_hundred_thousand_pipelined_requests() {
    // Scale check for the linear-time claims: 100k pipelined requests in
    // 4 KiB reads, every one answered, none lost or merged.
    let one = b"GET /item HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n";
    let input: Vec<u8> = one.repeat(100_000);
    let reads: Vec<&[u8]> = input.chunks(4096).collect();
    let events = drive_server(&reads, Limits::new());
    let heads = events
        .iter()
        .filter(|e| matches!(e, Ev::Head { .. }))
        .count();
    assert_eq!(heads, 100_000);
    assert_eq!(events.last(), Some(&Ev::Closed));
}

#[test]
fn test_large_head_fed_one_byte_at_a_time() {
    // A head at the full 16 KiB budget, one byte per read: the scanner
    // resumes where it stopped, so this stays linear.
    let mut input = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
    while input.len() < 16 * 1024 - 64 {
        input.extend_from_slice(b"X-Pad: 0123456789abcdef0123456789abcdef\r\n");
    }
    input.extend_from_slice(b"\r\n");
    let limits = Limits::new().with_max_headers(1000);
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    let events = drive_server(&bytes, limits);
    assert!(matches!(events[0], Ev::Head { .. }));
}

// ---------------------------------------------------------------------------
// Fuzz-style: arbitrary bytes behind a valid head, so random input reaches
// the body, chunk-line, chunk-data, trailer, and pipelining states that
// arbitrary bytes from the first byte almost never get past the start line
// to exercise.
// ---------------------------------------------------------------------------

const REQUEST_HEADS: &[&[u8]] = &[
    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 40\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET http://a/x?y HTTP/1.1\r\nHost: b\r\n\r\n",
    b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
    b"POST / HTTP/1.0\r\nContent-Length: 5\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;e=\"q\"\r\nhello\r\n",
];

const BODY_DICTIONARY: &[&[u8]] = &[
    b"\r\n",
    b"0",
    b"1",
    b"a",
    b"ff",
    b";",
    b"=",
    b"\"",
    b"x: y",
    b"0\r\n\r\n",
    b"5\r\nhello\r\n",
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz",
    b" ",
    b"\r",
    b"\n",
];

/// Bytes biased towards chunked framing, mixed with arbitrary ones.
fn body_noise() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop_oneof![
            3 => proptest::sample::select(BODY_DICTIONARY).prop_map(<[u8]>::to_vec),
            1 => proptest::collection::vec(any::<u8>(), 1..16),
        ],
        0..40,
    )
    .prop_map(|parts| parts.concat())
}

fn any_limits() -> impl Strategy<Value = Limits> {
    prop_oneof![Just(Limits::new()), tiny_limits()]
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Direct(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/upstream_prop_roundtrip.proptest-regressions"),
        ))),
        ..ProptestConfig::with_cases(2048)
    })]

    #[test]
    fn prop_server_never_panics_on_arbitrary_bytes(
        input in proptest::collection::vec(any::<u8>(), 0..512),
        cuts in proptest::collection::vec(any::<usize>(), 0..8),
    ) {
        let _ = drive_server(&split(&input, &cuts), Limits::new());
    }

    #[test]
    fn prop_server_split_invariant(
        input in dictionary_input(),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
        limits in tiny_limits(),
    ) {
        let whole = drive_server(&[&input], limits);
        let pieces = drive_server(&split(&input, &cuts), limits);
        prop_assert_eq!(whole, pieces);
    }

    #[test]
    fn prop_bytewise_feeding_matches_whole(input in dictionary_input()) {
        let whole = drive_server(&[&input], Limits::new());
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        prop_assert_eq!(whole, drive_server(&bytes, Limits::new()));
    }

    #[test]
    fn prop_server_body_states_never_panic_and_are_split_invariant(
        head in proptest::sample::select(REQUEST_HEADS),
        noise in body_noise(),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
        limits in any_limits(),
    ) {
        let mut input = head.to_vec();
        input.extend_from_slice(&noise);
        let whole = drive_server(&[&input], limits);
        prop_assert_eq!(&whole, &drive_server(&split(&input, &cuts), limits));
    }

    #[test]
    fn prop_date_cache_equals_direct_formatting(
        seconds in proptest::collection::vec(
            prop_oneof![0u64..=253_402_300_799, 1_700_000_000u64..1_700_000_005],
            1..40,
        ),
    ) {
        let mut cache = straumr_server::DateCache::new();
        for s in seconds {
            let direct = straumr_server::HttpDate::from_unix_seconds(s);
            prop_assert_eq!(*cache.update(s), direct);
            prop_assert_eq!(*cache.current(), direct);
            prop_assert_eq!(direct.as_bytes().len(), 29);
            prop_assert!(direct.as_str().ends_with(" GMT"));
        }
    }
}
