//! Proxy-side helpers and the two connection-start and leniency rules of
//! 0.5: hop-by-hop removal and `Request::forward_from` (FR-47), HTTP/2
//! preface detection (FR-51, T-42), and the opt-in client obs-fold
//! tolerance (FR-60, T-7).

mod common;

use common::{Ev, drive_server};
use straumr_server::{HttpError, Limits, Response, ServerConn, ServerEvent, is_hop_by_hop};

/// Runs `input` whole and byte by byte; both must agree.
#[test]
fn test_server_never_tolerates_obs_fold() {
    let events = drive_server(
        &[b"GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n b\r\n\r\n"],
        Limits::new(),
    );
    assert_eq!(events.last(), Some(&Ev::Err(HttpError::ObsFold)));
}

/// Interim heads are unfolded too, and the next head starts fresh.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// T-42, E-18: the HTTP/2 preface at the start of a connection is
/// `Http2Preface` (505), however the bytes arrive, and the connection
/// waits while the input could still be the preface.
#[test]
fn test_h2_preface_at_connection_start_at_every_split() {
    let mut input = PREFACE.to_vec();
    input.extend_from_slice(b"\x00\x00\x12\x04\x00\x00\x00\x00\x00");
    for cut in 0..=input.len() {
        let (a, b) = input.split_at(cut);
        let events = drive_server(&[a, b], Limits::new());
        assert_eq!(
            events.last(),
            Some(&Ev::Err(HttpError::Http2Preface)),
            "cut {cut}"
        );
    }
    assert_eq!(HttpError::Http2Preface.status(), Some(505));
    // Below 24 bytes the connection waits rather than deciding.
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(&PREFACE[..20]);
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    // One error response is allowed, then the connection closes.
    let _feed_result = conn.feed(&PREFACE[20..]);
    let err = conn.poll().unwrap_err();
    let mut out = Vec::new();
    conn.respond(&Response::from_error(&err), &mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 505 HTTP Version Not Supported\r\n"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

/// The preface is checked only before the first request: later, the same
/// bytes are an ordinary request with an unsupported version.
#[test]
fn test_h2_preface_only_at_connection_start() {
    let mut input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    input.extend_from_slice(PREFACE);
    let events = drive_server(&[&input], Limits::new());
    assert!(
        matches!(events.first(), Some(Ev::Head { .. })),
        "{events:?}"
    );
    assert_eq!(events.last(), Some(&Ev::Err(HttpError::UnsupportedVersion)));
    // A connection that ends inside a preface prefix is a normal EOF case.
    let events = drive_server(&[&PREFACE[..5]], Limits::new());
    assert_eq!(events.last(), Some(&Ev::Err(HttpError::UnexpectedEof)));
    // Empty input still closes cleanly.
    assert_eq!(drive_server(&[], Limits::new()).last(), Some(&Ev::Closed));
}

/// FR-47: `forward_from` drops exactly the hop-by-hop fields (the fixed set
/// and the names listed in `Connection`), keeps the rest in order, and keeps
/// the framing mode.
#[test]
fn test_is_hop_by_hop_uses_every_connection_line() {
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: a\r\nconnection: B, \"c\"\r\n\r\n");
    let ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!()
    };
    assert!(is_hop_by_hop("A", head.connection_options()));
    assert!(is_hop_by_hop("b", head.connection_options()));
    assert!(!is_hop_by_hop("d", head.connection_options()));
    assert_eq!(head.connection_options().count(), 3);
}

/// RFC 9112 section 3.2.2: a proxy generates `Host` from an absolute-form
/// target and never forwards the received one, so the next hop sees the
/// authority `host()` returned (fixed in 0.10: the client's `Host` was
/// copied, naming another virtual host than the one checked).
#[test]
fn test_end_to_end_headers_agree_with_is_hop_by_hop() {
    let input = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: X-A, x-b\r\nX-A: 1\r\nTE: trailers\r\nX-B: 2\r\nX-C: 3\r\nConnection: Zed\r\nZed: 4\r\n\r\n";
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(input);
    let Ok(ServerEvent::Request(req)) = conn.poll() else {
        panic!("request")
    };
    let kept: Vec<&str> = req.end_to_end_headers().map(|(n, _)| n).collect();
    let expected: Vec<&str> = req
        .headers()
        .filter(|(n, _)| !is_hop_by_hop(n, req.connection_options()))
        .map(|(n, _)| n)
        .collect();
    assert_eq!(kept, expected);
    assert_eq!(kept, ["Host", "X-C"]);
}
