//! Server connection reuse and buffer pooling.
use straumr_server::{BodyFraming, HttpError, Limits, Progress, Response, ServerConn, ServerEvent};
#[test]
fn test_server_reset_reuses_the_object_for_a_new_socket() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    conn.set_keep_alive(false);
    conn.reset();
    assert_eq!(conn.progress(), Progress::Idle);
    assert!(conn.keep_alive());
    assert_eq!(conn.requests_served(), 0);
    let _feed_result = conn.feed(b"GET /fresh HTTP/1.1\r\nHost: a\r\n\r\n");
    let ServerEvent::Request(r) = conn.poll().unwrap() else {
        panic!("expected a request");
    };
    assert_eq!(r.target(), "/fresh");
    assert_eq!(r.framing(), BodyFraming::None);
}

#[test]
fn test_server_reset_checks_the_http2_preface_again() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    conn.reset();
    let _feed_result = conn.feed(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    assert_eq!(conn.poll().unwrap_err(), HttpError::Http2Preface);
}

#[test]
fn test_server_with_buffer_uses_up_to_the_capacity_and_gives_it_back() {
    let limits = Limits::new()
        .with_max_start_line(1024)
        .with_max_header_bytes(1024);
    let mut conn = ServerConn::with_buffer(Vec::with_capacity(1 << 20), limits);
    // Far more input than the capacity: only the capacity is taken (E-187).
    let big = vec![b'a'; 1 << 20];
    assert_eq!(conn.feed(&big), limits.buffer_capacity());
    let back = conn.into_buffer();
    assert!(back.capacity() >= 1 << 20);
}

#[test]
fn test_shrink_idle_only_frees_an_idle_connection() {
    let mut conn = ServerConn::new();
    assert!(!conn.shrink_idle(), "nothing allocated yet");
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /next");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(!conn.shrink_idle(), "E-186: mid-request");
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    conn.respond(&Response::new(204), &mut Vec::new()).unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    assert!(!conn.shrink_idle(), "pipelined bytes are buffered");
    let _feed_result = conn.feed(b" HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    conn.respond(&Response::new(204), &mut Vec::new()).unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    assert!(conn.shrink_idle());
    // The connection keeps working after a shrink.
    let _feed_result = conn.feed(b"GET /after HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(r)) if r.target() == "/after"));
}

/// Threat T-36, E-188: with wiping on, a finished request's bytes are zero
/// once the next request starts, and nothing is left on release.
#[test]
fn test_wipe_zeroes_finished_requests_and_the_released_buffer() {
    let secret = b"session=SECRET-TOKEN-1234";
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: a\r\nCookie: {}\r\nContent-Length: 11\r\n\r\npassword=hi",
        String::from_utf8_lossy(secret)
    );
    let run = |wipe: bool| -> Vec<u8> {
        let mut conn = ServerConn::new();
        conn.set_wipe(wipe);
        let _feed_result = conn.feed(request.as_bytes());
        while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
        conn.respond(&Response::new(204), &mut Vec::new()).unwrap();
        // The next poll releases the finished request.
        assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
        let _feed_result = conn.feed(b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
        // Take the storage without wiping it on the way out, to see what
        // the buffer held while the next request was in progress.
        conn.set_wipe(false);
        conn.into_buffer()
    };
    let kept = run(false);
    assert!(
        contains(&kept, secret),
        "control: without wiping the bytes stay"
    );
    let wiped = run(true);
    assert!(!contains(&wiped, secret));
    assert!(!contains(&wiped, b"password=hi"));
    assert!(
        contains(&wiped, b"GET /next"),
        "the request in progress is kept"
    );

    // Released with wiping on: the storage comes back zeroed.
    let mut conn = ServerConn::new();
    conn.set_wipe(true);
    let _feed_result = conn.feed(request.as_bytes());
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    let back = conn.into_buffer();
    assert!(back.iter().all(|&b| b == 0));
}

/// Threat T-36: `reset` with wiping on zeroes the whole buffer, so a
/// request cut off mid-body (the socket closed) leaves no credentials for
/// the next peer of a pooled connection. Wiping is switched off after the
/// reset so the storage is taken as the reset left it; the control run
/// without wiping shows the secret would otherwise stay.
#[test]
fn test_wipe_on_reset_zeroes_a_request_cut_off_mid_body() {
    let secret = b"RESET-SECRET";
    let run = |wipe: bool| -> Vec<u8> {
        let mut conn = ServerConn::new();
        conn.set_wipe(wipe);
        let _feed_result = conn.feed(
            b"POST / HTTP/1.1\r\nHost: a\r\nCookie: session=RESET-SECRET\r\nContent-Length: 10\r\n\r\nab",
        );
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        conn.reset();
        conn.set_wipe(false);
        conn.into_buffer()
    };
    let kept = run(false);
    assert!(
        contains(&kept, secret),
        "control: without wiping, reset keeps the bytes"
    );
    let wiped = run(true);
    assert!(!contains(&wiped, secret));
    assert!(!contains(&wiped, b"Cookie"));
    assert!(wiped.iter().all(|&b| b == 0));
}

/// Compaction moves the unread bytes to the front; with wiping on, the
/// stale copies it leaves behind are zeroed too.
#[test]
fn test_wipe_covers_stale_copies_left_by_compaction() {
    let limits = Limits::new()
        .with_max_start_line(64)
        .with_max_header_bytes(128);
    let secret = "Authorization: Bearer STALE-COPY-SECRET";
    let one = format!("GET /a HTTP/1.1\r\nHost: a\r\n{secret}\r\n\r\n");
    // 600 requests of about 70 bytes wrap the 17 KiB buffer several times,
    // fed in uneven pieces so compaction happens with input pending.
    let wire = one.repeat(600);
    let run = |wipe: bool| -> Vec<u8> {
        let mut conn = ServerConn::with_limits(limits);
        conn.set_wipe(wipe);
        let mut out = Vec::new();
        let mut rest: &[u8] = wire.as_bytes();
        while !rest.is_empty() {
            let piece = &rest[..rest.len().min(997)];
            let n = conn.feed(piece);
            rest = &rest[n..];
            loop {
                match conn.poll().unwrap() {
                    ServerEvent::RequestEnd => {
                        out.clear();
                        conn.respond(&Response::new(204), &mut out).unwrap();
                    }
                    ServerEvent::NeedInput => break,
                    _ => {}
                }
            }
        }
        assert_eq!(conn.requests_served(), 600);
        conn.set_wipe(false);
        conn.into_buffer()
    };
    assert!(
        contains(&run(false), b"STALE-COPY-SECRET"),
        "control: without wiping, old requests stay in the buffer"
    );
    assert!(!contains(&run(true), b"STALE-COPY-SECRET"));
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
