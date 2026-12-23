#![cfg(feature = "client")]

//! Client pipelining (FR-42), connection reuse and buffer pooling (FR-48),
//! and wiping of consumed input (FR-59, threat T-36).

use proptest::prelude::*;
use straumr_http_core::{
    BodyFraming, ClientConn, ClientEvent, CloseReason, Limits, PeerError, Persistence, Progress,
    Request, Response, ServerConn, ServerEvent, UsageError,
};

fn get(path: &str) -> Request {
    Request::get(path).header("host", "a")
}

fn response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Feeds `wire` to `conn` in `pieces` and returns the bodies of the
/// responses in the order they completed, plus the final event name.
fn read_responses(conn: &mut ClientConn, wire: &[u8], cuts: &[usize]) -> (Vec<String>, String) {
    let mut bounds: Vec<usize> = cuts.iter().map(|c| c % (wire.len() + 1)).collect();
    bounds.push(0);
    bounds.push(wire.len());
    bounds.sort_unstable();
    bounds.dedup();
    let mut pieces = bounds.windows(2).map(|w| &wire[w[0]..w[1]]);
    let mut bodies = Vec::new();
    let mut current = Vec::new();
    loop {
        match conn.poll() {
            Ok(ClientEvent::Response(_)) => current.clear(),
            Ok(ClientEvent::Body(b)) => current.extend_from_slice(b),
            Ok(ClientEvent::ResponseEnd) => {
                bodies.push(String::from_utf8_lossy(&current).into_owned());
            }
            Ok(ClientEvent::NeedInput) => match pieces.next() {
                Some(p) => assert_eq!(conn.feed(p), p.len()),
                None => return (bodies, "NeedInput".into()),
            },
            Ok(ClientEvent::Idle) => return (bodies, "Idle".into()),
            Ok(ClientEvent::Closed) => return (bodies, "Closed".into()),
            Ok(other) => panic!("unexpected {other:?}"),
            Err(e) => return (bodies, format!("{e:?}")),
        }
    }
}

#[test]
fn test_pipelined_gets_responses_match_requests_in_order() {
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(8).unwrap());
    let mut out = Vec::new();
    for i in 0..8 {
        conn.send_request(&get(&format!("/{i}")), &mut out).unwrap();
        assert_eq!(conn.outstanding(), i + 1);
    }
    assert!(!conn.can_send(), "the depth is full");
    assert!(matches!(
        conn.send_request(&get("/8"), &mut out),
        Err(UsageError::InvalidState(
            straumr_http_core::InvalidState::PipelineFull
        ))
    ));
    let wire: Vec<u8> = (0..8).flat_map(|i| response(&format!("r{i}"))).collect();
    let (bodies, last) = read_responses(&mut conn, &wire, &[]);
    assert_eq!(bodies, (0..8).map(|i| format!("r{i}")).collect::<Vec<_>>());
    assert_eq!(last, "Idle");
    assert_eq!(conn.outstanding(), 0);
}

#[test]
fn test_pipelined_head_response_is_framed_without_a_body() {
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(3).unwrap());
    let mut out = Vec::new();
    conn.send_request(&get("/a"), &mut out).unwrap();
    conn.send_request(&Request::head("/b").header("host", "a"), &mut out)
        .unwrap();
    conn.send_request(&get("/c"), &mut out).unwrap();
    let mut wire = response("one");
    // The HEAD response announces a length but carries no body.
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n");
    wire.extend_from_slice(&response("three"));
    let (bodies, last) = read_responses(&mut conn, &wire, &[]);
    assert_eq!(bodies, ["one", "", "three"]);
    assert_eq!(last, "Idle");
}

#[test]
fn test_pipelining_refuses_unsafe_requests() {
    let mut out = Vec::new();
    // Depth 1: never pipelines.
    let mut conn = ClientConn::new();
    conn.send_request(&get("/"), &mut out).unwrap();
    assert!(matches!(
        conn.send_request(&get("/2"), &mut out),
        Err(UsageError::InvalidState(
            straumr_http_core::InvalidState::PipelineFull
        ))
    ));

    let limits = Limits::new().try_with_pipeline_depth(4).unwrap();
    // A non-idempotent request cannot be pipelined, nor sent behind.
    let mut conn = ClientConn::with_limits(limits);
    conn.send_request(&get("/"), &mut out).unwrap();
    let post = Request::post("/").header("host", "a").body(&b"x"[..]);
    assert!(matches!(
        conn.send_request(&post, &mut out),
        Err(UsageError::InvalidState(
            straumr_http_core::InvalidState::NotPipelinable
        ))
    ));
    let mut conn = ClientConn::with_limits(limits);
    conn.send_request(&post, &mut out).unwrap();
    assert!(!conn.can_send());

    // Streamed bodies: nothing goes behind one in progress, and a pipelined
    // request needs a full body.
    let mut conn = ClientConn::with_limits(limits);
    let token = conn
        .send_request(&Request::put("/").header("host", "a").chunked(), &mut out)
        .unwrap()
        .unwrap();
    assert!(!conn.can_send());
    conn.end_body(token, &mut out).unwrap();
    assert!(conn.can_send());
    let streamed = Request::put("/2").header("host", "a").content_length(1);
    assert!(matches!(
        conn.send_request(&streamed, &mut out),
        Err(UsageError::InvalidState(
            straumr_http_core::InvalidState::NotPipelinable
        ))
    ));

    // After a request that asked to close, nothing more is sent.
    let mut conn = ClientConn::with_limits(limits);
    conn.send_request(&get("/").close(), &mut out).unwrap();
    assert!(!conn.can_send());

    // An upgrade or CONNECT ends the pipeline.
    let mut conn = ClientConn::with_limits(limits);
    conn.send_request(&get("/ws").upgrade("websocket"), &mut out)
        .unwrap();
    assert!(!conn.can_send());
    let mut conn = ClientConn::with_limits(limits);
    conn.send_request(
        &Request::new(straumr_http_core::Method::CONNECT, "a:443").header("host", "a:443"),
        &mut out,
    )
    .unwrap();
    assert!(!conn.can_send());
}

#[test]
fn test_pipeline_closed_by_the_server_reports_unanswered_requests() {
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
    let mut out = Vec::new();
    for i in 0..4 {
        conn.send_request(&get(&format!("/{i}")), &mut out).unwrap();
    }
    let mut wire = response("first");
    wire.extend_from_slice(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\nsecond",
    );
    let (bodies, last) = read_responses(&mut conn, &wire, &[]);
    assert_eq!(bodies, ["first", "second"]);
    assert_eq!(last, "Closed");
    // Two requests never got an answer: retry them elsewhere.
    assert_eq!(conn.outstanding(), 2);
    assert!(!conn.can_send());
}

#[test]
fn test_pipelined_requests_round_trip_through_a_server() {
    // What the pipelining client writes, the server reads as separate
    // requests, in order.
    let mut client = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(5).unwrap());
    let mut wire = Vec::new();
    for i in 0..5 {
        client
            .send_request(&get(&format!("/p{i}")), &mut wire)
            .unwrap();
    }
    let mut server = ServerConn::new();
    assert_eq!(server.feed(&wire), wire.len());
    let mut answers = Vec::new();
    let mut targets = Vec::new();
    loop {
        match server.poll().unwrap() {
            ServerEvent::Request(r) => targets.push(r.target().to_string()),
            ServerEvent::RequestEnd => {
                let path = targets.last().cloned().unwrap_or_default();
                server
                    .respond(
                        &Response::text(straumr_http_core::FinalStatus::OK, &path),
                        &mut answers,
                    )
                    .unwrap();
            }
            ServerEvent::NeedInput => break,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(targets, ["/p0", "/p1", "/p2", "/p3", "/p4"]);
    let (bodies, last) = read_responses(&mut client, &answers, &[]);
    assert_eq!(bodies, ["/p0", "/p1", "/p2", "/p3", "/p4"]);
    assert_eq!(last, "Idle");
}

proptest! {
    /// Responses are matched to pipelined requests in order for any split
    /// of the input and any mix of body framings.
    #[test]
    fn prop_pipelined_responses_match_in_order_for_any_split(
        n in 1usize..12,
        chunked in proptest::collection::vec(any::<bool>(), 12),
        cuts in proptest::collection::vec(any::<usize>(), 0..16),
    ) {
        let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(16).unwrap());
        let mut out = Vec::new();
        for i in 0..n {
            conn.send_request(&get(&format!("/{i}")), &mut out).unwrap();
        }
        let mut wire = Vec::new();
        for (i, chunk) in chunked.iter().enumerate().take(n) {
            let body = format!("body {i}");
            if *chunk {
                wire.extend_from_slice(
                    format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                );
            } else {
                wire.extend_from_slice(&response(&body));
            }
        }
        let (bodies, last) = read_responses(&mut conn, &wire, &cuts);
        prop_assert_eq!(bodies, (0..n).map(|i| format!("body {i}")).collect::<Vec<_>>());
        prop_assert_eq!(last, "Idle");
    }
}

#[test]
fn test_server_reset_reuses_the_object_for_a_new_socket() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    conn.set_keep_alive(false);
    conn.reset();
    assert_eq!(conn.progress(), Progress::Idle);
    assert!(conn.persistence().is_keep_alive());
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
    assert_eq!(conn.poll().unwrap_err(), PeerError::Http2Preface);
}

#[test]
fn test_server_with_buffer_uses_up_to_the_capacity_and_gives_it_back() {
    let limits = Limits::new()
        .try_with_max_start_line(1024)
        .unwrap()
        .try_with_max_header_bytes(1024)
        .unwrap();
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
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    assert!(!conn.shrink_idle(), "pipelined bytes are buffered");
    let _feed_result = conn.feed(b" HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    assert!(conn.shrink_idle());
    // The connection keeps working after a shrink.
    let _feed_result = conn.feed(b"GET /after HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(r)) if r.target() == "/after"));
}

/// Empty lines behind a request, whole or half arrived, do not keep an idle
/// connection from letting go of its buffer, and what was freed does not
/// change how the next request is read.
#[test]
fn test_shrink_idle_after_empty_lines() {
    let limits = Limits::new().try_with_max_start_line(32).unwrap();
    for (lines, next, error) in [
        ("\r\n", "GET /b HTTP/1.1", None),
        ("\r\n\r\n", "GET /b HTTP/1.1", None),
        ("\r", "\nGET /b HTTP/1.1", None),
        ("\r\n\r", "\nGET /b HTTP/1.1", None),
        ("\r", "GET /b HTTP/1.1", Some(PeerError::BareCr)),
        // 32 bytes with its CRLF, and then one more.
        ("\r\n\r\n\r", "\nGET /234567890a HTTP/1.1", None),
        (
            "\r\n\r\n\r",
            "\nGET /234567890ab HTTP/1.1",
            Some(PeerError::StartLineTooLong),
        ),
    ] {
        for wipe in [false, true] {
            let mut conn = ServerConn::with_limits(limits);
            conn.set_wipe(wipe);
            let _feed_result = conn.feed(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n");
            assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
            assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
            conn.respond(
                &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
                &mut Vec::new(),
            )
            .unwrap();
            for byte in lines.as_bytes().chunks(1) {
                assert_eq!(conn.feed(byte), 1);
                assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
                assert_eq!(conn.progress(), Progress::Idle);
                assert!(conn.shrink_idle(), "{lines:?}");
                assert!(!conn.shrink_idle(), "nothing left to free");
            }
            // Input that was not polled for is kept, whatever it is.
            let mut other = ServerConn::new();
            assert_eq!(other.feed(b"\r\n\r"), 3);
            assert!(!other.shrink_idle());
            assert_eq!(conn.feed(next.as_bytes()), next.len());
            assert_eq!(conn.feed(b"\r\nHost: a\r\n\r\n"), 13);
            match (conn.poll(), error) {
                (Ok(ServerEvent::Request(r)), None) => {
                    let line = next.trim_start();
                    assert_eq!(
                        r.raw().bytes(),
                        [line, "\r\nHost: a\r\n\r\n"].concat().as_bytes()
                    );
                }
                (Err(e), Some(error)) => assert_eq!(e, error, "{lines:?} {next:?}"),
                (event, _) => panic!("{lines:?} {next:?}: {event:?}"),
            }
        }
    }
}

#[test]
fn test_client_reuse_reset_and_shrink() {
    let mut conn = ClientConn::with_buffer(Vec::with_capacity(4096), Limits::new());
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(&response("ok"));
    let (bodies, last) = read_responses(&mut conn, &[], &[]);
    assert_eq!(bodies, ["ok"]);
    assert_eq!(last, "Idle");
    assert!(conn.shrink_idle());
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    assert!(!conn.shrink_idle());
    conn.reset();
    assert_eq!(conn.outstanding(), 0);
    assert!(conn.can_send());
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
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
        conn.respond(
            &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
            &mut Vec::new(),
        )
        .unwrap();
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
        .try_with_max_start_line(64)
        .unwrap()
        .try_with_max_header_bytes(128)
        .unwrap();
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
                        conn.respond(
                            &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
                            &mut out,
                        )
                        .unwrap();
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

/// RFC 9112 section 9.6: once the response being read says the connection
/// ends with it (`Connection: close`, HTTP/1.0 without keep-alive, a body
/// read until close), the client sends no further request on it (fixed in
/// 0.9.1: `can_send` looked only at the requests).
#[test]
fn test_no_pipelining_after_a_response_that_closes() {
    for response in [
        &b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nab"[..],
        b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nab",
        b"HTTP/1.1 200 OK\r\n\r\nab",
    ] {
        let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
        let mut out = Vec::new();
        conn.send_request(&get("/1"), &mut out).unwrap();
        // Before the head arrives, pipelining is allowed.
        assert!(conn.can_send());
        let _feed_result = conn.feed(response);
        assert!(
            matches!(conn.poll(), Ok(ClientEvent::Response(r)) if !r.persistence().is_keep_alive())
        );
        assert!(matches!(conn.poll(), Ok(ClientEvent::Body(_))));
        assert!(!conn.can_send(), "{response:?}");
        let before = out.len();
        assert!(matches!(
            conn.send_request(&get("/2"), &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert_eq!(out.len(), before, "nothing written");
        assert_eq!(conn.outstanding(), 1);
    }
    // The same once the response is complete, before the poll that closes.
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
    conn.send_request(&get("/1"), &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
    assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
    assert!(!conn.can_send());
    assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
    // A keep-alive response keeps the pipeline open.
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
    conn.send_request(&get("/1"), &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab");
    assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
    assert!(matches!(conn.poll(), Ok(ClientEvent::Body(_))));
    assert!(conn.can_send());
}

/// `outstanding()` after a failure counts the request whose response failed
/// (fixed in 0.9.2: it was left out, so a driver retrying from the count
/// dropped one idempotent request). A clean close counts only the requests
/// after the last complete response.
#[test]
fn test_outstanding_counts_the_response_that_failed() {
    let three = |wire: &[u8], eof: bool| {
        let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
        for i in 0..3 {
            conn.send_request(&get(&format!("/{i}")), &mut Vec::new())
                .unwrap();
        }
        let _feed_result = conn.feed(wire);
        if eof {
            conn.feed_eof();
        }
        let error = loop {
            match conn.poll() {
                Ok(ClientEvent::Closed) => break None,
                Ok(ClientEvent::NeedInput) => panic!("waiting"),
                Ok(_) => {}
                Err(e) => break Some(e),
            }
        };
        (error, conn.outstanding())
    };
    // EOF before any response: all three are unanswered.
    assert_eq!(three(b"", true), (Some(PeerError::UnexpectedEof), 3));
    // A bad head: the same.
    assert_eq!(
        three(b"junk\r\n\r\n", false),
        (Some(PeerError::InvalidStartLine), 3)
    );
    // One answered, EOF in the middle of the next body.
    let mut wire = response("first");
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsec");
    assert_eq!(three(&wire, true), (Some(PeerError::UnexpectedEof), 2));
    // One request alone.
    let mut conn = ClientConn::new();
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    conn.feed_eof();
    assert_eq!(conn.poll().err(), Some(PeerError::UnexpectedEof));
    assert_eq!(conn.outstanding(), 1);
    // `reset` forgets it.
    conn.reset();
    assert_eq!(conn.outstanding(), 0);
}

/// At `ResponseEnd`, before the next `poll`, every query agrees with what
/// `send_request` does (fixed in 0.9.2: `is_reusable` said yes while
/// `send_request` refused anything but a pipelined idempotent request, and
/// `progress` said `Idle` with a pipelined request outstanding).
#[test]
fn test_reuse_queries_agree_with_send_request_at_response_end() {
    for depth in [1, 4] {
        for first in [
            get("/"),
            Request::post("/").header("host", "a").body(&b"x"[..]),
        ] {
            for next in [
                get("/"),
                Request::post("/").header("host", "a").body(&b"x"[..]),
            ] {
                let mut conn =
                    ClientConn::with_limits(Limits::new().try_with_pipeline_depth(depth).unwrap());
                conn.send_request(&first, &mut Vec::new()).unwrap();
                let _feed_result = conn.feed(&response("ok"));
                while !matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)) {}
                assert!(conn.is_reusable());
                assert!(conn.can_send());
                assert_eq!(conn.outstanding(), 0);
                assert_eq!(conn.progress(), Progress::Idle);
                conn.send_request(&next, &mut Vec::new()).unwrap();
                assert_eq!(conn.outstanding(), 1);
                let _feed_result = conn.feed(&response("again"));
                let (bodies, _) = read_responses(&mut conn, b"", &[]);
                assert_eq!(bodies, ["again"]);
            }
        }
    }
    // With a pipelined request still outstanding, the connection is not idle.
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
    conn.send_request(&get("/1"), &mut Vec::new()).unwrap();
    conn.send_request(&get("/2"), &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(&response("ok"));
    while !matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)) {}
    assert!(!conn.is_reusable());
    assert_eq!(conn.outstanding(), 1);
    assert_eq!(conn.progress(), Progress::AwaitingResponse);
    // Unsolicited bytes after the response stay refused.
    let mut conn = ClientConn::new();
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    let mut wire = response("ok");
    wire.extend_from_slice(b"x");
    let _feed_result = conn.feed(&wire);
    while !matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)) {}
    assert!(!conn.is_reusable() && !conn.can_send());
    assert_eq!(
        conn.send_request(&get("/"), &mut Vec::new()),
        Err(UsageError::UnexpectedData)
    );
}

#[test]
fn proxy_connection_is_scoped_to_the_request_being_answered() {
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(3).unwrap());
    let mut out = Vec::new();
    conn.send_request(&get("/direct"), &mut out).unwrap();
    conn.send_request(&get("http://a/proxy"), &mut out).unwrap();
    let response = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\nProxy-Connection: other, ClOsE\r\nContent-Length: 0\r\n\r\n";
    for expected in [
        Persistence::KeepAlive,
        Persistence::CloseAfter(CloseReason::ProxyConnection),
    ] {
        assert_eq!(conn.feed(response), response.len());
        let ClientEvent::Response(head) = conn.poll().unwrap() else {
            panic!()
        };
        assert_eq!(head.persistence(), expected);
        assert_eq!(conn.can_send(), expected.is_keep_alive());
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
    }
    assert!(!conn.is_reusable());
    assert!(!conn.can_send());
    let before = out.len();
    assert!(conn.send_request(&get("/later"), &mut out).is_err());
    assert_eq!(out.len(), before);
    assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
}

#[test]
fn proxy_keep_alive_cannot_override_close_or_a_close_delimited_body() {
    for (target, fields, expected) in [
        (
            "/",
            "Content-Length: 0\r\n",
            Persistence::CloseAfter(CloseReason::Http10),
        ),
        ("http://a/", "Content-Length: 0\r\n", Persistence::KeepAlive),
        (
            "http://a/",
            "Connection: close\r\nContent-Length: 0\r\n",
            Persistence::CloseAfter(CloseReason::Connection),
        ),
        (
            "http://a/",
            "",
            Persistence::CloseAfter(CloseReason::UntilClose),
        ),
    ] {
        let mut conn = ClientConn::new();
        conn.send_request(&get(target), &mut Vec::new()).unwrap();
        let wire = format!("HTTP/1.0 200 OK\r\nProxy-Connection: Keep-Alive\r\n{fields}\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ClientEvent::Response(head) = conn.poll().unwrap() else {
            panic!()
        };
        assert_eq!(head.persistence(), expected);
        if head.framing() == BodyFraming::UntilClose {
            conn.feed_eof();
        }
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        assert_eq!(conn.is_reusable(), expected.is_keep_alive());
    }
}

#[test]
fn late_upload_calls_cannot_affect_the_next_request() {
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    let upload = Request::put("/").header("host", "a").chunked();
    let first = conn.send_request(&upload, &mut out).unwrap().unwrap();
    conn.send_body(first, b"one", &mut out).unwrap();
    conn.end_body(first, &mut out).unwrap();
    let reply = response("");
    assert_eq!(conn.feed(&reply), reply.len());
    assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
    assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));

    let second = conn
        .send_request(&upload.expect_continue(), &mut out)
        .unwrap()
        .unwrap();
    let before = out.clone();
    assert!(matches!(
        conn.send_body(first, b"late", &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(matches!(
        conn.end_body(first, &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(matches!(
        conn.end_body_with_trailers(first, &[("x-late", b"1")], &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert_eq!(out, before);
    assert!(conn.is_waiting_for_continue());
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    assert_eq!(conn.feed(interim), interim.len());
    assert!(matches!(conn.poll(), Ok(ClientEvent::Continue)));
    conn.send_body(second, b"two", &mut out).unwrap();
    conn.end_body_with_trailers(second, &[("x-ok", b"1")], &mut out)
        .unwrap();
    assert_eq!(&out[before.len()..], b"3\r\ntwo\r\n0\r\nx-ok: 1\r\n\r\n");
}

#[test]
fn upload_tokens_are_distinct_across_connections_and_resets() {
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    let upload = Request::post("/")
        .header("host", "a")
        .content_length(2)
        .expect_continue();
    let foreign = ClientConn::new()
        .send_request(&upload, &mut out)
        .unwrap()
        .unwrap();
    let abandoned = conn.send_request(&upload, &mut out).unwrap().unwrap();
    conn.reset();
    let current = conn.send_request(&upload, &mut out).unwrap().unwrap();
    out.clear();
    for stale in [foreign, abandoned] {
        assert!(matches!(
            conn.send_body(stale, b"x", &mut out),
            Err(UsageError::InvalidState(_))
        ));
    }
    assert_eq!(
        conn.send_body(current, b"xxx", &mut out),
        Err(UsageError::BodyLengthMismatch)
    );
    assert_eq!(
        conn.end_body(current, &mut out),
        Err(UsageError::BodyLengthMismatch)
    );
    assert!(conn.is_waiting_for_continue());
    assert!(out.is_empty());
    conn.send_body(current, b"ok", &mut out).unwrap();
    for stale in [foreign, abandoned] {
        assert!(matches!(
            conn.end_body(stale, &mut out),
            Err(UsageError::InvalidState(_))
        ));
    }
    conn.end_body(current, &mut out).unwrap();
    assert_eq!(out, b"ok");
}

fn assert_no_admission(conn: &mut ClientConn) {
    assert!(!conn.can_send());
    assert!(!conn.is_reusable());
    let outstanding = conn.outstanding();
    let mut out = Vec::new();
    assert!(matches!(
        conn.send_request(&get("/late"), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(out.is_empty());
    assert_eq!(conn.outstanding(), outstanding);
}

#[test]
fn eof_blocks_requests_when_idle_and_at_response_end() {
    for sent in [false, true] {
        let mut conn = ClientConn::new();
        if sent {
            let reply = response("");
            conn.send_request(&get("/"), &mut Vec::new()).unwrap();
            assert_eq!(conn.feed(&reply), reply.len());
        }
        conn.feed_eof();
        if sent {
            assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
            assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        }
        assert_no_admission(&mut conn);
        assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
        conn.reset();
        assert!(conn.is_reusable());
    }
}

#[test]
fn eof_allows_buffered_pipeline_responses_but_no_more_requests() {
    for truncated in [false, true] {
        let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(3).unwrap());
        for path in ["/1", "/2"] {
            assert_eq!(conn.send_request(&get(path), &mut Vec::new()), Ok(None));
        }
        let mut wire = response("");
        wire.extend(response("ok"));
        if truncated {
            wire.pop();
        }
        assert_eq!(conn.feed(&wire), wire.len());
        conn.feed_eof();
        assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        assert_no_admission(&mut conn);
        assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
        let expected = if truncated { &b"o"[..] } else { b"ok" };
        assert!(matches!(conn.poll(), Ok(ClientEvent::Body(bytes)) if bytes == expected));
        if truncated {
            assert_eq!(conn.poll().err(), Some(PeerError::UnexpectedEof));
            assert_eq!(conn.outstanding(), 1);
        } else {
            assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
            assert_eq!(conn.outstanding(), 0);
            assert_no_admission(&mut conn);
            assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
        }
    }
}

#[test]
fn each_queued_response_starts_with_a_fresh_scanner_and_interim_budget() {
    let interim = b"HTTP/1.1 103 Hints\r\n\r\n";
    let limits = Limits::new()
        .try_with_pipeline_depth(3)
        .unwrap()
        .with_max_interim(1)
        .try_with_max_interim_bytes(interim.len())
        .unwrap();
    let mut conn = ClientConn::with_limits(limits);
    conn.set_leniency(straumr_http_core::ClientLeniency::new().with_obs_fold_in_responses(true));
    let mut out = Vec::new();
    conn.send_request(&get("/"), &mut out).unwrap();
    conn.send_request(&get("/fold"), &mut out).unwrap();
    conn.send_request(&get("/last").close(), &mut out).unwrap();
    let mut wire = interim.to_vec();
    wire.extend_from_slice(b"HTTP/1.1 204 A\r\n\r\nHTTP/1.1 204 B\r\nX: a\r\n b\r\n\r\n");
    wire.extend_from_slice(interim);
    wire.extend_from_slice(b"HTTP/1.1 204 C\r\n\r\n");
    assert_eq!(conn.feed(&wire), wire.len());
    for expected in ["A", "B", "C"] {
        let ClientEvent::Response(head) = conn.poll().unwrap() else {
            panic!("response")
        };
        assert_eq!(head.reason(), expected);
        if expected == "B" {
            assert_eq!(head.header_str("x"), Some("a   b"));
        }
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        assert!(!conn.can_send(), "close on the last queued request");
    }
    assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
}

#[test]
fn rejected_pipeline_candidates_leave_the_wire_and_queue_untouched() {
    let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(2).unwrap());
    let mut out = Vec::new();
    conn.send_request(&get("/"), &mut out).unwrap();
    let first = out.clone();
    for request in [
        Request::new(straumr_http_core::Method::CONNECT, "a:443").header("host", "a:443"),
        get("/").upgrade("foo/1"),
        get("/").expect_continue(),
        get("/").content_length(0),
        get("/").chunked().expect_continue(),
        Request::post("/").header("host", "a"),
    ] {
        assert!(matches!(
            conn.send_request(&request, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert_eq!(out, first);
        assert_eq!(conn.outstanding(), 1);
        assert!(conn.can_send());
    }
    conn.send_request(&get("/ok"), &mut out).unwrap();
    assert_eq!(conn.outstanding(), 2);
}

#[test]
fn progress_tracks_the_first_byte_after_a_reported_head() {
    for pipelined in [false, true] {
        let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(2).unwrap());
        conn.set_report_informational(true);
        let mut out = Vec::new();
        conn.send_request(&get("/1"), &mut out).unwrap();
        if pipelined {
            conn.send_request(&get("/2"), &mut out).unwrap();
            let head = b"HTTP/1.1 204 No Content\r\n\r\n";
            assert_eq!(conn.feed(head), head.len());
            assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
            assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        } else {
            let head = b"HTTP/1.1 103 Early Hints\r\n\r\n";
            assert_eq!(conn.feed(head), head.len());
            assert!(matches!(conn.poll(), Ok(ClientEvent::Informational(_))));
        }
        assert_eq!(conn.progress(), Progress::AwaitingResponse);
        assert_eq!(conn.feed(b"H"), 1);
        assert_eq!(conn.progress(), Progress::Head);
        assert!(matches!(conn.poll(), Ok(ClientEvent::NeedInput)));
        assert_eq!(conn.progress(), Progress::Head);
    }
}
