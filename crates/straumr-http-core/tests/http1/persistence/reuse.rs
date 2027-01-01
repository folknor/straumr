//! Connection reuse, requests that a client sent ahead, and buffers between requests.

use proptest::prelude::*;
use straumr_http_core::{
    HttpRule, InvalidState, Limits, Response, UsageError,
    h1::{
        BodyFraming, ClientConn, ClientEvent, CloseReason, Persistence, Progress, Request,
        ServerConn, ServerEvent,
    },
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

/// One request at a time: the next waits for the end of the response, and
/// each response is framed by the request that it answers.
#[test]
fn test_each_response_is_framed_by_its_own_request() {
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    for (request, wire, body) in [
        (get("/a"), response("one"), "one"),
        // The HEAD response announces a length but carries no body.
        (
            Request::head("/b").header("host", "a"),
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n".to_vec(),
            "",
        ),
        (get("/c"), response("three"), "three"),
    ] {
        conn.send_request(&request, &mut out).unwrap();
        let sent = out.clone();
        assert_eq!(
            conn.send_request(&get("/early"), &mut out),
            Err(UsageError::InvalidState(InvalidState::ResponseOutstanding))
        );
        assert_eq!(out, sent, "nothing is written");
        assert_eq!(
            read_responses(&mut conn, &wire, &[]),
            (vec![body.into()], "Idle".into())
        );
    }
}

/// A server reads requests that were sent ahead one by one, in order.
#[test]
fn test_requests_sent_ahead_are_answered_in_order() {
    let mut wire = Vec::new();
    for i in 0..5 {
        ClientConn::new()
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
                let mut answer = Vec::new();
                server
                    .respond(
                        &Response::text(straumr_http_core::FinalStatus::OK, &path),
                        &mut answer,
                    )
                    .unwrap();
                let mut client = ClientConn::new();
                client.send_request(&get(&path), &mut Vec::new()).unwrap();
                answers.push(read_responses(&mut client, &answer, &[]));
            }
            ServerEvent::NeedInput => break,
            other => panic!("{other:?}"),
        }
    }
    let expected = ["/p0", "/p1", "/p2", "/p3", "/p4"];
    assert_eq!(targets, expected);
    assert_eq!(
        answers,
        expected.map(|path| (vec![path.to_string()], "Idle".to_string()))
    );
}

proptest! {
    /// One connection reads any number of responses, for any split
    /// of the input and any mix of body framings.
    #[test]
    fn prop_a_reused_connection_reads_any_split(
        n in 1usize..12,
        chunked in proptest::collection::vec(any::<bool>(), 12),
        cuts in proptest::collection::vec(any::<usize>(), 0..16),
    ) {
        let mut conn = ClientConn::new();
        for (i, chunk) in chunked.iter().enumerate().take(n) {
            conn.send_request(&get(&format!("/{i}")), &mut Vec::new()).unwrap();
            let body = format!("body {i}");
            let wire = if *chunk {
                    format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    )
                    .into_bytes()
            } else {
                response(&body)
            };
            prop_assert_eq!(read_responses(&mut conn, &wire, &cuts), (vec![body], "Idle".into()));
        }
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
    assert_eq!(conn.poll().unwrap_err(), HttpRule::Http2Preface);
}

#[test]
fn test_server_takes_no_more_input_than_its_limits_have_room_for() {
    let limits = Limits::new()
        .try_with_max_start_line(straumr_http_core::ByteCount(1024))
        .unwrap()
        .try_with_max_header_bytes(straumr_http_core::ByteCount(1024))
        .unwrap();
    let mut conn = ServerConn::with_limits(limits);
    let big = vec![b'a'; 1 << 20];
    let mut taken = 0;
    loop {
        match conn.feed(&big[taken..]) {
            0 => break,
            n => taken += n,
        }
    }
    assert_eq!(taken, limits.buffer_capacity());
}

#[test]
fn test_shrink_idle_only_frees_an_idle_connection() {
    let mut conn = ServerConn::new();
    assert!(!conn.shrink_idle(), "nothing allocated yet");
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /next");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(!conn.shrink_idle(), "mid-request");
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
    let limits = Limits::new()
        .try_with_max_start_line(straumr_http_core::ByteCount(32))
        .unwrap();
    for (lines, next, error) in [
        ("\r\n", "GET /b HTTP/1.1", None),
        ("\r\n\r\n", "GET /b HTTP/1.1", None),
        ("\r", "\nGET /b HTTP/1.1", None),
        ("\r\n\r", "\nGET /b HTTP/1.1", None),
        ("\r", "GET /b HTTP/1.1", Some(HttpRule::BareCr)),
        // 32 bytes with its CRLF, and then one more.
        ("\r\n\r\n\r", "\nGET /234567890a HTTP/1.1", None),
        (
            "\r\n\r\n\r",
            "\nGET /234567890ab HTTP/1.1",
            Some(straumr_test_http1::over_start_line(32)),
        ),
    ] {
        let mut conn = ServerConn::with_limits(limits);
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

#[test]
fn test_client_reuse_reset_and_shrink() {
    let mut conn = ClientConn::new();
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(&response("ok"));
    let (bodies, last) = read_responses(&mut conn, &[], &[]);
    assert_eq!(bodies, ["ok"]);
    assert_eq!(last, "Idle");
    assert!(conn.shrink_idle());
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    assert!(!conn.shrink_idle());
    conn.reset();
    assert!(conn.is_reusable());
}

/// Requests fed in uneven pieces, so that the small buffer is compacted many times with
/// input pending. Each is read as it was sent.
#[test]
fn test_requests_survive_repeated_compaction() {
    let limits = Limits::new()
        .try_with_max_start_line(straumr_http_core::ByteCount(64))
        .unwrap()
        .try_with_max_header_bytes(straumr_http_core::ByteCount(128))
        .unwrap();
    let request = |n: usize| {
        format!("GET /{n} HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer some-token-{n}\r\n\r\n")
    };
    let wire: String = (0..600).map(request).collect();
    assert!(wire.len() > 2 * limits.buffer_capacity());
    let mut conn = ServerConn::with_limits(limits);
    let mut rest = wire.as_bytes();
    let mut read = 0;
    while !rest.is_empty() {
        let n = conn.feed(&rest[..rest.len().min(997)]);
        rest = &rest[n..];
        loop {
            match conn.poll().unwrap() {
                ServerEvent::Request(head) => {
                    assert_eq!(head.raw().bytes(), request(read).as_bytes());
                    read += 1;
                }
                ServerEvent::RequestEnd => {
                    conn.respond(
                        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
                        &mut Vec::new(),
                    )
                    .unwrap();
                }
                ServerEvent::NeedInput => break,
                _ => {}
            }
        }
    }
    assert_eq!(read, 600);
}

/// A head that is longer than the first allocation of the buffer, which grows while the
/// start of the head is in it.
#[test]
fn test_a_head_is_whole_after_the_buffer_has_grown() {
    let fields: String = (0..60)
        .map(|i| format!("x-pad-{i:02}: {}\r\n", "p".repeat(90)))
        .collect();
    let request = format!("GET / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
    let mut server = ServerConn::new();
    let mut heads = 0;
    for piece in request.as_bytes().chunks(1000) {
        assert_eq!(server.feed(piece), piece.len());
        if let ServerEvent::Request(head) = server.poll().unwrap() {
            assert_eq!(head.raw().bytes(), request.as_bytes());
            heads += 1;
        }
    }
    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{fields}\r\n");
    let mut client = ClientConn::new();
    client.send_request(&get("/"), &mut Vec::new()).unwrap();
    for piece in response.as_bytes().chunks(1000) {
        assert_eq!(client.feed(piece), piece.len());
        if let ClientEvent::Response(head) = client.poll().unwrap() {
            assert_eq!(head.header("x-pad-00"), Some("p".repeat(90).as_bytes()));
            assert_eq!(head.header("x-pad-59"), Some("p".repeat(90).as_bytes()));
            heads += 1;
        }
    }
    assert_eq!(heads, 2);
}

/// RFC 9112 section 9.6: once a response says that the connection
/// ends with it (`Connection: close`, HTTP/1.0 without keep-alive, a body
/// read until close), the client sends no further request on it, also before the poll
/// that closes.
#[test]
fn test_no_request_after_a_response_that_closes() {
    for (response, keeps) in [
        (
            &b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nab"[..],
            false,
        ),
        (
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            false,
        ),
        (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nab", false),
        (b"HTTP/1.1 200 OK\r\n\r\nab", false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab", true),
    ] {
        let mut conn = ClientConn::new();
        conn.send_request(&get("/1"), &mut Vec::new()).unwrap();
        assert_eq!(conn.feed(response), response.len());
        loop {
            match conn.poll().unwrap() {
                ClientEvent::Response(r) => assert_eq!(r.persistence().is_keep_alive(), keeps),
                ClientEvent::Body(_) => {}
                ClientEvent::NeedInput => conn.feed_eof(),
                ClientEvent::ResponseEnd => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(conn.is_reusable(), keeps, "{response:?}");
        if keeps {
            conn.send_request(&get("/2"), &mut Vec::new()).unwrap();
        } else {
            assert_no_admission(&mut conn);
            assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
            assert_no_admission(&mut conn);
        }
    }
}

/// At `ResponseEnd`, before the next `poll`, `is_reusable` agrees with what
/// `send_request` does, whatever the methods are.
#[test]
fn test_reuse_agrees_with_send_request_at_response_end() {
    let post = || Request::post("/").header("host", "a").body(&b"x"[..]);
    for (first, next) in [
        (get("/"), get("/")),
        (get("/"), post()),
        (post(), get("/")),
        (post(), post()),
    ] {
        let mut conn = ClientConn::new();
        conn.send_request(&first, &mut Vec::new()).unwrap();
        let _feed_result = conn.feed(&response("ok"));
        while !matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)) {}
        assert!(conn.is_reusable());
        conn.send_request(&next, &mut Vec::new()).unwrap();
        assert!(!conn.is_reusable());
        let (bodies, _) = read_responses(&mut conn, &response("again"), &[]);
        assert_eq!(bodies, ["again"]);
    }
    // Unsolicited bytes after the response stay refused.
    let mut conn = ClientConn::new();
    conn.send_request(&get("/"), &mut Vec::new()).unwrap();
    let mut wire = response("ok");
    wire.extend_from_slice(b"x");
    let _feed_result = conn.feed(&wire);
    while !matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)) {}
    assert!(!conn.is_reusable());
    assert_eq!(
        conn.send_request(&get("/"), &mut Vec::new()),
        Err(UsageError::UnexpectedData)
    );
}

#[test]
fn proxy_connection_is_scoped_to_the_request_being_answered() {
    let mut conn = ClientConn::new();
    let response = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\nProxy-Connection: other, ClOsE\r\nContent-Length: 0\r\n\r\n";
    for (target, expected) in [
        ("/direct", Persistence::KeepAlive),
        (
            "http://a/proxy",
            Persistence::CloseAfter(CloseReason::ProxyConnection),
        ),
    ] {
        conn.send_request(&get(target), &mut Vec::new()).unwrap();
        assert_eq!(conn.feed(response), response.len());
        let ClientEvent::Response(head) = conn.poll().unwrap() else {
            panic!()
        };
        assert_eq!(head.persistence(), expected);
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        assert_eq!(conn.is_reusable(), expected.is_keep_alive());
    }
    assert_no_admission(&mut conn);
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
        Err(UsageError::BodyOverrun {
            remaining: 2,
            attempted: 3
        })
    );
    assert_eq!(
        conn.end_body(current, &mut out),
        Err(UsageError::BodyIncomplete { remaining: 2 })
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
    assert!(!conn.is_reusable());
    let mut out = Vec::new();
    assert!(matches!(
        conn.send_request(&get("/late"), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(out.is_empty());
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
fn each_response_starts_with_a_fresh_scanner_and_interim_budget() {
    let interim = b"HTTP/1.1 103 Hints\r\n\r\n";
    let limits = Limits::new()
        .with_max_interim(straumr_http_core::InterimCount(1))
        .try_with_max_interim_bytes(straumr_http_core::ByteCount(interim.len()))
        .unwrap();
    let mut conn = ClientConn::with_limits(limits);
    for (reason, last) in [("A", false), ("B", false), ("C", true)] {
        let request = if last { get("/").close() } else { get("/") };
        conn.send_request(&request, &mut Vec::new()).unwrap();
        let wire = [
            &interim[..],
            format!("HTTP/1.1 204 {reason}\r\nX: {reason}\r\n\r\n").as_bytes(),
        ]
        .concat();
        assert_eq!(conn.feed(&wire), wire.len());
        let ClientEvent::Response(head) = conn.poll().unwrap() else {
            panic!("response")
        };
        assert_eq!(head.reason(), reason.as_bytes());
        assert_eq!(head.header_str("x").unwrap(), Some(reason));
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        assert_eq!(conn.is_reusable(), !last);
    }
    assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
}
