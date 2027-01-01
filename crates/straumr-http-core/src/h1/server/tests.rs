use super::*;
use straumr_base::time::UnixSecond;

mod responses;

// The http1 sweep requires this test so an accidental feature union fails the gate.
#[cfg(not(feature = "h2"))]
#[test]
fn a_preface_is_refused_even_without_the_http2_engine() {
    let mut conn = ServerConn::new();
    let bytes = [
        crate::H2_PREFACE.as_slice(),
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    ]
    .concat();
    assert_eq!(conn.feed(&bytes), bytes.len());
    assert!(matches!(conn.poll(), Err(HttpRule::Http2Preface)));
    assert_eq!(conn.remaining_input(), bytes);
}

fn events(conn: &mut ServerConn) -> Vec<String> {
    let mut log = Vec::new();
    loop {
        match conn.poll() {
            Ok(ServerEvent::Request(r)) => log.push(format!("req {}", r.target())),
            Ok(ServerEvent::Body(b)) => log.push(format!("body {}", b.len())),
            Ok(ServerEvent::RequestEnd) => {
                log.push("end".into());
                return log;
            }
            Ok(other) => {
                log.push(format!("{other:?}"));
                return log;
            }
            Err(e) => {
                log.push(format!("err {e:?}"));
                return log;
            }
        }
    }
}

#[test]
fn interim_responses_distinguish_a_missing_request_from_a_closed_connection() {
    let mut conn = ServerConn::new();
    let mut out = Vec::new();
    let hints = Response::informational(crate::InterimStatus::EARLY_HINTS);
    for state in [
        crate::InvalidState::NoRequest,
        crate::InvalidState::ConnectionGone,
    ] {
        let expected = Err(UsageError::InvalidState(state));
        assert_eq!(conn.send_informational(&hints, &mut out), expected);
        assert_eq!(conn.send_continue(&mut out), expected);
        assert!(out.is_empty());
        conn.feed_eof();
        let _event = conn.poll();
    }
}

#[test]
fn test_early_response_closes_connection() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nab");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    let mut out = Vec::new();
    conn.respond(
        &Response::new(crate::FinalStatus::CONTENT_TOO_LARGE),
        &mut out,
    )
    .unwrap();
    assert!(out.windows(17).any(|w| w == b"connection: close"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

/// A streamed response started before the body was read ends the reading:
/// whatever has arrived since, the next thing to do is finish it.
#[test]
fn test_early_streamed_response_asks_for_no_input() {
    for (framing, rest) in [
        ("Expect: 100-continue\r\nContent-Length: 1", ""),
        ("Content-Length: 1", "x"),
        ("Content-Length: 1", "eof"),
        ("Transfer-Encoding: chunked", "not a chunk\r\n"),
    ] {
        let mut conn = ServerConn::new();
        let head = format!("POST /up HTTP/1.1\r\nHost: a\r\n{framing}\r\n\r\n");
        let _taken = conn.feed(head.as_bytes());
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        let mut out = Vec::new();
        let BodyPlan::Stream(token) = conn
            .respond(
                &crate::Head::new(crate::FinalStatus::CONTENT_TOO_LARGE).content_length(2),
                &mut out,
            )
            .unwrap()
        else {
            panic!("expected stream")
        };
        assert!(out.windows(17).any(|w| w == b"connection: close"));
        if rest == "eof" {
            conn.feed_eof();
        } else {
            let _taken = conn.feed(rest.as_bytes());
        }
        assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
        assert_eq!(conn.progress(), Progress::WritingBody);
        assert_eq!(conn.request().map(|r| r.path()), Some("/up"));
        conn.send_body(token, b"n", &mut out).unwrap();
        // A refused end leaves the response unfinished.
        assert_eq!(
            conn.end_body(token, &mut out),
            Err(UsageError::BodyIncomplete { remaining: 1 })
        );
        assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
        conn.send_body(token, b"o", &mut out).unwrap();
        conn.end_body(token, &mut out).unwrap();
        assert!(out.ends_with(b"\r\n\r\nno"));
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
        assert_eq!(conn.progress(), Progress::Closed);
    }
}

/// The last chunk's data is not the end of the body: its terminator may
/// be buffered, but it has not been read.
#[test]
fn test_streamed_response_before_the_last_chunk_abandons_the_body() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Body(b"x"))));
    let mut out = Vec::new();
    let BodyPlan::Stream(token) = conn
        .respond(
            &crate::Head::new(crate::FinalStatus::OK).chunked(),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
    conn.end_body(token, &mut out).unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

/// With the body read (or absent), a stream does not hide the end of the
/// request, and the connection stays open.
#[test]
fn test_streamed_response_after_the_body_still_reports_the_request_end() {
    for wire in [
        &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nT: 1\r\n\r\n",
    ] {
        let mut conn = ServerConn::new();
        conn.set_trailers(crate::h1::Trailers::Report);
        let _taken = conn.feed(wire);
        while !matches!(&conn.state, RequestPhase::Active(exchange) if exchange.read()) {
            let _ = conn.poll().unwrap();
        }
        let mut out = Vec::new();
        let BodyPlan::Stream(token) = conn
            .respond(
                &crate::Head::new(crate::FinalStatus::OK).chunked(),
                &mut out,
            )
            .unwrap()
        else {
            panic!("expected stream")
        };
        assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
        assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
        conn.end_body(token, &mut out).unwrap();
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    }
}

#[test]
fn test_streamed_error_response_is_awaited_before_closing() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n");
    assert_eq!(conn.poll().unwrap_err(), HttpRule::ObsFold);
    let mut out = Vec::new();
    let BodyPlan::Stream(token) = conn
        .respond(
            &crate::Head::new(crate::FinalStatus::BAD_REQUEST).chunked(),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
    conn.end_body(token, &mut out).unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

/// Empty lines are let go of when they are read: they hold no memory of an
/// idle connection, and are not in the head.
#[test]
fn test_empty_lines_are_let_go_of() {
    let mut conn = ServerConn::new();
    let head = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(conn.feed(head), head.len());
    assert_eq!(events(&mut conn), vec!["req /", "end"]);
    conn.respond(
        &Response::new(crate::FinalStatus::NO_CONTENT),
        &mut Vec::new(),
    )
    .unwrap();
    for (line, unread) in [(&b"\r\n"[..], 0), (b"\r", 1)] {
        assert_eq!(conn.feed(line), line.len());
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
        assert_eq!(conn.remaining_input().len(), unread);
        conn.scanner.fields.reserve(1);
        conn.trailers.fields.reserve(1);
        assert!(conn.shrink_idle());
        assert_eq!(conn.buf.storage_capacity(), unread);
        assert_eq!(conn.scanner.fields.capacity(), 0);
        assert_eq!(conn.trailers.fields.capacity(), 0);
    }
    assert_eq!(conn.feed(b"\n"), 1);
    assert_eq!(conn.feed(head), head.len());
    let Ok(ServerEvent::Request(request)) = conn.poll() else {
        panic!("a request");
    };
    assert_eq!(request.raw().bytes(), head);
}

/// Serves `wire`, checking that a parser asking for input has room for
/// it; with `eager`, also reads whatever fits after every event.
/// Returns the number of requests and of body bytes.
fn serve(conn: &mut ServerConn, mut wire: &[u8], eager: bool) -> (usize, usize) {
    let (mut requests, mut body) = (0, 0);
    loop {
        let waiting = match conn.poll().unwrap() {
            ServerEvent::RequestEnd => {
                requests += 1;
                conn.respond(
                    &Response::new(crate::FinalStatus::NO_CONTENT),
                    &mut Vec::new(),
                )
                .unwrap();
                false
            }
            ServerEvent::Body(b) => {
                body += b.len();
                false
            }
            ServerEvent::NeedInput => true,
            _ => false,
        };
        if waiting && wire.is_empty() {
            return (requests, body);
        }
        if waiting || eager {
            let spare = conn.read_buf();
            assert!(!waiting || !spare.is_empty(), "no room for input");
            let n = spare.len().min(wire.len());
            spare[..n].copy_from_slice(&wire[..n]);
            conn.commit(n).unwrap();
            wire = &wire[n..];
        }
    }
}

/// Reading after every event must not move the window once per event:
/// compaction copies at most what has been consumed.
#[test]
fn test_eager_reads_copy_no_more_than_the_input() {
    let mut chunks = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    chunks.extend(b"1\r\nx\r\n".repeat(50_000));
    chunks.extend_from_slice(b"0\r\n\r\n");
    let requests = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(10_000);
    for (wire, served) in [(&chunks, (1, 50_000)), (&requests, (10_000, 0))] {
        let mut conn = ServerConn::new();
        assert_eq!(serve(&mut conn, wire, true), served);
        let cap = conn.limits.buffer_capacity();
        assert!(conn.buf.compacted > 0, "the buffer never filled");
        assert!(conn.buf.compacted <= wire.len(), "{}", conn.buf.compacted);
        assert!(conn.buf.regrown < cap, "{}", conn.buf.regrown);
    }
}

/// The compaction that frees less than it moves: a 22 KiB head and 11 KiB
/// of an unfinished trailer section behind 31 KiB of finished requests.
/// Both are copied once.
#[test]
fn test_waiting_parser_gets_room_for_one_copy_of_head_and_partial_trailers() {
    const KIB: usize = 1024;
    let padded = |start: &str, end: &str, len: usize| {
        let pad = len - start.len() - end.len();
        format!("{start}{}{end}", "p".repeat(pad))
    };
    let mut wire = padded("GET /", " HTTP/1.1\r\nHost: a\r\n\r\n", KIB).repeat(31);
    wire.push_str(&padded("POST /", " HTTP/1.1\r\n", 7 * KIB));
    wire.push_str(&padded("A: ", "\r\n", 7 * KIB));
    wire.push_str(&padded("B: ", "\r\n", 7 * KIB));
    wire.push_str(&padded(
        "Host: a\r\nTransfer-Encoding: chunked\r\nC: ",
        "\r\n\r\n",
        KIB,
    ));
    wire.push_str("0\r\n");
    assert_eq!(wire.len(), 53 * KIB + 3);
    let unfinished = 11 * KIB - 3;
    for _ in 0..15 {
        wire.push_str(&padded("T: ", "\r\n", KIB));
    }
    wire.push_str("\r\n");
    wire.push_str("GET / HTTP/1.1\r\nHost: a\r\n\r\n");

    // Storage of full size, so the first read ends inside the trailers.
    let mut conn = ServerConn::new();
    conn.buf = Buffer::allocated(conn.limits.buffer_capacity(), 64 * KIB);
    let (first, rest) = wire.as_bytes().split_at(64 * KIB);
    assert_eq!(conn.feed(first), first.len());
    for _ in 0..31 {
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
        conn.respond(
            &Response::new(crate::FinalStatus::NO_CONTENT),
            &mut Vec::new(),
        )
        .unwrap();
    }
    // It does not pay yet, and nobody is waiting.
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(conn.read_buf().is_empty());
    assert_eq!(conn.buf.compacted, 0);
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    assert_eq!(conn.read_buf().len(), 31 * KIB + 3);
    assert_eq!(conn.buf.compacted, 22 * KIB + unfinished);
    assert_eq!(serve(&mut conn, rest, true), (2, 0));
    assert_eq!(conn.buf.compacted, 22 * KIB + unfinished);
}

/// A parser asking for input finds room under every shape of limits, from
/// any storage, and the same requests come out.
#[test]
fn test_need_input_always_has_room() {
    let minimal = b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n".repeat(2_000);
    let long_target = format!(
        "GET /{} HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
        "p".repeat(900_000)
    )
    .repeat(5);
    let mut long_trailers = Vec::new();
    for _ in 0..20 {
        long_trailers.extend_from_slice(
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n0\r\n",
        );
        for _ in 0..30 {
            long_trailers.extend_from_slice(b"T: ");
            long_trailers.extend(std::iter::repeat_n(b't', 1000));
            long_trailers.extend_from_slice(b"\r\n");
        }
        long_trailers.extend_from_slice(b"\r\n");
    }
    let tiny = Limits::new()
        .try_with_max_start_line(crate::ByteCount(16))
        .unwrap()
        .try_with_max_header_bytes(crate::ByteCount(26))
        .unwrap();
    let cases = [
        (&minimal[..], tiny, (2_000, 0)),
        (
            &minimal[..],
            Limits::new()
                .try_with_max_head_bytes(crate::ByteCount(42))
                .unwrap(),
            (2_000, 0),
        ),
        (
            long_target.as_bytes(),
            Limits::new()
                .try_with_max_start_line(crate::ByteCount(1 << 20))
                .unwrap()
                .try_with_max_header_bytes(crate::ByteCount(26))
                .unwrap()
                .try_with_max_trailer_bytes(crate::ByteCount(2))
                .unwrap(),
            (5, 0),
        ),
        (
            &long_trailers[..],
            Limits::new()
                .try_with_max_start_line(crate::ByteCount(32))
                .unwrap()
                .try_with_max_header_bytes(crate::ByteCount(64))
                .unwrap()
                .try_with_max_trailer_bytes(crate::ByteCount(32 * 1024))
                .unwrap(),
            (20, 60),
        ),
    ];
    for (wire, limits, served) in cases {
        for eager in [false, true] {
            for capacity in [0, 1, 5_000, 1 << 23] {
                let mut conn = ServerConn::with_limits(limits);
                conn.buf = Buffer::allocated(limits.buffer_capacity(), capacity);
                assert_eq!(serve(&mut conn, wire, eager), served);
            }
        }
    }
}

#[test]
fn streamed_error_response_observes_the_request_version() {
    for (version, length, error, chunked) in [
        ("1.0", "x", HttpRule::InvalidContentLength, false),
        ("1.0", "1", HttpRule::UnexpectedEof, false),
        ("1.1", "x", HttpRule::InvalidContentLength, true),
        ("1.1", "1", HttpRule::UnexpectedEof, true),
        ("?", "0", HttpRule::InvalidVersion, false),
    ] {
        let mut conn = ServerConn::new();
        let wire = format!("POST / HTTP/{version}\r\nHost: a\r\nContent-Length: {length}\r\n\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        conn.feed_eof();
        if length == "1" {
            assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        }
        assert_eq!(conn.poll().unwrap_err(), error);
        let mut out = Vec::new();
        let response = crate::Head::new(crate::FinalStatus::BAD_REQUEST).chunked();
        let BodyPlan::Stream(token) = conn.respond(&response, &mut out).unwrap() else {
            panic!("expected a streamed error response");
        };
        conn.send_body(token, b"bad", &mut out).unwrap();
        conn.end_body(token, &mut out).unwrap();
        let framing = if chunked {
            "transfer-encoding: chunked\r\n"
        } else {
            ""
        };
        let body = if chunked {
            "3\r\nbad\r\n0\r\n\r\n"
        } else {
            "bad"
        };
        let expected =
            format!("HTTP/1.1 400 Bad Request\r\n{framing}connection: close\r\n\r\n{body}");
        assert_eq!(out, expected.as_bytes());
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }
}

#[test]
fn test_respond_after_failure_is_once_and_closes() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(conn.poll().unwrap_err(), HttpRule::MissingHost);
    let mut out = Vec::new();
    conn.respond(&Response::new(crate::FinalStatus::BAD_REQUEST), &mut out)
        .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    assert!(
        conn.respond(&Response::new(crate::FinalStatus::BAD_REQUEST), &mut out)
            .is_err()
    );
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

#[test]
fn test_state_errors() {
    let mut conn = ServerConn::new();
    let token = BodyToken::issue();
    let mut out = Vec::new();
    assert!(matches!(
        conn.respond(&Response::new(crate::FinalStatus::OK), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(matches!(
        conn.send_body(token, b"x", &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(matches!(
        conn.end_body(token, &mut out),
        Err(UsageError::InvalidState(_))
    ));
    let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(events(&mut conn), vec!["req /", "end"]);
    assert!(crate::FinalStatus::new(99).is_none());
    assert!(crate::FinalStatus::new(100).is_none());
    assert_eq!(
        conn.respond(
            &Response::new(crate::FinalStatus::NO_CONTENT).body(&b"x"[..]),
            &mut out
        ),
        Err(UsageError::BodyNotAllowed)
    );
    assert!(matches!(
        conn.respond(&Response::switching_protocols("x"), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    conn.respond(&Response::new(crate::FinalStatus::NO_CONTENT), &mut out)
        .unwrap();
    assert!(matches!(
        conn.respond(&Response::new(crate::FinalStatus::OK), &mut out),
        Err(UsageError::InvalidState(_))
    ));
}

#[test]
fn test_http10_keep_alive_and_chunked_fallback() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    assert_eq!(events(&mut conn), vec!["req /", "end"]);
    let mut out = Vec::new();
    conn.respond(&Response::text(crate::FinalStatus::OK, "x"), &mut out)
        .unwrap();
    assert!(out.windows(22).any(|w| w == b"connection: keep-alive"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));

    let _taken = conn.feed(b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(events(&mut conn), vec!["req /", "end"]);
    let mut out = Vec::new();
    let BodyPlan::Stream(token) = conn
        .respond(
            &crate::Head::new(crate::FinalStatus::OK).chunked(),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    conn.send_body(token, b"abc", &mut out).unwrap();
    conn.end_body(token, &mut out).unwrap();
    assert!(out.ends_with(b"\r\n\r\nabc"));
    assert!(!out.windows(17).any(|w| w == b"transfer-encoding"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

fn upgrade_request(conn: &mut ServerConn, offer: &str) {
    let msg =
        format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: {offer}\r\n\r\n");
    let _taken = conn.feed(msg.as_bytes());
    assert_eq!(events(conn), vec!["req /", "end"]);
}

#[test]
fn abandoned_input_blocks_handoff_after_the_parser_finished() {
    let mut conn = ServerConn::new();
    upgrade_request(&mut conn, "x");
    conn.abandon_body();
    let mut out = Vec::new();
    assert!(matches!(
        conn.respond(&Response::switching_protocols("x"), &mut out),
        Err(UsageError::InvalidState(
            crate::InvalidState::IncompleteUpgrade
        ))
    ));
    assert!(out.is_empty());
    let _plan = conn
        .respond(&Response::new(crate::FinalStatus::OK), &mut out)
        .unwrap();
    assert_eq!(
        conn.persistence(),
        Persistence::CloseAfter(CloseReason::UnreadBody)
    );
}

#[test]
fn test_rewritten_upgrade_requires_both_fields_and_can_be_retried() {
    let mut conn = ServerConn::new();
    upgrade_request(&mut conn, "x");
    let mut out = Vec::new();
    for name in ["connection", "upgrade"] {
        let response = Response::switching_protocols("x").without_header(name);
        assert!(matches!(
            conn.respond(&response, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(!conn.is_upgraded());
        assert!(out.is_empty());
    }
    let response = Response::new(crate::FinalStatus::NO_CONTENT)
        .header("Date", "old")
        .without_header("date");
    let date = HttpDate::clamped(UnixSecond::new(0));
    let plan = conn
        .prepare_response(&response)
        .unwrap()
        .commit(Some(&date), &mut out);
    assert_eq!(plan, BodyPlan::None);
    assert_eq!(
        out,
        format!("HTTP/1.1 204 No Content\r\ndate: {date}\r\n\r\n").as_bytes()
    );
}

#[test]
fn test_switching_protocols_must_name_an_offered_protocol() {
    let mut conn = ServerConn::new();
    upgrade_request(&mut conn, "websocket/13, foo/2");
    let mut out = Vec::new();
    // `foo` alone would match `foo/2`: a name without a version
    // answers an offer of that name with any version.
    for (refused, error) in [
        ("ftp", UsageError::UpgradeNotOffered),
        ("foo/3", UsageError::UpgradeNotOffered),
        ("websocket/12", UsageError::UpgradeNotOffered),
        ("h2c", UsageError::DeprecatedProtocol),
    ] {
        assert_eq!(
            conn.respond(&Response::switching_protocols(refused), &mut out),
            Err(error),
            "{refused}"
        );
        assert!(out.is_empty());
        assert!(!conn.is_upgraded());
    }
    conn.respond(&Response::switching_protocols("WebSocket"), &mut out)
        .unwrap();
    assert!(conn.is_upgraded());
    assert!(out.windows(18).any(|w| w == b"upgrade: WebSocket"));
}

#[test]
fn test_refused_switch_leaves_a_normal_response_possible() {
    let mut conn = ServerConn::new();
    upgrade_request(&mut conn, "websocket");
    let mut out = Vec::new();
    assert_eq!(
        conn.respond(&Response::switching_protocols("irc"), &mut out),
        Err(UsageError::UpgradeNotOffered)
    );
    conn.respond(&Response::upgrade_required("irc"), &mut out)
        .unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 426 Upgrade Required\r\ncontent-length: 0\r\nconnection: upgrade\r\nupgrade: irc\r\n\r\n"
    );
    assert!(!conn.is_upgraded());
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
}

/// The client goes by the method it sent, whatever was wrong with the rest:
/// a 2xx to its `CONNECT` is a tunnel.
#[test]
fn test_a_refused_connect_is_never_answered_with_a_tunnel() {
    for (rest, error) in [
        (
            "Host: a:1\r\nContent-Length: 2\r\n\r\nzz",
            HttpRule::ConnectBody,
        ),
        ("\r\n", HttpRule::MissingHost),
        ("Host : a:1\r\n\r\n", HttpRule::WhitespaceBeforeColon),
    ] {
        let wire = format!("CONNECT a:1 HTTP/1.1\r\n{rest}");
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        assert_eq!(conn.poll().unwrap_err(), error);
        let mut out = Vec::new();
        let refusal = Response::from_error(&error);
        assert_eq!(conn.prepare_response(&refusal).unwrap().hand_off(), None);
        for status in [crate::FinalStatus::OK, crate::FinalStatus::NO_CONTENT] {
            assert_eq!(
                conn.respond(&Response::new(status), &mut out),
                Err(UsageError::InvalidState(
                    crate::InvalidState::IncompleteUpgrade
                ))
            );
        }
        assert!(out.is_empty() && !conn.is_upgraded());
        conn.respond(&refusal, &mut out).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        assert!(out.windows(17).any(|w| w == b"connection: close"));
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }
}

#[test]
fn test_h2c_only_offer_is_served_as_http11() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAA\r\n\r\n",
    );
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(r)) if !r.is_upgrade()));
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    let mut out = Vec::new();
    assert!(matches!(
        conn.respond(&Response::switching_protocols("websocket"), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    conn.respond(&Response::new(crate::FinalStatus::OK), &mut out)
        .unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
}

#[test]
fn test_unregistered_status_keeps_the_space_before_an_empty_reason() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(events(&mut conn), vec!["req /", "end"]);
    let mut out = Vec::new();
    conn.respond(
        &Response::new(crate::FinalStatus::new(299).unwrap()),
        &mut out,
    )
    .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 299 \r\n"));
}

#[test]
fn test_connect_tunnel() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nTLS");
    assert_eq!(events(&mut conn), vec!["req example.com:443", "end"]);
    let mut out = Vec::new();
    conn.respond(&Response::new(crate::FinalStatus::OK), &mut out)
        .unwrap();
    assert_eq!(out, b"HTTP/1.1 200 OK\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Upgraded)));
    assert_eq!(conn.remaining_input(), b"TLS");
    assert!(conn.request().is_some());
}

#[test]
fn continuation_is_due_only_until_an_invitation_or_content() {
    for invite in [false, true] {
        let mut conn = ServerConn::new();
        let input =
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: a, 100-Continue\r\nContent-Length: 3\r\n\r\n";
        assert_eq!(conn.feed(input), input.len());
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        assert!(conn.continue_due());
        if invite {
            conn.send_continue(&mut Vec::new()).unwrap();
            assert!(!conn.continue_due());
        }
        assert_eq!(conn.feed(b"x"), 1);
        assert!(matches!(conn.poll(), Ok(ServerEvent::Body(b"x"))));
        assert!(!conn.continue_due());
    }
}

/// A prepared response says what its commit does with the connection, and
/// preparing it does nothing.
#[test]
fn a_prepared_response_names_the_handoff_that_its_commit_makes() {
    for (request, response, expected) in [
        (
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
            Response::switching_protocols("x").into_wire(),
            Some(HandOff::Upgrade),
        ),
        (
            "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
            Response::upgrade_required("x").into_wire(),
            None,
        ),
        (
            "CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n",
            Response::new(crate::FinalStatus::NO_CONTENT).into_wire(),
            Some(HandOff::Tunnel),
        ),
        (
            "CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n",
            Response::new(crate::FinalStatus::FORBIDDEN).into_wire(),
            None,
        ),
        (
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            Response::new(crate::FinalStatus::OK).close().into_wire(),
            None,
        ),
    ] {
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(request.as_bytes()), request.len());
        while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
        for _ in 0..2 {
            let prepared = conn.prepare_response(&response).unwrap();
            assert_eq!(prepared.hand_off(), expected, "{request}");
            drop(prepared);
            assert!(!conn.is_upgraded());
        }
        conn.respond(&response, &mut Vec::new()).unwrap();
        assert_eq!(conn.is_upgraded(), expected.is_some());
        assert_eq!(conn.persistence().hand_off(), expected);
    }
}

/// A head that is given up on gets one answer, to the method and the version of its
/// request line if that has arrived, and nothing behind it is read.
#[test]
fn a_head_that_is_given_up_on_is_answered_once() {
    let timeout = Response::text(crate::FinalStatus::REQUEST_TIMEOUT, "late");
    for (begun, body) in [
        ("G", true),
        ("\r\nGET / HTTP/1.1\r\nHost: a\r\n", true),
        ("HEAD / HTTP/1.1\r\nHost: a", false),
        ("\r\n\r\nHEAD / HTTP/1.1\r\n", false),
        // Without its end, a request line names no method.
        ("HEAD / HTTP/1.1", true),
        // It may become the preface of HTTP/2, and has been waited for as such.
        ("PRI * HTTP/2", true),
        // Whole, though nobody has looked at it yet.
        ("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n", false),
    ] {
        // First on the connection, or behind a request that has been answered.
        for before in [
            "",
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nT: 1\r\n\r\n",
        ] {
            for polled in [false, true] {
                let whole = begun.ends_with("\r\n\r\n");
                if whole && polled {
                    continue;
                }
                let mut conn = ServerConn::new();
                conn.set_trailers(crate::h1::Trailers::Report);
                let wire = format!("{before}{begun}");
                assert_eq!(conn.feed(wire.as_bytes()), wire.len());
                if !before.is_empty() {
                    // Up to the trailers, which stay in the input until the next poll.
                    let last = if before.contains("T: 1") { 2 } else { 1 };
                    for _ in 0..last {
                        let _event = conn.poll().unwrap();
                    }
                    let answer = Response::new(crate::FinalStatus::NO_CONTENT);
                    conn.respond(&answer, &mut Vec::new()).unwrap();
                    if polled {
                        assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
                    }
                }
                if polled {
                    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
                }
                assert_eq!(conn.progress(), Progress::Head, "{wire:?}");

                conn.give_up_on_head();
                assert_eq!(conn.progress(), Progress::AwaitingResponse);
                assert!(!conn.persistence().is_keep_alive());
                // What it was waiting for comes too late.
                let _taken = conn.feed(b"\r\n\r\n");
                conn.give_up_on_head();
                let mut out = Vec::new();
                conn.respond(&timeout, &mut out).unwrap();
                assert!(out.starts_with(b"HTTP/1.1 408 Request Timeout\r\n"));
                assert!(out.windows(17).any(|w| w == b"connection: close"));
                assert_eq!(out.ends_with(b"late"), body, "{wire:?}");
                assert!(conn.respond(&timeout, &mut out).is_err());
                assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
            }
        }
    }
}

/// An unmeasured answer is delimited as the version of the request line allows.
#[test]
fn a_head_that_is_given_up_on_keeps_its_version() {
    for (line, chunked) in [
        ("GET / HTTP/1.1\r\n", true),
        ("GET / HTTP/1.0\r\n", false),
        ("GET / HTTP/1.1", false),
    ] {
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(line.as_bytes()), line.len());
        conn.give_up_on_head();
        let mut out = Vec::new();
        let answer = crate::Head::new(crate::FinalStatus::REQUEST_TIMEOUT).chunked();
        assert!(matches!(
            conn.respond(&answer, &mut out),
            Ok(BodyPlan::Stream(_))
        ));
        let written = out.windows(26).any(|w| w == b"transfer-encoding: chunked");
        assert_eq!(written, chunked, "{line:?}");
    }
}

/// Only a head that has begun can be given up on.
#[test]
fn giving_up_on_no_head_does_nothing() {
    for (wire, polls, progress) in [
        ("", 0, Progress::Idle),
        ("\r\n\r", 1, Progress::Idle),
        (
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            2,
            Progress::AwaitingResponse,
        ),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\na",
            2,
            Progress::Body,
        ),
    ] {
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        for _ in 0..polls {
            let _event = conn.poll().unwrap();
        }
        assert_eq!(conn.progress(), progress);
        conn.give_up_on_head();
        assert_eq!(conn.progress(), progress, "{wire:?}");
        assert!(conn.persistence().is_keep_alive());
    }
}
