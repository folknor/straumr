use super::super::*;

/// `set_keep_alive(false)` before responding writes
/// `connection: close` and ends the connection after the response, with a
/// pipelined request left unparsed.
#[test]
fn test_server_set_keep_alive_false_before_respond_closes_after_it() {
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n");
    at_request_end(&mut conn);
    assert!(conn.persistence().is_keep_alive());
    conn.set_keep_alive(false);
    assert_eq!(
        conn.persistence(),
        Persistence::CloseAfter(CloseReason::Disabled)
    );
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut out,
    )
    .unwrap();
    assert!(closes(&out));
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Closed));
}

/// Called while a streamed response is already being written, the
/// connection still ends after that response (its head said keep-alive).
#[test]
fn test_server_set_keep_alive_false_mid_stream_ends_after_the_response() {
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    at_request_end(&mut conn);
    let mut out = Vec::new();
    let BodyPlan::Stream(token) = conn
        .respond(
            &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    assert!(!closes(&out));
    conn.set_keep_alive(false);
    conn.send_body(token, b"x", &mut out).unwrap();
    conn.end_body(token, &mut out).unwrap();
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Closed));
}

/// `set_keep_alive(false)` before any request applies to the first one;
/// `true` cannot override a close the client asked for.
#[test]
fn test_server_set_keep_alive_applies_early_and_cannot_force_open() {
    let mut conn = ServerConn::new();
    conn.set_keep_alive(false);
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    at_request_end(&mut conn);
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut out,
    )
    .unwrap();
    assert!(closes(&out));

    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    at_request_end(&mut conn);
    conn.set_keep_alive(true);
    assert_eq!(
        conn.persistence(),
        Persistence::CloseAfter(CloseReason::Connection)
    );
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut out,
    )
    .unwrap();
    assert!(closes(&out));
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Closed));
}

/// Whatever else ends the connection: a driver has to know that its end is what the
/// client waits for. A head alone needs no such end.
#[test]
fn test_server_says_that_the_end_of_the_connection_ends_the_body() {
    let unmeasured = straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked();
    let until_close = Persistence::CloseAfter(CloseReason::UntilClose);
    for asked in ["", "Connection: close\r\n", "Connection: keep-alive\r\n"] {
        for (method, version, ends) in [
            ("GET", "1.0", true),
            ("HEAD", "1.0", false),
            ("GET", "1.1", false),
        ] {
            let mut conn = ServerConn::new();
            let head = format!("{method} / HTTP/{version}\r\nHost: a\r\n{asked}\r\n");
            assert_eq!(conn.feed(head.as_bytes()), head.len());
            at_request_end(&mut conn);
            let mut out = Vec::new();
            let mut prepared = conn.prepare_response(&unmeasured).unwrap();
            prepared.close();
            let plan = prepared.commit(None, &mut out);
            assert!(closes(&out));
            if let BodyPlan::Stream(token) = plan {
                conn.send_body(token, b"x", &mut out).unwrap();
                conn.end_body(token, &mut out).unwrap();
            }
            conn.set_keep_alive(false);
            assert!(!conn.persistence().is_keep_alive());
            assert_eq!(conn.persistence() == until_close, ends, "{head}");
        }
    }
}

/// The server's progress at every step of an exchange.
#[test]
fn test_server_progress_follows_each_phase() {
    let mut conn = ServerConn::new();
    let mut out = Vec::new();
    assert_eq!(conn.progress(), Progress::Idle);
    let _feed_result = conn.feed(b"POST / HTTP/1.1\r\n");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
    assert_eq!(conn.progress(), Progress::Head);
    let _feed_result = conn.feed(b"Host: a\r\nContent-Length: 4\r\n\r\nab");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    assert_eq!(conn.progress(), Progress::Body);
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Body(_)));
    assert_eq!(conn.progress(), Progress::Body);
    let _feed_result = conn.feed(b"cd");
    at_request_end(&mut conn);
    assert_eq!(conn.progress(), Progress::AwaitingResponse);
    assert!(matches!(
        conn.poll().unwrap(),
        ServerEvent::AwaitingResponse
    ));
    let BodyPlan::Stream(token) = conn
        .respond(
            &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    assert_eq!(conn.progress(), Progress::WritingBody);
    conn.end_body(token, &mut out).unwrap();
    assert_eq!(conn.progress(), Progress::Idle);
    // Idle keep-alive time is not a request.
    assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
    assert_eq!(conn.progress(), Progress::Idle);
    // An early answer with unread body bytes ends the connection.
    let _feed_result = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::CONTENT_TOO_LARGE),
        &mut out,
    )
    .unwrap();
    assert_eq!(conn.progress(), Progress::Closed);
    // After a parse error one answer is still expected, then it is over.
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
    assert!(conn.poll().is_err());
    assert_eq!(conn.progress(), Progress::AwaitingResponse);
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::BAD_REQUEST),
        &mut out,
    )
    .unwrap();
    assert_eq!(conn.progress(), Progress::Closed);
    // An upgrade.
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: ws\r\n\r\n");
    at_request_end(&mut conn);
    conn.respond(&Response::switching_protocols("ws"), &mut out)
        .unwrap();
    assert_eq!(conn.progress(), Progress::Upgraded);
}

/// A request with no body answered at `ServerEvent::Request`, before
/// `RequestEnd` is polled, leaves a keep-alive connection `Idle`, not
/// `Closed` (regression: a driver that closes on `Closed` dropped a
/// healthy connection). A `close` answer still reports `Closed`.
#[test]
fn test_server_progress_answered_at_request_event_stays_idle() {
    let mut out = Vec::new();
    for (request, response, expected) in [
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
            Progress::Idle,
        ),
        (
            &b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"[..],
            Response::new(straumr_http_core::FinalStatus::OK),
            Progress::Idle,
        ),
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            Response::new(straumr_http_core::FinalStatus::NO_CONTENT).close(),
            Progress::Closed,
        ),
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"[..],
            Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
            Progress::Closed,
        ),
    ] {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(request);
        assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
        conn.respond(&response, &mut out).unwrap();
        assert_eq!(
            conn.progress(),
            expected,
            "{}",
            String::from_utf8_lossy(request)
        );
        assert!(matches!(conn.poll().unwrap(), ServerEvent::RequestEnd));
        assert_eq!(conn.progress(), expected);
        if expected == Progress::Idle {
            assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
            let _feed_result = conn.feed(b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n");
            assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
        }
    }
}

/// Empty lines leave a connection `Idle`, and closing there is clean,
/// but they use up the budget of the start line. The first byte of a request
/// makes it `Head`, also when it is buffered behind the one just answered.
#[test]
fn test_server_progress_empty_lines_are_idle_and_counted() {
    let sent = Response::new(straumr_http_core::FinalStatus::NO_CONTENT);
    let one = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let chunked =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nT: 1\r\n\r\n";
    for (after, expected) in [
        ("", Progress::Idle),
        ("\r", Progress::Idle),
        ("\r\n\r\n\r", Progress::Idle),
        ("G", Progress::Head),
        ("\r\nG", Progress::Head),
        ("\rG", Progress::Head),
        ("\n", Progress::Head),
        (one, Progress::Head),
    ] {
        // How far the request is polled before it is answered.
        for (request, polls) in [(one, 1), (one, 2), (chunked, 2), (chunked, 3)] {
            let mut conn = ServerConn::new();
            conn.set_trailers(straumr_http_core::h1::Trailers::Report);
            let wire = format!("{request}{after}");
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            for _ in 0..polls {
                let _event = conn.poll().unwrap();
            }
            conn.respond(&sent, &mut Vec::new()).unwrap();
            assert_eq!(conn.progress(), expected, "{after:?} at {polls}");
            if polls == 1 || (request == chunked && polls == 2) {
                assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
                assert_eq!(conn.progress(), expected, "{after:?}");
            }
            if expected == Progress::Idle {
                assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
                assert_eq!(conn.progress(), Progress::Idle, "{after:?}");
                conn.feed_eof();
                assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
            }
        }
    }
    // One byte at a time, up to the budget, which the last line exhausts.
    let limits = Limits::new()
        .try_with_max_start_line(straumr_http_core::ByteCount(16))
        .unwrap();
    let mut conn = ServerConn::with_limits(limits);
    for i in 0..15 {
        assert_eq!(conn.feed(&b"\r\n"[i % 2..=i % 2]), 1);
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
        assert_eq!(conn.progress(), Progress::Idle);
    }
    assert_eq!(conn.feed(b"\n"), 1);
    conn.feed_eof();
    assert_eq!(conn.poll().unwrap_err().limit(), Some(LimitKind::StartLine));
    // A complete request line is a request, whatever follows it.
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"\r\nGET / HTTP/1.1\r\n\r");
    assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    assert_eq!(conn.progress(), Progress::Head);
    conn.feed_eof();
    assert_eq!(conn.poll().unwrap_err(), HttpRule::UnexpectedEof);
}

/// The answer to a refused head is one to `HEAD` once its request line has
/// been read, wherever that line was in the input.
#[test]
fn test_error_answers_know_head_behind_empty_lines() {
    for (start, rest, error, head) in [
        (99, "X : y\r\n\r\n", HttpRule::WhitespaceBeforeColon, true),
        (99, "\r\n", HttpRule::MissingHost, true),
        (99, "\r", HttpRule::UnexpectedEof, true),
        (19, "", HttpRule::UnexpectedEof, true),
        (18, "", straumr_test_http1::over_start_line(18), false),
    ] {
        let limits = Limits::new()
            .try_with_max_start_line(straumr_http_core::ByteCount(start))
            .unwrap();
        let wire = format!("\r\nHEAD / HTTP/1.1\r\n{rest}");
        for step in [1, wire.len()] {
            let mut conn = ServerConn::with_limits(limits);
            let mut pieces = wire.as_bytes().chunks(step);
            let got = loop {
                match conn.poll() {
                    Ok(ServerEvent::NeedInput) => match pieces.next() {
                        Some(piece) => assert_eq!(conn.feed(piece), piece.len()),
                        None => conn.feed_eof(),
                    },
                    Ok(event) => panic!("{event:?}"),
                    Err(error) => break error,
                }
            };
            assert_eq!(got, error);
            let mut out = Vec::new();
            conn.respond(
                &Response::text(straumr_http_core::FinalStatus::BAD_REQUEST, "why"),
                &mut out,
            )
            .unwrap();
            assert_eq!(!out.ends_with(b"why"), head, "{wire:?}");
        }
    }
}

/// `is_reusable` on the client: false while a request is outstanding, with
/// unsolicited bytes buffered, and after EOF.
#[test]
fn test_client_is_reusable_rules() {
    let mut conn = ClientConn::new();
    assert!(conn.is_reusable());
    let _feed_result = conn.feed(b"x");
    assert!(!conn.is_reusable());
    let mut conn = ClientConn::new();
    conn.feed_eof();
    assert!(!conn.is_reusable());
    let mut conn = ClientConn::new();
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
    let _feed_result = conn.feed(b"HTTP/1.0 200 OK\r\n\r\nbody");
    while !matches!(conn.poll().unwrap(), ClientEvent::NeedInput) {}
    conn.feed_eof();
    while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
    assert!(
        !conn.is_reusable(),
        "a read-until-close response is never reusable"
    );
}
