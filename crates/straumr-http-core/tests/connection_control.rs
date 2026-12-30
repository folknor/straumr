//! What a driver controls and observes on a live connection, the
//! per-line field budget, and the 0.4 reserved field names.

use straumr_http_core::{
    BodyPlan, ClientConn, ClientEvent, CloseReason, DateCache, HandOff, HttpDate, HttpRule,
    LimitKind, Limits, OutgoingBody, Persistence, Progress, Request, Response, ResponseHeadRef,
    ServerConn, ServerEvent, UsageError,
};
use straumr_test_http1::{Ev, drive_server};

fn at_request_end(conn: &mut ServerConn) {
    while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
}

fn closes(out: &[u8]) -> bool {
    out.windows(17).any(|w| w == b"connection: close")
}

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

/// Responses are counted when complete: full bodies when written,
/// streamed ones at `end_body`, error answers too.
#[test]
fn test_server_requests_served_counts_completed_responses() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(
        b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\nGET /3 HTTP/1.1\r\n\r\n",
    );
    let mut out = Vec::new();
    at_request_end(&mut conn);
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut out,
    )
    .unwrap();
    assert_eq!(conn.requests_served(), 1);
    at_request_end(&mut conn);
    let BodyPlan::Stream(token) = conn
        .respond(
            &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).content_length(1),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    assert_eq!(conn.requests_served(), 1);
    conn.send_body(token, b"x", &mut out).unwrap();
    conn.end_body(token, &mut out).unwrap();
    assert_eq!(conn.requests_served(), 2);
    let err = conn.poll().unwrap_err();
    assert_eq!(err, HttpRule::MissingHost);
    conn.respond(&Response::from_error(&err), &mut out).unwrap();
    assert_eq!(conn.requests_served(), 3);
    // Interim responses are not completed responses.
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    at_request_end(&mut conn);
    conn.send_informational(
        &Response::informational(straumr_http_core::InterimStatus::EARLY_HINTS),
        &mut out,
    )
    .unwrap();
    assert_eq!(conn.requests_served(), 0);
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
            conn.set_report_trailers(true);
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
    let limits = Limits::new().try_with_max_start_line(16).unwrap();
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
        let limits = Limits::new().try_with_max_start_line(start).unwrap();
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

/// The client's progress at every step.
#[test]
fn test_client_progress_follows_each_phase() {
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    assert_eq!(conn.progress(), Progress::Idle);
    let token = conn
        .send_request(&Request::post("/").header("host", "a").chunked(), &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(conn.progress(), Progress::WritingBody);
    conn.end_body(token, &mut out).unwrap();
    assert_eq!(conn.progress(), Progress::AwaitingResponse);
    let _feed_result = conn.feed(b"HTTP/1.1 200 OK\r\n");
    assert!(matches!(conn.poll().unwrap(), ClientEvent::NeedInput));
    assert_eq!(conn.progress(), Progress::Head);
    let _feed_result = conn.feed(b"Content-Length: 2\r\n\r\no");
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Response(_)));
    assert_eq!(conn.progress(), Progress::Body);
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Body(_)));
    let _feed_result = conn.feed(b"k");
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Body(_)));
    assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
    assert_eq!(conn.progress(), Progress::Idle);
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Idle));
    assert_eq!(conn.progress(), Progress::Idle);
    // A response that closes.
    conn.send_request(&Request::get("/").header("host", "a").close(), &mut out)
        .unwrap();
    let _feed_result = conn.feed(b"HTTP/1.1 204 No Content\r\n\r\n");
    while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
    assert_eq!(conn.progress(), Progress::Closed);
    // An upgrade.
    let mut conn = ClientConn::new();
    conn.send_request(
        &Request::get("/").header("host", "a").upgrade("ws"),
        &mut out,
    )
    .unwrap();
    let _feed_result = conn
        .feed(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: ws\r\n\r\n");
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Response(_)));
    assert_eq!(conn.progress(), Progress::Upgraded);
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

/// `commit` adds the date, a caller-set `date`
/// wins, and the cache returns the formatted value.
#[test]
fn test_server_respond_with_date_and_caller_date_wins() {
    let mut cache = DateCache::new();
    let date = *cache.update(1_000_000_000);
    assert_eq!(date, HttpDate::from_unix_seconds(1_000_000_000));
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n");
    at_request_end(&mut conn);
    let mut out = Vec::new();
    conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::NO_CONTENT))
        .map(|prepared| prepared.commit(Some(&date), &mut out))
        .unwrap();
    let line = format!("date: {date}\r\n");
    assert!(String::from_utf8_lossy(&out).contains(&line));
    at_request_end(&mut conn);
    let mut out = Vec::new();
    let own = Response::new(straumr_http_core::FinalStatus::NO_CONTENT)
        .header("date", "Tue, 15 Nov 1994 08:12:31 GMT");
    conn.prepare_response(&own)
        .map(|prepared| prepared.commit(Some(&date), &mut out))
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.matches("date: ").count(), 1, "{text}");
    assert!(text.contains("date: Tue, 15 Nov 1994 08:12:31 GMT"));
}

/// Unknown expectations are reported for any version and
/// never change framing.
#[test]
fn test_has_unknown_expectation_reported_never_frames() {
    for (input, continue_, unknown) in [
        (
            &b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continuex\r\nContent-Length: 1\r\n\r\nz"[..],
            false,
            true,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: foo\r\nContent-Length: 1\r\n\r\nz",
            false,
            true,
        ),
        (
            b"PUT / HTTP/1.0\r\nExpect: foo\r\nContent-Length: 1\r\n\r\nz",
            false,
            true,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue, foo\r\nContent-Length: 1\r\n\r\nz",
            true,
            true,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n\r\nz",
            true,
            false,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect:\r\nContent-Length: 1\r\n\r\nz",
            false,
            false,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nz",
            false,
            false,
        ),
    ] {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input);
        let ServerEvent::Request(req) = conn.poll().unwrap() else {
            panic!()
        };
        assert_eq!(req.expects_continue(), continue_, "{input:?}");
        assert_eq!(req.has_unknown_expectation(), unknown, "{input:?}");
        // The one body byte is framed by Content-Length whatever Expect says.
        let events = drive_server(&[input], Limits::new());
        assert!(events.contains(&Ev::Body(b"z".to_vec())), "{input:?}");
    }
}

/// The offered protocols, `h2c` left out; empty when the
/// request is not an upgrade.
#[test]
fn test_upgrade_protocols_omit_h2c_and_need_an_upgrade() {
    let protocols = |input: &[u8]| -> Vec<Vec<u8>> {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input);
        let ServerEvent::Request(req) = conn.poll().unwrap() else {
            panic!()
        };
        req.upgrade_protocols().map(<[u8]>::to_vec).collect()
    };
    assert_eq!(
        protocols(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c, websocket\r\n\r\n"
        ),
        [b"websocket".to_vec()]
    );
    assert_eq!(
        protocols(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: foo/2\r\nUpgrade: H2C, bar\r\n\r\n"),
        [b"foo/2".to_vec(), b"bar".to_vec()]
    );
    assert!(protocols(b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n").is_empty());
    assert!(
        protocols(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n")
            .is_empty()
    );
    assert!(
        protocols(b"GET / HTTP/1.0\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n")
            .is_empty()
    );
}

/// The 0.4 reserved names, any case: `trailer`, `keep-alive`,
/// `proxy-connection` and `te` on both builders.
#[test]
fn test_reserved_names_0_4_are_refused_in_any_case() {
    for name in ["trailer", "keep-alive", "proxy-connection", "te"] {
        for spelled in [name.to_string(), name.to_ascii_uppercase()] {
            let mut conn = ServerConn::new();
            let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            at_request_end(&mut conn);
            let mut out = Vec::new();
            assert_eq!(
                conn.respond(
                    &Response::new(straumr_http_core::FinalStatus::OK).header(&spelled, "x"),
                    &mut out
                ),
                Err(straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Response.field(0))),
                "response {spelled}"
            );
            let fields = [(spelled.as_str(), &b"x"[..])];
            let head = ResponseHeadRef::new(
                straumr_http_core::FinalStatus::OK,
                &fields,
                OutgoingBody::Empty,
            );
            assert_eq!(
                conn.prepare_response(&head)
                    .map(|prepared| prepared.commit(None, &mut out)),
                Err(straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Response.field(0))),
                "borrowed {spelled}"
            );
            assert!(out.is_empty(), "{spelled}");
            conn.respond(
                &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
                &mut out,
            )
            .unwrap();
            assert!(out.starts_with(b"HTTP/1.1 204 "));

            let request = Request::get("/")
                .header("host", "a")
                .header(&spelled, "trailers");
            let sent = ClientConn::new().send_request(&request, &mut Vec::new());
            assert_eq!(
                sent,
                Err(straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Request.field(1))),
                "request {spelled}"
            );
        }
    }
}

fn with_field_line(len: usize) -> Vec<u8> {
    // "X: " + value + CRLF is `len` bytes.
    let mut v = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
    v.extend(std::iter::repeat_n(b'v', len - 5));
    v.extend_from_slice(b"\r\n\r\n");
    v
}

/// A field line of exactly `max_field_line` passes, one byte more is
/// `FieldLineTooLong` (431), whole and byte by byte, with the default 8 KiB
/// budget and a small one.
#[test]
fn test_field_line_at_budget_passes_one_more_is_field_line_too_long() {
    for limits in [
        Limits::new(),
        Limits::new().try_with_max_field_line(64).unwrap(),
    ] {
        let n = limits.max_field_line();
        for (input, ok) in [(with_field_line(n), true), (with_field_line(n + 1), false)] {
            let whole = drive_server(&[&input], limits);
            let bytes: Vec<&[u8]> = input.chunks(1).collect();
            assert_eq!(whole, drive_server(&bytes, limits));
            if ok {
                assert!(whole.contains(&Ev::End), "{n}");
            } else {
                assert_eq!(
                    whole.last().and_then(Ev::over),
                    Some(LimitKind::FieldLine),
                    "{n}"
                );
            }
        }
    }
}

/// The line is refused as soon as it is too long, before its end
/// arrives.
#[test]
fn test_field_line_refused_before_the_line_completes() {
    let limits = Limits::new().try_with_max_field_line(64).unwrap();
    let mut conn = ServerConn::with_limits(limits);
    let mut partial = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
    partial.extend(std::iter::repeat_n(b'v', 100));
    let _feed_result = conn.feed(&partial);
    assert_eq!(conn.poll().unwrap_err().limit(), Some(LimitKind::FieldLine));
}

/// The section budget still decides when it is the smaller one.
#[test]
fn test_field_line_section_budget_smaller_is_headers_too_large() {
    let limits = Limits::new()
        .try_with_max_header_bytes(40)
        .unwrap()
        .try_with_max_field_line(1024)
        .unwrap();
    let events = drive_server(&[&with_field_line(60)], limits);
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::HeaderBytes)
    );
}

/// RFC 9110 section 15.3.6: a server generates no content in a 205. It is
/// framed like any other response, so its head has to say that it is empty,
/// and one for `HEAD` says what `GET` would be told.
#[test]
fn a_205_is_declared_empty_or_refused() {
    const RESET: straumr_http_core::FinalStatus = straumr_http_core::FinalStatus::RESET_CONTENT;
    for request in [
        "POST / HTTP/1.1\r\nHost: a\r\n\r\n",
        "POST / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
        "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n",
    ] {
        let head = request.starts_with("HEAD");
        for (body, streams) in [
            (OutgoingBody::Empty, Some(false)),
            (OutgoingBody::Full(0), Some(false)),
            // Still a stream: a driver checks that its source is empty too.
            (OutgoingBody::Length(0), Some(!head)),
            (OutgoingBody::Full(1), None),
            (OutgoingBody::Length(1), None),
            (OutgoingBody::Chunked, None),
        ] {
            let mut conn = ServerConn::new();
            assert_eq!(conn.feed(request.as_bytes()), request.len());
            at_request_end(&mut conn);
            let mut out = Vec::new();
            let plan = conn
                .prepare_response(&ResponseHeadRef::new(RESET, &[], body))
                .map(|prepared| prepared.commit(None, &mut out));
            let Some(streams) = streams else {
                assert_eq!(plan, Err(UsageError::BodyNotAllowed), "{request} {body:?}");
                assert!(out.is_empty());
                // The connection can still answer.
                conn.respond(&Response::new(RESET), &mut out).unwrap();
                continue;
            };
            if let BodyPlan::Stream(token) = plan.unwrap() {
                assert!(streams, "{request} {body:?}");
                assert_eq!(
                    conn.send_body(token, b"x", &mut out),
                    Err(UsageError::BodyOverrun {
                        remaining: 0,
                        attempted: 1
                    })
                );
                conn.end_body(token, &mut out).unwrap();
            } else {
                assert!(!streams, "{request} {body:?}");
            }
            let out = String::from_utf8(out).unwrap();
            assert!(
                out.starts_with("HTTP/1.1 205 Reset Content\r\ncontent-length: 0\r\n"),
                "{out}"
            );
            assert!(out.ends_with("\r\n\r\n"), "{out}");
            assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
        }
    }
}

/// A 205 with content is the peer's mistake. Its framing still holds, or what
/// it sent would be read as the next response.
#[test]
fn a_205_with_content_is_read_as_it_is_framed() {
    for reset in [
        "HTTP/1.1 205 Reset Content\r\nContent-Length: 3\r\n\r\nabc",
        "HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    ] {
        let mut conn = ClientConn::new();
        for (wire, status, expected) in [
            (reset, 205, &b"abc"[..]),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 200, b"ok"),
        ] {
            conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
                .unwrap();
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let mut body = Vec::new();
            loop {
                match conn.poll().unwrap() {
                    ClientEvent::Response(head) => assert_eq!(head.status(), status),
                    ClientEvent::Body(data) => body.extend_from_slice(data),
                    ClientEvent::ResponseEnd => break,
                    other => panic!("{other:?}"),
                }
            }
            assert_eq!(body, expected);
            assert!(conn.is_reusable());
        }
    }
}

#[test]
fn both_engines_agree_on_handoff_and_leave_the_new_protocol_untouched() {
    for (request, response, expected) in [
        (
            Request::get("/").upgrade("chat"),
            Response::switching_protocols("chat").into_wire(),
            HandOff::Upgrade,
        ),
        (
            Request::new(straumr_http_core::Method::CONNECT, "a:443"),
            Response::new(straumr_http_core::FinalStatus::NO_CONTENT).into_wire(),
            HandOff::Tunnel,
        ),
        (
            Request::new(straumr_http_core::Method::CONNECT, "a:443"),
            Response::new(straumr_http_core::FinalStatus::RESET_CONTENT).into_wire(),
            HandOff::Tunnel,
        ),
        (
            Request::new(straumr_http_core::Method::CONNECT, "a:443"),
            Response::new(straumr_http_core::FinalStatus::new(299).unwrap()).into_wire(),
            HandOff::Tunnel,
        ),
    ] {
        let mut client = ClientConn::new();
        let mut server = ServerConn::new();
        let mut wire = Vec::new();
        client
            .send_request(&request.header("host", "a:443"), &mut wire)
            .unwrap();
        assert_eq!(server.feed(&wire), wire.len());
        at_request_end(&mut server);
        server.set_keep_alive(false);
        wire.clear();
        server.respond(&response, &mut wire).unwrap();
        assert!(!closes(&wire));
        assert_eq!(server.persistence(), Persistence::HandOff(expected));
        assert!(matches!(server.poll(), Ok(ServerEvent::Upgraded)));
        wire.extend_from_slice(b"next");
        assert_eq!(client.feed(&wire), wire.len());
        let ClientEvent::Response(head) = client.poll().unwrap() else {
            panic!()
        };
        assert_eq!(head.persistence(), server.persistence());
        assert!(!client.is_reusable());
        assert!(matches!(client.poll(), Ok(ClientEvent::Upgraded)));
        assert_eq!(client.remaining_input(), b"next");
    }
}

#[test]
fn trace_never_sends_content_or_credentials() {
    let trace = || Request::new(straumr_http_core::Method::TRACE, "/").header("host", "a");
    let mut client = ClientConn::new();
    let mut out = Vec::new();
    for request in [
        trace().body(&b"x"[..]),
        trace().content_length(1),
        trace().chunked(),
    ] {
        assert_eq!(
            client.send_request(&request, &mut out),
            Err(UsageError::BodyNotAllowed)
        );
    }
    for name in [
        "Authorization",
        "Proxy-Authorization",
        "cOoKiE",
        "X-Api-Key",
    ] {
        assert_eq!(
            client.send_request(&trace().header(name, "value"), &mut out),
            Err(straumr_http_core::FieldRule::TraceCredential
                .at(straumr_http_core::FieldSection::Request.field(1)))
        );
    }
    assert!(out.is_empty());
    let plain = trace().header("x-id", "1");
    assert_eq!(client.send_request(&plain, &mut out), Ok(None));
    assert_eq!(out, b"TRACE / HTTP/1.1\r\nhost: a\r\nx-id: 1\r\n\r\n");
}

#[test]
fn http10_head_needs_no_close_to_delimit_an_unknown_length() {
    let mut conn = ServerConn::new();
    let wire = b"HEAD / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /next HTTP/1.0\r\n\r\n";
    assert_eq!(conn.feed(wire), wire.len());
    at_request_end(&mut conn);
    let mut out = Vec::new();
    let response = straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked();
    assert_eq!(conn.respond(&response, &mut out), Ok(BodyPlan::None));
    assert_eq!(out, b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\n\r\n");
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(h)) if h.path() == "/next"));
}
