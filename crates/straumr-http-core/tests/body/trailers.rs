//! Trailer sections, both directions, and quote-aware list splitting.
//!
//! Incoming trailers are validated with the header rules and their own
//! budgets, never merged into the head and never used for framing; they are
//! reported only when asked for, without the fields that RFC 9110 section
//! 6.5.1 keeps out of trailers. Outgoing trailers are refused when RFC 9110
//! section 6.5.1 keeps the field out of trailers, or when the body is not
//! chunked, and dropped (after validation) when the peer forced a body that
//! cannot carry them.

use straumr_http_core::{
    HttpRule, LimitKind, Limits, Response, UsageError,
    h1::{
        BodyFraming, BodyPlan, ClientConn, ClientEvent, Progress, Request, ServerConn, ServerEvent,
    },
};
use straumr_test_http1::{Ev, Opts, drive_server_opts, split};
use straumr_test_support::http1::TRAILER_FORBIDDEN as FORBIDDEN;

const REPORT: Opts = Opts {
    report_trailers: true,
    report_informational: false,
};

fn chunked_request(trailers: &[u8]) -> Vec<u8> {
    let mut v =
        b"POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n"
            .to_vec();
    v.extend_from_slice(trailers);
    v.extend_from_slice(b"\r\n");
    v
}

fn whole_and_bytewise(input: &[u8], limits: Limits, opts: Opts) -> Vec<Ev> {
    let whole = drive_server_opts(&[input], limits, opts);
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    let bytewise = drive_server_opts(&bytes, limits, opts);
    assert_eq!(whole, bytewise, "split changed the result");
    whole
}

/// With reporting on, the trailer fields arrive as one event just
/// before the end of the request, at every split.
#[test]
fn test_server_trailers_reported_when_on_arrive_before_request_end() {
    let input = chunked_request(b"Digest: sha-256=x\r\nX-Count: 4\r\n");
    let events = whole_and_bytewise(&input, Limits::new(), REPORT);
    let trailers = Ev::Trailers(vec![
        ("Digest".into(), b"sha-256=x".to_vec()),
        ("X-Count".into(), b"4".to_vec()),
    ]);
    let at = events
        .iter()
        .position(|e| *e == trailers)
        .expect("trailers");
    assert_eq!(events[at - 1], Ev::Body(b"Wiki".to_vec()));
    assert_eq!(events[at + 1], Ev::End);
}

/// With reporting off (the default) they are validated and dropped.
#[test]
fn test_server_trailers_reported_when_off_are_absent() {
    let input = chunked_request(b"Digest: sha-256=x\r\n");
    let events = whole_and_bytewise(&input, Limits::new(), Opts::default());
    assert!(!events.iter().any(|e| matches!(e, Ev::Trailers(_))));
    assert!(events.contains(&Ev::End));
}

/// An empty trailer section gives no event even with reporting on.
#[test]
fn test_server_trailers_empty_section_with_report_on_gives_no_event() {
    let input = chunked_request(b"");
    let events = whole_and_bytewise(&input, Limits::new(), REPORT);
    assert!(!events.iter().any(|e| matches!(e, Ev::Trailers(_))));
    assert!(events.contains(&Ev::End));
}

/// A framing field in a trailer is dropped and frames
/// nothing: the pipelined request after it is parsed normally.
#[test]
fn test_server_trailers_framing_fields_do_not_reframe_the_next_request() {
    let mut input = chunked_request(b"Content-Length: 50\r\nTransfer-Encoding: chunked\r\n");
    input.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    let events = whole_and_bytewise(&input, Limits::new(), REPORT);
    let heads: Vec<&Ev> = events
        .iter()
        .filter(|e| matches!(e, Ev::Head { .. }))
        .collect();
    assert_eq!(heads.len(), 2, "{events:?}");
    let Ev::Head {
        target, framing, ..
    } = heads[1]
    else {
        unreachable!()
    };
    assert_eq!(target, "/next");
    assert_eq!(*framing, BodyFraming::None);
}

/// A response written at the trailers event does not close the
/// connection: the whole request has been read by then.
#[test]
fn test_server_trailers_response_at_trailers_event_keeps_alive() {
    let mut conn = ServerConn::new();
    conn.set_trailers(straumr_http_core::h1::Trailers::Report);
    let _feed_result = conn.feed(&chunked_request(b"X: 1\r\n"));
    let mut out = Vec::new();
    loop {
        match conn.poll().unwrap() {
            ServerEvent::Trailers(_) => {
                conn.respond(
                    &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
                    &mut out,
                )
                .unwrap();
            }
            ServerEvent::RequestEnd => break,
            _ => {}
        }
    }
    assert!(!out.windows(17).any(|w| w == b"connection: close"));
    assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
}

/// A switch at the trailers event hands over what follows the trailer
/// section, as one at the end of the request does, and never the section
/// itself: the new protocol would read the client's trailers as its input.
#[test]
fn test_server_switch_at_trailers_event_keeps_them_out_of_the_new_protocol() {
    let input = b"POST / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\nX: 1\r\n\r\nnext";
    for at_trailers in [true, false] {
        let mut conn = ServerConn::new();
        conn.set_trailers(straumr_http_core::h1::Trailers::Report);
        assert_eq!(conn.feed(input), input.len());
        loop {
            let switch = match conn.poll().unwrap() {
                ServerEvent::Trailers(_) => at_trailers,
                ServerEvent::RequestEnd => true,
                _ => false,
            };
            if switch {
                break;
            }
        }
        conn.respond(&Response::switching_protocols("x"), &mut Vec::new())
            .unwrap();
        assert!(matches!(conn.poll().unwrap(), ServerEvent::Upgraded));
        assert_eq!(conn.remaining_input(), b"next", "{at_trailers}");
        assert_eq!(conn.request().unwrap().target(), "/");
    }
}

/// The trailer field count has its own budget.
#[test]
fn test_server_trailers_over_count_budget_are_too_many_headers() {
    let limits = Limits::new()
        .try_with_max_trailer_fields(straumr_http_core::FieldCount(2))
        .unwrap();
    let ok = chunked_request(b"A: 1\r\nB: 2\r\n");
    assert!(whole_and_bytewise(&ok, limits, REPORT).contains(&Ev::End));
    let over = chunked_request(b"A: 1\r\nB: 2\r\nC: 3\r\n");
    let events = whole_and_bytewise(&over, limits, REPORT);
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::TrailerFields)
    );
    // The header count is unaffected by the trailer budget.
    let many_headers =
        b"POST / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\nC: 3\r\nContent-Length: 0\r\n\r\n";
    assert!(whole_and_bytewise(many_headers, limits, REPORT).contains(&Ev::End));
}

/// The trailer section has its own byte budget; at the budget it
/// passes, one byte over it does not.
#[test]
fn test_server_trailers_over_byte_budget_are_headers_too_large() {
    // "X: vvvv\r\n" (9 bytes) plus the blank line: an 11-byte section.
    let limits = Limits::new()
        .try_with_max_trailer_bytes(straumr_http_core::ByteCount(11))
        .unwrap();
    let at = chunked_request(b"X: vvvv\r\n");
    assert!(whole_and_bytewise(&at, limits, REPORT).contains(&Ev::End));
    let over = chunked_request(b"X: vvvvv\r\n");
    let events = whole_and_bytewise(&over, limits, REPORT);
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::TrailerBytes)
    );
}

/// One trailer line over `max_field_line` is refused.
#[test]
fn test_server_trailers_long_field_line_is_field_line_too_long() {
    // 32 bytes leaves room for the head's own lines (the longest is
    // "Transfer-Encoding: chunked\r\n", 28 bytes).
    let limits = Limits::new()
        .try_with_max_field_line(straumr_http_core::ByteCount(32))
        .unwrap();
    // "X: " + 27 bytes + CRLF is 32 bytes.
    let at = chunked_request(b"X: 0123456789abcdefghijklmnopq\r\n");
    assert!(whole_and_bytewise(&at, limits, REPORT).contains(&Ev::End));
    let over = chunked_request(b"X: 0123456789abcdefghijklmnopqr\r\n");
    let events = whole_and_bytewise(&over, limits, REPORT);
    assert_eq!(events.last().and_then(Ev::over), Some(LimitKind::FieldLine));
}

/// Trailer lines follow the header rules.
#[test]
fn test_server_trailers_bad_lines_are_refused_like_headers() {
    for (trailer, err) in [
        (&b" folded\r\n"[..], HttpRule::ObsFold),
        (b"X : 1\r\n", HttpRule::WhitespaceBeforeColon),
        (b"X: a\x00b\r\n", HttpRule::InvalidHeaderValue),
        (b"no-colon\r\n", HttpRule::InvalidHeaderName),
    ] {
        let events = whole_and_bytewise(&chunked_request(trailer), Limits::new(), REPORT);
        assert_eq!(events.last(), Some(&Ev::Err(err)), "{trailer:?}");
    }
}

/// The client reports response trailers the same way.
#[test]
fn test_client_trailers_reported_when_on_and_absent_when_off() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nServer-Timing: db;dur=5\r\n\r\n";
    let request = Request::get("/").header("host", "a");
    for (opts, expect) in [(REPORT, true), (Opts::default(), false)] {
        let whole =
            straumr_test_http1::drive_client_opts(&request, &[response], Limits::new(), opts);
        let bytes: Vec<&[u8]> = response.chunks(1).collect();
        let bytewise = straumr_test_http1::drive_client_opts(&request, &bytes, Limits::new(), opts);
        assert_eq!(whole, bytewise);
        let reported = whole.contains(&Ev::Trailers(vec![(
            "Server-Timing".into(),
            b"db;dur=5".to_vec(),
        )]));
        assert_eq!(reported, expect, "{whole:?}");
        assert!(whole.contains(&Ev::End));
    }
}

/// Trailer fields cannot reframe the next response. A `Content-Length: 50` in the first
/// response's trailers is not applied to anything: the second response is
/// framed by its own head, so the bodies are `z` then `ok`, with trailer
/// reporting on or off and the input split at every byte. The field itself
/// is dropped from the trailer event (RFC 9110 section 6.5.1), so with
/// reporting on there is no event at all.
#[test]
fn test_client_trailers_cannot_reframe_the_next_response() {
    const RESPONSES: [(&[u8], &[u8]); 2] = [
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\nContent-Length: 50\r\n\r\n", b"z"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", b"ok"),
    ];
    let get = Request::get("/").header("host", "a");
    for report in [false, true] {
        for cut in 0..RESPONSES[0].0.len() {
            let mut conn = ClientConn::new();
            conn.set_trailers(if report {
                straumr_http_core::h1::Trailers::Report
            } else {
                straumr_http_core::h1::Trailers::Discard
            });
            for (wire, expected) in RESPONSES {
                conn.send_request(&get, &mut Vec::new()).unwrap();
                let mut pieces = split(wire, &[cut]).into_iter();
                let mut body = Vec::new();
                loop {
                    match conn.poll().unwrap() {
                        ClientEvent::Response(_) => {}
                        ClientEvent::Body(b) => body.extend_from_slice(b),
                        ClientEvent::ResponseEnd => break,
                        ClientEvent::NeedInput => {
                            let piece = pieces.next().expect("the response has ended");
                            assert_eq!(conn.feed(piece), piece.len());
                        }
                        other => panic!("report {report}, cut {cut}: {other:?}"),
                    }
                }
                assert_eq!(body, expected, "report {report}, cut {cut}");
                assert!(conn.is_reusable());
            }
        }
    }
}

fn streaming_server(request: &[u8]) -> (ServerConn, Vec<u8>) {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(request);
    while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    (conn, Vec::new())
}

/// Every forbidden field, in any case, is refused and nothing is
/// written; a valid call afterwards still finishes the body.
#[test]
fn test_server_trailers_forbidden_fields_are_refused_and_write_nothing() {
    for &name in FORBIDDEN {
        for spelled in [name.to_string(), name.to_ascii_uppercase()] {
            let (mut conn, mut out) = streaming_server(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            let BodyPlan::Stream(token) = conn
                .respond(
                    &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
                    &mut out,
                )
                .unwrap()
            else {
                panic!("expected stream")
            };
            conn.send_body(token, b"x", &mut out).unwrap();
            let before = out.len();
            assert_eq!(
                conn.end_body_with_trailers(token, &[("x-ok", b"1"), (&spelled, b"v")], &mut out),
                Err(straumr_http_core::FieldRule::ForbiddenTrailer
                    .at(straumr_http_core::FieldSection::Trailers.field(1))),
                "{spelled}"
            );
            assert_eq!(out.len(), before, "{spelled}: bytes written on refusal");
            conn.end_body_with_trailers(token, &[("x-ok", b"1")], &mut out)
                .unwrap();
            assert!(out.ends_with(b"0\r\nx-ok: 1\r\n\r\n"));
        }
    }
}

/// The engines' own table against the list of the reference parser.
#[test]
fn test_the_forbidden_trailers_are_those_of_the_reference() {
    let mut own: Vec<_> = straumr_http_core::fields::forbidden_trailer_names().collect();
    let mut listed = FORBIDDEN.to_vec();
    own.sort_unstable();
    listed.sort_unstable();
    assert_eq!(own, listed);
}

/// Forbidden request trailers are refused too.
#[test]
fn test_client_trailers_forbidden_fields_are_refused() {
    for &name in FORBIDDEN {
        let mut conn = ClientConn::new();
        let mut out = Vec::new();
        let token = conn
            .send_request(&Request::post("/").header("host", "a").chunked(), &mut out)
            .unwrap()
            .unwrap();
        let before = out.len();
        assert_eq!(
            conn.end_body_with_trailers(token, &[(name, b"v")], &mut out),
            Err(straumr_http_core::FieldRule::ForbiddenTrailer
                .at(straumr_http_core::FieldSection::Trailers.field(0))),
            "{name}"
        );
        assert_eq!(out.len(), before);
    }
}

/// Trailer fields must still be valid fields.
#[test]
fn test_server_trailers_invalid_fields_are_refused() {
    for (name, value, err) in [
        (
            "bad name",
            &b"v"[..],
            straumr_http_core::FieldRule::InvalidHeaderName,
        ),
        (
            "x",
            b"a\r\nInjected: 1",
            straumr_http_core::FieldRule::BareCr,
        ),
        (
            "x",
            b" padded",
            straumr_http_core::FieldRule::InvalidHeaderValue,
        ),
        (
            "x",
            b"nul\x00",
            straumr_http_core::FieldRule::InvalidHeaderValue,
        ),
    ] {
        let (mut conn, mut out) = streaming_server(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        let BodyPlan::Stream(token) = conn
            .respond(
                &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
                &mut out,
            )
            .unwrap()
        else {
            panic!("expected stream")
        };
        assert_eq!(
            conn.end_body_with_trailers(token, &[(name, value)], &mut out),
            Err(err.at(straumr_http_core::FieldSection::Trailers.field(0))),
            "{name:?} {value:?}"
        );
    }
}

/// Trailers on a `content_length` body are refused (on both sides);
/// an empty trailer list is the same as `end_body`.
#[test]
fn test_trailers_on_content_length_body_are_refused() {
    let (mut conn, mut out) = streaming_server(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let BodyPlan::Stream(token) = conn
        .respond(
            &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).content_length(2),
            &mut out,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    conn.send_body(token, b"ok", &mut out).unwrap();
    let before = out.clone();
    assert_eq!(
        conn.end_body_with_trailers(token, &[("x", b"1")], &mut out),
        Err(UsageError::TrailerNotAllowed)
    );
    assert_eq!(conn.progress(), Progress::WritingBody);
    assert_eq!(out, before);
    conn.end_body_with_trailers(token, &[], &mut out).unwrap();
    assert_eq!(conn.progress(), Progress::Idle);

    let mut client = ClientConn::new();
    let mut out = Vec::new();
    let token = client
        .send_request(
            &Request::post("/").header("host", "a").content_length(1),
            &mut out,
        )
        .unwrap()
        .unwrap();
    client.send_body(token, b"z", &mut out).unwrap();
    assert_eq!(
        client.end_body_with_trailers(token, &[("x", b"1")], &mut out),
        Err(UsageError::TrailerNotAllowed)
    );
    client.end_body(token, &mut out).unwrap();
}

/// Trailers are dropped with the body for an HTTP/1.0 client (close
/// delimited), but are still validated, so the same call fails the same way
/// whatever framing the client forced.
#[test]
fn test_server_trailers_dropped_for_http10_but_validated() {
    let (mut conn, mut out) = streaming_server(b"GET / HTTP/1.0\r\n\r\n");
    let plan = conn
        .respond(
            &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
            &mut out,
        )
        .unwrap();
    let BodyPlan::Stream(token) = plan else {
        panic!("expected stream")
    };
    let head_len = out.len();
    conn.send_body(token, b"data", &mut out).unwrap();
    assert_eq!(
        conn.end_body_with_trailers(token, &[("set-cookie", b"a=1")], &mut out),
        Err(straumr_http_core::FieldRule::ForbiddenTrailer
            .at(straumr_http_core::FieldSection::Trailers.field(0)))
    );
    conn.end_body_with_trailers(token, &[("x-sum", b"9")], &mut out)
        .unwrap();
    assert!(!out.windows(5).any(|w| w == b"x-sum"));
    // Nothing chunk-shaped follows the head.
    assert!(!out[head_len..].windows(3).any(|w| w == b"0\r\n"));
}

/// A streamed answer to `HEAD` keeps its framing field but is complete at
/// the head: the plan is `None`, and body or trailer calls are refused like
/// after any finished response, so no driver produces the body.
#[test]
fn test_server_head_streamed_answer_is_complete_at_head() {
    let (mut other, mut buf) = streaming_server(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let BodyPlan::Stream(token) = other
        .respond(
            &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
            &mut buf,
        )
        .unwrap()
    else {
        panic!("expected stream")
    };
    for response in [
        straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
        straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).content_length(4),
    ] {
        let (mut conn, mut out) = streaming_server(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(conn.respond(&response, &mut out), Ok(BodyPlan::None));
        assert!(out.ends_with(b"\r\n\r\n"));
        assert!(
            out.windows(17).any(|w| w == b"transfer-encoding")
                || out.windows(17).any(|w| w == b"content-length: 4")
        );
        assert_eq!(conn.progress(), Progress::Idle);
        let head_len = out.len();
        assert!(matches!(
            conn.send_body(token, b"data", &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(matches!(
            conn.end_body_with_trailers(token, &[("x-sum", b"9")], &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert_eq!(out.len(), head_len);
    }
}

/// Outgoing trailers parse back on the other side, any split.
#[test]
fn test_trailers_written_by_client_parse_on_server() {
    let mut client = ClientConn::new();
    let mut wire = Vec::new();
    let token = client
        .send_request(&Request::put("/f").header("host", "a").chunked(), &mut wire)
        .unwrap()
        .unwrap();
    client.send_body(token, b"part one,", &mut wire).unwrap();
    client.send_body(token, b" part two", &mut wire).unwrap();
    client
        .end_body_with_trailers(
            token,
            &[("content-digest", b"sha-256=:abc:"), ("x-rows", b"2")],
            &mut wire,
        )
        .unwrap();
    for cuts in [vec![], vec![3, 40, 77], (0..wire.len()).collect()] {
        let events = drive_server_opts(&split(&wire, &cuts), Limits::new(), REPORT);
        assert!(events.contains(&Ev::Body(b"part one, part two".to_vec())));
        assert!(events.contains(&Ev::Trailers(vec![
            ("content-digest".into(), b"sha-256=:abc:".to_vec()),
            ("x-rows".into(), b"2".to_vec()),
        ])));
    }
}

/// A list field is split on commas outside quoted strings only, across
/// every line with that name.
#[test]
fn test_header_list_quoted_commas_do_not_split_elements() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(
        b"GET / HTTP/1.1\r\nHost: a\r\nX-L: a=\"1,2\", b\r\nX-L: , c=\"q\\\",x\"\r\nX-L:\r\n\r\n",
    );
    let ServerEvent::Request(req) = conn.poll().unwrap() else {
        panic!()
    };
    let list: Vec<&[u8]> = req.header_list("x-l").collect();
    assert_eq!(list, [&b"a=\"1,2\""[..], b"b", b"c=\"q\\\",x\""]);
    assert_eq!(req.header_list("missing").count(), 0);
}

/// A quoted comma inside a `chunked` parameter keeps it one element,
/// which is still refused (parameters on `chunked` are invalid), so no
/// message the 0.3 splitter accepted is accepted now.
#[test]
fn test_transfer_encoding_quoted_parameter_still_refused() {
    let input = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked;x=\"a,b\"\r\n\r\n";
    assert_eq!(
        straumr_test_http1::server_error(input),
        Some(HttpRule::InvalidTransferEncoding)
    );
    let input = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip;q=\"1,chunked\"\r\n\r\n";
    assert!(straumr_test_http1::server_error(input).is_some());
}

/// RFC 9110 section 6.5.1: every field that may not be sent in trailers is
/// dropped from the trailer event, on the server and the client, so nothing
/// downstream merges or relays it. Other fields are reported; a section
/// without them gives no event.
#[test]
fn test_trailers_drop_each_forbidden_field() {
    for &name in FORBIDDEN {
        for name in [name.to_string(), name.to_ascii_uppercase()] {
            for (kept, line) in [(true, "X-Sum: 1\r\n"), (false, "")] {
                let section = format!("{name}: v\r\n{line}{name}: w\r\n");
                let trailers = kept.then(|| Ev::Trailers(vec![("X-Sum".into(), b"1".to_vec())]));
                let mut expected = vec![Ev::Body(b"Wiki".to_vec())];
                expected.extend(trailers);
                expected.push(Ev::End);

                let input = chunked_request(section.as_bytes());
                let events = drive_server_opts(&[&input], Limits::new(), REPORT);
                assert_eq!(events[1..=expected.len()], expected, "{section}");

                let input = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n{section}\r\n"
                );
                let get = Request::get("/").header("host", "a");
                let events = straumr_test_http1::drive_client_opts(
                    &get,
                    &[input.as_bytes()],
                    Limits::new(),
                    REPORT,
                );
                assert_eq!(events[1..=expected.len()], expected, "{section}");
            }
        }
    }
}

/// Dropping a field does not excuse it from the rules every field has.
#[test]
fn test_dropped_trailers_are_validated() {
    let input = chunked_request(b"Authorization: a\x00b\r\n");
    let events = whole_and_bytewise(&input, Limits::new(), REPORT);
    assert_eq!(events.last(), Some(&Ev::Err(HttpRule::InvalidHeaderValue)));
}

/// Dropped fields leave the others as they were, at any split.
#[test]
fn test_trailers_drop_framing_and_routing_fields() {
    let input = chunked_request(
        b"Content-Length: 50\r\nDigest: sha-256=x\r\ntransfer-encoding: chunked\r\nHOST: evil\r\n",
    );
    let events = whole_and_bytewise(&input, Limits::new(), REPORT);
    assert_eq!(
        events[1..],
        [
            Ev::Body(b"Wiki".to_vec()),
            Ev::Trailers(vec![("Digest".into(), b"sha-256=x".to_vec())]),
            Ev::End,
            Ev::Closed,
        ]
    );
    let input = chunked_request(b"Content-Length: 50\r\nHost: evil\r\n");
    let events = whole_and_bytewise(&input, Limits::new(), REPORT);
    assert_eq!(
        events[1..],
        [Ev::Body(b"Wiki".to_vec()), Ev::End, Ev::Closed]
    );

    let mut conn = ClientConn::new();
    conn.set_trailers(straumr_http_core::h1::Trailers::Report);
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
    let _feed_result = conn.feed(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nHost: x\r\nX-Sum: 1\r\n\r\n",
    );
    let mut names = Vec::new();
    loop {
        match conn.poll().unwrap() {
            ClientEvent::Trailers(t) => names.extend(t.map(|(n, _)| n.to_string())),
            ClientEvent::ResponseEnd => break,
            _ => {}
        }
    }
    assert_eq!(names, ["X-Sum"]);
}

#[test]
fn enabling_trailers_mid_section_reports_all_fields() {
    let mut server = ServerConn::new();
    let request = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    assert_eq!(server.feed(request), request.len());
    assert!(matches!(server.poll(), Ok(ServerEvent::Request(_))));
    let mut client = ClientConn::new();
    client
        .send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    assert_eq!(client.feed(response), response.len());
    assert!(matches!(client.poll(), Ok(ClientEvent::Response(_))));

    for (report, line) in [(false, "A: 1"), (true, "B: 2"), (false, "C: 3")] {
        server.set_trailers(if report {
            straumr_http_core::h1::Trailers::Report
        } else {
            straumr_http_core::h1::Trailers::Discard
        });
        client.set_trailers(if report {
            straumr_http_core::h1::Trailers::Report
        } else {
            straumr_http_core::h1::Trailers::Discard
        });
        let field = format!("{line}\r\n");
        assert_eq!(server.feed(field.as_bytes()), field.len());
        assert_eq!(client.feed(field.as_bytes()), field.len());
        assert!(matches!(server.poll(), Ok(ServerEvent::NeedInput)));
        assert!(matches!(client.poll(), Ok(ClientEvent::NeedInput)));
    }
    server.set_trailers(straumr_http_core::h1::Trailers::Report);
    client.set_trailers(straumr_http_core::h1::Trailers::Report);
    assert_eq!(server.feed(b"\r\n"), 2);
    assert_eq!(client.feed(b"\r\n"), 2);
    let expected = [("A", &b"1"[..]), ("B", b"2"), ("C", b"3")];
    let ServerEvent::Trailers(fields) = server.poll().unwrap() else {
        panic!("missing request trailers");
    };
    assert_eq!(fields.collect::<Vec<_>>(), expected);
    let ClientEvent::Trailers(fields) = client.poll().unwrap() else {
        panic!("missing response trailers");
    };
    assert_eq!(fields.collect::<Vec<_>>(), expected);
    assert!(matches!(server.poll(), Ok(ServerEvent::RequestEnd)));
    assert!(matches!(client.poll(), Ok(ClientEvent::ResponseEnd)));
}

#[test]
fn te_declaration_and_wire_capability_are_independent() {
    for (fields, declared) in [
        ("", false),
        ("TE: trailers\r\n", true),
        ("TE: gzip\r\nTE: deflate, TraiLers \t\r\n", true),
        ("TE: trailers;q=0\r\n", false),
        ("TE: x;p=\"a, trailers, b\"\r\n", false),
        ("TE: x-trailers\r\n", false),
    ] {
        for (version, chunked) in [("1.0", false), ("1.1", true)] {
            let mut conn = ServerConn::new();
            let wire = format!("GET / HTTP/{version}\r\nHost: a\r\n{fields}\r\n");
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let ServerEvent::Request(request) = conn.poll().unwrap() else {
                panic!()
            };
            assert_eq!(request.declares_trailers(), declared);
            let response =
                straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked();
            assert_eq!(
                conn.prepare_response(&response)
                    .unwrap()
                    .can_write_trailers(),
                chunked
            );
        }
    }
}
