use super::super::*;

struct ResponseCase {
    name: &'static str,
    request: fn() -> Request,
    input: &'static [u8],
    expect: Result<(u16, BodyFraming, &'static [u8]), HttpRule>,
}

fn get() -> Request {
    Request::get("/").header("host", "a")
}

fn head() -> Request {
    Request::new(straumr_http_core::Method::HEAD, "/").header("host", "a")
}

const RESPONSES: &[ResponseCase] = &[
    ResponseCase {
        name: "Content-Length",
        request: get,
        input: b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
        expect: Ok((
            200,
            BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap()),
            b"abc",
        )),
    },
    ResponseCase {
        name: "response transfer coding is case-insensitive with empty list elements",
        request: get,
        input: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: , Chunked ,\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        expect: Ok((200, BodyFraming::Chunked, b"x")),
    },
    ResponseCase {
        name: "chunked with trailer",
        request: get,
        input:
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX: 1\r\n\r\n",
        expect: Ok((200, BodyFraming::Chunked, b"abc")),
    },
    ResponseCase {
        name: "RFC 9112 6.3 no framing reads until close",
        request: get,
        input: b"HTTP/1.1 200 OK\r\n\r\nuntil close",
        expect: Ok((200, BodyFraming::UntilClose, b"until close")),
    },
    ResponseCase {
        name: "204 ignores Content-Length",
        request: get,
        input: b"HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n",
        expect: Ok((204, BodyFraming::None, b"")),
    },
    ResponseCase {
        name: "304 has no body",
        request: get,
        input: b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n",
        expect: Ok((304, BodyFraming::None, b"")),
    },
    ResponseCase {
        name: "HEAD response has no body",
        request: head,
        input: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        expect: Ok((200, BodyFraming::None, b"")),
    },
    ResponseCase {
        name: "empty reason phrase",
        request: get,
        input: b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
        expect: Ok((200, BodyFraming::None, b"")),
    },
    ResponseCase {
        // Senders MUST send the space, but real servers omit it and
        // it cannot change framing, so the client accepts it from 0.3.
        name: "status line without the space after the code",
        request: get,
        input: b"HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok",
        expect: Ok((
            200,
            BodyFraming::Length(std::num::NonZeroU64::new(2).unwrap()),
            b"ok",
        )),
    },
    ResponseCase {
        name: "status code of two digits and no reason",
        request: get,
        input: b"HTTP/1.1 20\r\nContent-Length: 0\r\n\r\n",
        expect: Err(HttpRule::InvalidStartLine),
    },
    ResponseCase {
        name: "status code glued to the version",
        request: get,
        input: b"HTTP/1.1200 OK\r\nContent-Length: 0\r\n\r\n",
        expect: Err(HttpRule::InvalidStartLine),
    },
    ResponseCase {
        name: "four-digit status",
        request: get,
        input: b"HTTP/1.1 2000 OK\r\n\r\n",
        expect: Err(HttpRule::InvalidStartLine),
    },
    ResponseCase {
        name: "status above 599",
        request: get,
        input: b"HTTP/1.1 600 Odd\r\n\r\n",
        expect: Err(HttpRule::InvalidStatus),
    },
    ResponseCase {
        name: "non-digit status",
        request: get,
        input: b"HTTP/1.1 2x0 OK\r\n\r\n",
        expect: Err(HttpRule::InvalidStatus),
    },
    ResponseCase {
        name: "control character in reason",
        request: get,
        input: b"HTTP/1.1 200 O\x01K\r\n\r\n",
        expect: Err(HttpRule::InvalidStartLine),
    },
    ResponseCase {
        name: "response smuggling: CL and TE",
        request: get,
        input: b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        expect: Err(HttpRule::ConflictingFraming),
    },
    ResponseCase {
        name: "response obs-fold",
        request: get,
        input: b"HTTP/1.1 200 OK\r\nX: 1\r\n\t2\r\n\r\n",
        expect: Err(HttpRule::ObsFold),
    },
    ResponseCase {
        name: "response bare LF",
        request: get,
        input: b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
        expect: Err(HttpRule::BareLf),
    },
    ResponseCase {
        name: "response over the body limit",
        request: get,
        input: b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
        expect: Err(Limits::new().max_body().exceeded()),
    },
];

#[test]
fn test_response_cases() {
    for case in RESPONSES {
        let whole = drive_client(&(case.request)(), &[case.input], Limits::new());
        let bytes: Vec<&[u8]> = case.input.chunks(1).collect();
        let bytewise = drive_client(&(case.request)(), &bytes, Limits::new());
        assert_eq!(whole, bytewise, "{}: split changed the result", case.name);
        match case.expect {
            Ok((status, framing, body)) => {
                let Ev::Status {
                    status: s,
                    framing: f,
                    ..
                } = &whole[0]
                else {
                    panic!("{}: {whole:?}", case.name);
                };
                assert_eq!((*s, *f), (status, framing), "{}", case.name);
                let got: Vec<u8> = whole
                    .iter()
                    .filter_map(|e| match e {
                        Ev::Body(b) => Some(b.clone()),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                assert_eq!(got, body, "{}", case.name);
                assert!(whole.contains(&Ev::End), "{}", case.name);
            }
            Err(e) => assert_eq!(whole.last(), Some(&Ev::Err(e)), "{}: {whole:?}", case.name),
        }
    }
}

/// HTTP/0.9 messages on the client: an HTTP/0.9 server answers a GET
/// with the bare body and no status line. A client must not read that as a
/// response: bytes without a status line are `InvalidStartLine`, and a
/// status line that says `HTTP/0.9` is `UnsupportedVersion`. Whole and fed
/// one byte at a time.
#[test]
fn test_http09_response_to_the_client_is_refused() {
    for (input, expected) in [
        (&b"<html>hi</html>\r\n\r\n"[..], HttpRule::InvalidStartLine),
        (b"HTTP/0.9 200 OK\r\n\r\n", HttpRule::UnsupportedVersion),
    ] {
        let name = String::from_utf8_lossy(input);
        let whole = drive_client(&get(), &[input], Limits::new());
        assert_eq!(whole, [Ev::Err(expected)], "{name}");
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(
            drive_client(&get(), &bytes, Limits::new()),
            whole,
            "{name}: split changed the result"
        );
    }
}

#[test]
fn test_client_half_close_after_complete_request_still_gets_response() {
    // The client shut down its sending side after the request.
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    conn.feed_eof();
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    let mut out = Vec::new();
    conn.respond(
        &Response::text(straumr_http_core::FinalStatus::OK, "still here"),
        &mut out,
    )
    .unwrap();
    assert!(out.ends_with(b"still here"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

#[test]
fn test_two_set_cookie_fields_are_never_joined() {
    let mut conn = ClientConn::new();
    conn.send_request(&get(), &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(
        b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nset-cookie: b=2, c=3\r\nContent-Length: 0\r\n\r\n",
    );
    let ClientEvent::Response(resp) = conn.poll().unwrap() else {
        panic!("expected a response");
    };
    let all: Vec<&[u8]> = resp.header_all("set-cookie").collect();
    assert_eq!(all, [&b"a=1; Path=/"[..], &b"b=2, c=3"[..]]);
    assert_eq!(resp.content_length(), Some(0));
}

#[test]
fn test_unregistered_status_keeps_the_space_before_an_empty_reason() {
    // RFC 9112 section 4, `status-code SP [ reason-phrase ]`.
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    while !matches!(conn.poll(), Ok(ServerEvent::RequestEnd)) {}
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::new(299).unwrap()),
        &mut out,
    )
    .unwrap();
    assert!(
        out.starts_with(b"HTTP/1.1 299 \r\n"),
        "{:?}",
        String::from_utf8_lossy(&out)
    );
}

/// Feeds `input` (then EOF) until the first error and answers it with
/// `Response::from_error`, as every driver does. Returns the error and the
/// bytes written.
fn error_answer(input: &[u8]) -> (HttpRule, Vec<u8>) {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(input);
    conn.feed_eof();
    loop {
        match conn.poll() {
            Ok(ServerEvent::Closed) => panic!("no error for {input:?}"),
            Ok(_) => {}
            Err(e) => {
                let mut out = Vec::new();
                conn.respond(&Response::from_error(&e), &mut out).unwrap();
                return (e, out);
            }
        }
    }
}

/// RFC 9110 section 9.3.2: a response to `HEAD` carries no content, also
/// when the request fails, in its body (regression: such a failure was
/// answered as a `GET`, with the error text as content) or later in its head.
/// Only a request line that was never read has no method
/// to honour.
#[test]
fn test_error_answer_to_head_has_no_content() {
    for (input, error) in [
        (
            &b"HEAD / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"[..],
            HttpRule::InvalidChunkSize,
        ),
        (
            b"HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab",
            HttpRule::UnexpectedEof,
        ),
        (
            b"HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: x\r\n\r\n",
            HttpRule::InvalidContentLength,
        ),
        (b"HEAD / HTTP/1.1\r\n\r\n", HttpRule::MissingHost),
        (
            b"HEAD / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
            HttpRule::ObsFold,
        ),
    ] {
        let (e, out) = error_answer(input);
        assert_eq!(e, error);
        assert!(out.starts_with(b"HTTP/1.1 400 "), "{out:?}");
        assert!(
            out.ends_with(b"\r\n\r\n"),
            "content after the head: {out:?}"
        );
        // A client that sent the HEAD reads the answer and nothing is left.
        let mut client = ClientConn::new();
        client
            .send_request(&Request::head("/").header("host", "a"), &mut Vec::new())
            .unwrap();
        let _feed_result = client.feed(&out);
        assert!(matches!(client.poll(), Ok(ClientEvent::Response(_))));
        assert!(matches!(client.poll(), Ok(ClientEvent::ResponseEnd)));
        assert!(client.remaining_input().is_empty());
    }
    // The same failure on a GET keeps its content.
    let (_, out) =
        error_answer(b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n");
    assert!(out.ends_with(b"invalid chunk size"), "{out:?}");
    // A request line over its budget was never read, so it has no method.
    let mut long = b"HEAD /".to_vec();
    long.resize(Limits::new().max_start_line().0 + 64, b'a');
    let (e, out) = error_answer(&long);
    assert_eq!(e.limit(), Some(LimitKind::StartLine));
    assert!(!out.ends_with(b"\r\n\r\n"), "{out:?}");
}
