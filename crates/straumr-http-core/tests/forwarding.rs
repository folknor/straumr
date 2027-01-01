//! Proxy-side helpers, hop-by-hop removal and `Request::forward_from`, and two
//! rules of a connection: HTTP/2 preface detection and the refusal of
//! obsolete line folds.

use straumr_http_core::{
    HttpRule, InvalidState, Limits, Method, Response, UsageError,
    h1::{BodyFraming, ClientConn, ClientEvent, Request, ServerConn, ServerEvent},
};
use straumr_test_http1::{Ev, drive_client, drive_server};

/// Neither side reads a folded field line, whole or split anywhere. What a
/// fold would hide or reveal is never looked at, as the line in front of it
/// is where the head is refused.
#[test]
fn test_folds_are_refused_on_both_sides_at_every_split() {
    let get = Request::get("/").header("host", "a");
    for (fields, error) in [
        (
            "X-Long: one,\r\n two,\r\n\tthree\r\nContent-Length: 0",
            HttpRule::ObsFold,
        ),
        (" X: a", HttpRule::ObsFold),
        ("Content-Length:\r\n 6", HttpRule::ObsFold),
        (
            "X: a\r\n Content-Length: 1\r\nContent-Length: 3",
            HttpRule::ObsFold,
        ),
        ("Transfer-Encoding: x,\r\n chunked", HttpRule::ObsFold),
        (
            "Transfer-Encoding:\r\n chunked\r\nContent-Length:\r\n 3",
            HttpRule::ObsFold,
        ),
        ("X: a\n b: c", HttpRule::BareLf),
        ("X: a\rb", HttpRule::BareCr),
        ("X : a", HttpRule::WhitespaceBeforeColon),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{fields}\r\n\r\n");
        let interim = format!("HTTP/1.1 103 E\r\n{fields}\r\n\r\nHTTP/1.1 204 N\r\n\r\n");
        for wire in [response.as_bytes(), interim.as_bytes()] {
            for pieces in every_split(wire) {
                let events = drive_client(&get, &pieces, Limits::new());
                assert_eq!(events, [Ev::Err(error)], "{fields:?}");
            }
        }
        let request = format!("GET / HTTP/1.1\r\nHost: a\r\n{fields}\r\n\r\n");
        for pieces in every_split(request.as_bytes()) {
            let events = drive_server(&pieces, Limits::new());
            assert_eq!(events, [Ev::Err(error)], "{fields:?}");
        }
    }
}

/// The input in two pieces, cut anywhere, and one byte at a time.
fn every_split(wire: &[u8]) -> impl Iterator<Item = Vec<&[u8]>> {
    let cuts = (0..wire.len()).map(|cut| vec![&wire[..cut], &wire[cut..]]);
    cuts.chain([wire.chunks(1).collect()])
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The HTTP/2 preface at the start of a connection is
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
            Some(&Ev::Err(HttpRule::Http2Preface)),
            "cut {cut}"
        );
    }
    assert_eq!(
        straumr_http_core::RefusalStatus::for_request(HttpRule::Http2Preface),
        505
    );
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
    assert_eq!(events.last(), Some(&Ev::Err(HttpRule::UnsupportedVersion)));
    // A connection that ends inside a preface prefix is a normal EOF case.
    let events = drive_server(&[&PREFACE[..5]], Limits::new());
    assert_eq!(events.last(), Some(&Ev::Err(HttpRule::UnexpectedEof)));
    // Empty input still closes cleanly.
    assert_eq!(drive_server(&[], Limits::new()).last(), Some(&Ev::Closed));
}

fn received(input: &[u8]) -> (ServerConn, Request) {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(input);
    let request = match conn.poll() {
        Ok(ServerEvent::Request(head)) => Request::forward_from(&head),
        other => panic!("expected a request, got {other:?}"),
    };
    (conn, request)
}

/// `forward_from` drops exactly the hop-by-hop fields (the fixed set
/// and the names listed in `Connection`), keeps the rest in order, and keeps
/// the framing mode.
#[test]
fn test_forward_from_drops_exactly_the_hop_by_hop_fields() {
    let input = b"PUT /f HTTP/1.1\r\nHost: up\r\nConnection: keep-alive, X-Hop\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nTE: trailers\r\nTrailer: Digest\r\nX-Hop: 1\r\nAccept: */*\r\nX-End: 2\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (_, req) = received(input);
    let mut out = Vec::new();
    ClientConn::new().send_request(&req, &mut out).unwrap();
    assert_eq!(
        out,
        b"PUT /f HTTP/1.1\r\nhost: up\r\nAccept: */*\r\nX-End: 2\r\ntransfer-encoding: chunked\r\n\r\n"
    );
}

/// The body mode follows the head: a length stays that length, no body
/// stays no body; the upstream sees the same framing.
#[test]
fn test_forward_from_round_trips_through_client_and_server() {
    for (input, framing, body) in [
        (
            &b"POST /a?b=1 HTTP/1.1\r\nHost: up\r\nContent-Length: 3\r\n\r\nxyz"[..],
            BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap()),
            &b"xyz"[..],
        ),
        (
            &b"POST /c HTTP/1.1\r\nHost: up\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n"[..],
            BodyFraming::Chunked,
            &b"xyz"[..],
        ),
        (&b"GET /d HTTP/1.1\r\nHost: up\r\nCookie: a=1\r\n\r\n"[..], BodyFraming::None, &b""[..]),
        (
            &b"GET http://up/e HTTP/1.1\r\nHost: up\r\n\r\n"[..],
            BodyFraming::None,
            &b""[..],
        ),
    ] {
        let (_, req) = received(input);
        let mut upstream = ClientConn::new();
        let mut wire = Vec::new();
        let token = upstream.send_request(&req, &mut wire).unwrap();
        assert_eq!(token.is_some(), framing != BodyFraming::None);
        if let Some(token) = token {
            upstream.send_body(token, body, &mut wire).unwrap();
            upstream.end_body(token, &mut wire).unwrap();
        }
        let events = drive_server(&[&wire], Limits::new());
        let original = drive_server(&[input], Limits::new());
        let (Some(Ev::Head { target: t1, headers: h1, framing: f1, .. }), Some(Ev::Head { target: t2, headers: h2, framing: f2, .. })) =
            (events.first(), original.first())
        else {
            panic!("{events:?} {original:?}");
        };
        assert_eq!(t1, t2);
        assert_eq!(f1, f2);
        assert_eq!(*f1, framing);
        let end_to_end = |h: &[(String, Vec<u8>)]| -> Vec<(String, Vec<u8>)> {
            h.iter()
                .filter(|(n, _)| {
                    !n.eq_ignore_ascii_case("content-length")
                        && !n.eq_ignore_ascii_case("transfer-encoding")
                })
                .map(|(n, v)| (n.to_ascii_lowercase(), v.clone()))
                .collect()
        };
        assert_eq!(end_to_end(h1), end_to_end(h2));
        let got: Vec<u8> = events
            .iter()
            .filter_map(|e| if let Ev::Body(b) = e { Some(b.clone()) } else { None })
            .flatten()
            .collect();
        assert_eq!(got, body);
    }
}

/// An upgrade request is hop-by-hop as a whole: `forward_from` refuses it
/// (a proxy tunnels it instead); a missing `Host` surfaces at send.
#[test]
fn test_forward_from_refuses_upgrades_and_reports_builder_errors() {
    let (_, req) = received(
        b"GET /ws HTTP/1.1\r\nHost: up\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
    assert!(matches!(
        ClientConn::new().send_request(&req, &mut Vec::new()),
        Err(UsageError::InvalidState(_))
    ));
    let (_, req) = received(b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(
        ClientConn::new().send_request(&req, &mut Vec::new()),
        Err(UsageError::MissingHost)
    );
    let (_, req) = received(b"GET / HTTP/1.0\r\n\r\n");
    assert!(
        ClientConn::new()
            .send_request(&req.header("host", "up"), &mut Vec::new())
            .is_ok()
    );
}

/// `hop_by_hop` reads the options across every `Connection` line.
#[test]
fn test_hop_by_hop_uses_every_connection_line() {
    let mut conn = ServerConn::new();
    let _feed_result =
        conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: a\r\nconnection: B, \"c\"\r\n\r\n");
    let ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!()
    };
    let hop = head.hop_by_hop();
    assert!(hop.contains("A"));
    assert!(hop.contains("b"));
    assert!(!hop.contains("d"));
    assert_eq!(head.connection_options().count(), 3);
}

/// RFC 9112 section 3.2.2: a proxy generates `Host` from an absolute-form
/// target and never forwards the received one, so the next hop sees the
/// authority `host()` returned (regression: the client's `Host` was
/// copied, naming another virtual host than the one checked).
#[test]
fn test_forward_from_absolute_target_writes_host_from_the_authority() {
    let (conn, req) =
        received(b"GET http://public.test/admin HTTP/1.1\r\nHost: internal.test\r\n\r\n");
    assert_eq!(conn.request().and_then(|r| r.host()), Some("public.test"));
    let mut out = Vec::new();
    ClientConn::new().send_request(&req, &mut out).unwrap();
    assert_eq!(
        out,
        b"GET http://public.test/admin HTTP/1.1\r\nhost: public.test\r\n\r\n"
    );
    // HTTP/1.0 in absolute form needs no Host; the forwarded request gets
    // one from the authority (it could not be sent before).
    let (_, req) = received(b"GET http://a.test:8080/x HTTP/1.0\r\n\r\n");
    let mut out = Vec::new();
    ClientConn::new().send_request(&req, &mut out).unwrap();
    assert!(out.starts_with(b"GET http://a.test:8080/x HTTP/1.1\r\nhost: a.test:8080\r\n"));
    // Origin form: the Host value, once, whatever Connection lists.
    let (_, req) = received(b"GET /x HTTP/1.1\r\nHost: app\r\nConnection: host\r\n\r\n");
    let mut out = Vec::new();
    ClientConn::new().send_request(&req, &mut out).unwrap();
    assert_eq!(out, b"GET /x HTTP/1.1\r\nhost: app\r\n\r\n");
}

/// RFC 9110 section 11.7.2: `Proxy-Authorization` is this proxy's
/// credential and is not relayed; `Authorization` is the
/// origin's and is.
#[test]
fn test_forward_from_drops_proxy_authorization() {
    let (_, req) = received(
        b"GET /x HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic cHJveHk6c2VjcmV0\r\nAuthorization: Bearer t\r\n\r\n",
    );
    let mut out = Vec::new();
    ClientConn::new().send_request(&req, &mut out).unwrap();
    assert_eq!(
        out,
        b"GET /x HTTP/1.1\r\nhost: a\r\nAuthorization: Bearer t\r\n\r\n"
    );
}

/// RFC 9110 section 10.1.1: a client sends no `100-continue` without content,
/// and a server ignores one on HTTP/1.0. Peers do send both, and what they ask
/// for has to reach the next hop all the same.
#[test]
fn test_forward_from_drops_a_continue_expectation_that_means_nothing() {
    for (head, expect) in [
        (
            "GET /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n",
            None,
        ),
        (
            "PUT /x HTTP/1.1\r\nHost: a\r\nExpect: 100-Continue\r\nContent-Length: 0\r\n",
            None,
        ),
        (
            "GET /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue, odd,, q=\"a,b\"\r\n",
            Some("odd, q=\"a,b\""),
        ),
        (
            "GET /x HTTP/1.1\r\nHost: a\r\nExpect: something-else\r\n",
            Some("something-else"),
        ),
        (
            "CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\nExpect: 100-continue\r\n",
            None,
        ),
        (
            "PUT /x HTTP/1.0\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n",
            None,
        ),
        (
            "PUT /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n",
            Some("100-continue"),
        ),
        (
            "PUT /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n",
            Some("100-continue"),
        ),
    ] {
        let (_, request) = received(format!("{head}\r\n").as_bytes());
        let mut out = Vec::new();
        let sent = ClientConn::new().send_request(&request, &mut out);
        assert!(sent.is_ok(), "{head}: {sent:?}");
        assert_eq!(
            request.header_value("expect"),
            expect.map(str::as_bytes),
            "{head}"
        );
        let mut upstream = ServerConn::new();
        assert_eq!(upstream.feed(&out), out.len());
        assert!(matches!(upstream.poll(), Ok(ServerEvent::Request(_))));
    }
}

/// `end_to_end_headers` drops the fixed set and what every `Connection` line
/// lists, and keeps the rest in order, on requests and responses.
#[test]
fn test_end_to_end_headers_of_requests_and_responses() {
    let fields = "Connection: X-A, x-b\r\nX-A: 1\r\nTE: trailers\r\nX-B: 2\r\nX-C: 3\r\nConnection: Zed\r\nZed: 4\r\nX-D: 5\r\n\r\n";
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(format!("GET / HTTP/1.1\r\nHost: a\r\n{fields}").as_bytes());
    let Ok(ServerEvent::Request(req)) = conn.poll() else {
        panic!("request")
    };
    let kept: Vec<&str> = req.end_to_end_headers().map(|(n, _)| n).collect();
    assert_eq!(kept, ["Host", "X-C", "X-D"]);

    let mut conn = ClientConn::new();
    let request = Request::get("/").header("host", "a");
    conn.send_request(&request, &mut Vec::new()).unwrap();
    let _feed_result = conn.feed(format!("HTTP/1.1 204 N\r\n{fields}").as_bytes());
    let Ok(ClientEvent::Response(response)) = conn.poll() else {
        panic!("response")
    };
    let kept: Vec<&str> = response.end_to_end_headers().map(|(n, _)| n).collect();
    assert_eq!(kept, ["X-C", "X-D"]);
    assert!(response.hop_by_hop().contains("zed"));
}

#[test]
fn stray_quote_cannot_hide_a_hop_field() {
    let mut conn = ServerConn::new();
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: \"x, X-Secret\r\nX-Secret: 1\r\n\r\n";
    assert_eq!(conn.feed(wire), wire.len());
    let ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!()
    };
    assert!(head.hop_by_hop().contains("x-secret"));
}

#[test]
fn client_body_reads_grow_beyond_the_initial_window() {
    let mut conn = ClientConn::new();
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
    let initial = conn.read_buf().len();
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n";
    assert_eq!(conn.feed(head), head.len());
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Response(_)));
    for _ in 0..8 {
        assert!(matches!(conn.poll().unwrap(), ClientEvent::NeedInput));
        let window = conn.read_buf();
        if window.len() > initial {
            return;
        }
        window.fill(1);
        let count = window.len();
        conn.commit(count).unwrap();
        assert!(matches!(conn.poll().unwrap(), ClientEvent::Body(_)));
    }
    panic!("body reads stayed within the initial {initial} bytes");
}

/// The connection to the next server that got `wire` in answer, and the request on it.
fn answered_by(method: &str, wire: &str) -> (ClientConn, Vec<u8>) {
    let method: Method = method.parse().unwrap();
    let target = if method == Method::CONNECT {
        "a:1"
    } else {
        "/"
    };
    let mut request = Request::new(method.clone(), target).header("host", "a:1");
    if wire.starts_with("HTTP/1.1 101") {
        request = request.upgrade("x");
    }
    let mut upstream = ClientConn::new();
    upstream.set_informational(straumr_http_core::h1::Informational::Report);
    let mut asked = Vec::new();
    upstream.send_request(&request, &mut asked).unwrap();
    assert_eq!(upstream.feed(wire.as_bytes()), wire.len());
    (upstream, asked)
}

/// What a proxy writes to its client for the answer `wire` of the next server to the
/// same request, without the body.
fn passed_on(method: &str, wire: &str) -> Result<String, UsageError> {
    let (mut upstream, asked) = answered_by(method, wire);
    let Ok(ClientEvent::Response(head) | ClientEvent::Informational(head)) = upstream.poll() else {
        panic!("{wire:?}")
    };
    let answer = Response::forward_from(&head)?;
    let mut downstream = ServerConn::new();
    assert_eq!(downstream.feed(&asked), asked.len());
    while !matches!(downstream.poll(), Ok(ServerEvent::RequestEnd)) {}
    let mut out = Vec::new();
    downstream.respond(&answer, &mut out)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// The framing is written anew from what the answer declared, which for `HEAD` and `304`
/// can also be nothing.
#[test]
fn a_forwarded_response_says_of_its_body_what_it_was_told() {
    for (method, head, declared) in [
        ("GET", "200 OK\r\nContent-Length: 3", "content-length: 3"),
        ("GET", "200 OK\r\nContent-Length: 0", "content-length: 0"),
        (
            "GET",
            "200 OK\r\nTransfer-Encoding: chunked",
            "transfer-encoding: chunked",
        ),
        ("GET", "200 OK", "transfer-encoding: chunked"),
        (
            "GET",
            "205 Reset Content\r\nContent-Length: 0",
            "content-length: 0",
        ),
        ("GET", "205 Reset Content", "content-length: 0"),
        (
            "GET",
            "205 Reset Content\r\nTransfer-Encoding: chunked",
            "content-length: 0",
        ),
        ("GET", "204 No Content", ""),
        ("GET", "204 No Content\r\nContent-Length: 9", ""),
        ("GET", "304 Not Modified", ""),
        (
            "GET",
            "304 Not Modified\r\nContent-Length: 0",
            "content-length: 0",
        ),
        (
            "GET",
            "304 Not Modified\r\nContent-Length: 7",
            "content-length: 7",
        ),
        ("POST", "304 Not Modified\r\nContent-Length: 7", ""),
        ("HEAD", "200 OK", ""),
        ("HEAD", "200 OK\r\nTransfer-Encoding: chunked", ""),
        ("HEAD", "200 OK\r\nContent-Length: 0", "content-length: 0"),
        (
            "HEAD",
            "404 Not Found\r\nContent-Length: 12",
            "content-length: 12",
        ),
        (
            "CONNECT",
            "502 Bad Gateway\r\nContent-Length: 1",
            "content-length: 1",
        ),
    ] {
        let wire = format!("HTTP/1.1 {head}\r\nX-End: 1\r\n\r\n");
        let line = head.split("\r\n").next().unwrap();
        let declared = match declared {
            "" => String::new(),
            field => format!("{field}\r\n"),
        };
        assert_eq!(
            passed_on(method, &wire).unwrap(),
            format!("HTTP/1.1 {line}\r\n{declared}X-End: 1\r\n\r\n"),
            "{method} {head}"
        );
    }
}

/// Repeated fields stay apart and in order, and what the next hop said of its own
/// connection stays behind.
#[test]
fn a_forwarded_response_keeps_exactly_the_end_to_end_fields() {
    let wire = "HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nConnection: X-Hop, x-two\r\nKeep-Alive: 5\r\n\
        X-Hop: 1\r\nVary: a\r\nSet-Cookie: b=2, c\r\nX-Two: 1\r\nProxy-Connection: close\r\nTrailer: x\r\n\
        Upgrade: y\r\nVary: b\r\nconnection: content-length\r\nContent-Length: 0\r\nX-Two: 2\r\nEmpty:\r\n\r\n";
    assert_eq!(
        passed_on("GET", wire).unwrap(),
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nSet-Cookie: a=1\r\nVary: a\r\n\
         Set-Cookie: b=2, c\r\nVary: b\r\nEmpty: \r\n\r\n"
    );
}

#[test]
fn what_is_no_answer_by_itself_is_not_forwarded_as_one() {
    let refused =
        |method, head| passed_on(method, &format!("HTTP/1.1 {head}\r\n\r\n")).unwrap_err();
    let no_answer = UsageError::InvalidState(InvalidState::NotAFinalAnswer);
    assert_eq!(refused("GET", "103 Early Hints\r\nLink: </a>"), no_answer);
    assert_eq!(
        refused(
            "GET",
            "101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x"
        ),
        no_answer
    );
    assert_eq!(refused("CONNECT", "200 OK"), no_answer);
    // What it asks for is the next server's wish for its own connection.
    assert_eq!(
        refused(
            "GET",
            "426 Upgrade Required\r\nConnection: upgrade\r\nUpgrade: x\r\nContent-Length: 0"
        ),
        UsageError::InvalidState(InvalidState::MissingUpgrade)
    );
    // No client expects content there, so none is passed on.
    assert_eq!(
        refused("GET", "205 Reset Content\r\nContent-Length: 3"),
        UsageError::BodyNotAllowed
    );
}
