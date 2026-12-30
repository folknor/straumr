//! Proxy-side helpers, hop-by-hop removal and `Request::forward_from`, and two
//! rules of a connection: HTTP/2 preface detection and the opt-in client
//! obs-fold tolerance.

use straumr_http_core::{
    BodyFraming, ClientConn, ClientEvent, ClientLeniency, HttpRule, LimitKind, Limits, Request,
    Response, ServerConn, ServerEvent, UsageError,
};
use straumr_test_http1::{Ev, Opts, drive_client_heads, drive_server};

/// A response's head fields, or the error, as a client with `lenient`
/// obs-fold tolerance reads `pieces`.
#[expect(
    clippy::unwrap_in_result,
    reason = "The fixture request must encode before the response parser is exercised"
)]
fn client_head(pieces: &[&[u8]], lenient: bool) -> Result<Vec<(String, Vec<u8>)>, HttpRule> {
    let mut conn = ClientConn::new();
    conn.set_leniency(ClientLeniency::new().with_obs_fold_in_responses(lenient));
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .expect("send");
    let mut next = 0;
    loop {
        match conn.poll()? {
            ClientEvent::Response(r) => {
                return Ok(r
                    .headers()
                    .map(|(n, v)| (n.to_string(), v.to_vec()))
                    .collect());
            }
            ClientEvent::NeedInput => match pieces.get(next) {
                Some(p) => {
                    assert_eq!(conn.feed(p), p.len());
                    next += 1;
                }
                None => conn.feed_eof(),
            },
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Runs `input` whole and byte by byte; both must agree.
fn client_head_every_split(
    input: &[u8],
    lenient: bool,
) -> Result<Vec<(String, Vec<u8>)>, HttpRule> {
    let whole = client_head(&[input], lenient);
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    assert_eq!(
        whole,
        client_head(&bytes, lenient),
        "split changed the result"
    );
    for cut in 1..input.len() {
        let (a, b) = input.split_at(cut);
        assert_eq!(whole, client_head(&[a, b], lenient), "cut at {cut}");
    }
    whole
}

fn field<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

/// Obs-fold in a response is refused by default and, with the opt-in
/// tolerance, replaced by spaces in place: whole, byte by byte, and at
/// every cut.
#[test]
fn test_obs_fold_in_response_refused_by_default_replaced_when_lenient() {
    let folded =
        b"HTTP/1.1 200 OK\r\nX-Long: one,\r\n two,\r\n\tthree\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        client_head_every_split(folded, false),
        Err(HttpRule::ObsFold)
    );
    let fields = client_head_every_split(folded, true).expect("lenient");
    // Each fold's CR LF becomes two spaces; the continuation's own leading
    // space or tab stays.
    assert_eq!(field(&fields, "x-long"), Some(&b"one,   two,  \tthree"[..]));
    assert_eq!(field(&fields, "content-length"), Some(&b"0"[..]));
    assert_eq!(fields.len(), 2);
}

/// The tolerance covers folds only: every other refusal stays, and whitespace
/// before the first field is still refused.
#[test]
fn test_obs_fold_leniency_tolerates_nothing_else() {
    let cases: &[(&[u8], HttpRule)] = &[
        (b"HTTP/1.1 200 OK\r\n X: a\r\n\r\n", HttpRule::ObsFold),
        (b"HTTP/1.1 200 OK\r\nX: a\nY: b\r\n\r\n", HttpRule::BareLf),
        (b"HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n", HttpRule::BareCr),
        (
            b"HTTP/1.1 200 OK\r\nX : a\r\n\r\n",
            HttpRule::WhitespaceBeforeColon,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            HttpRule::ConflictingFraming,
        ),
        // A fold cannot hide a second Content-Length line from the check.
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n x\r\nContent-Length: 2\r\n\r\n",
            HttpRule::InvalidContentLength,
        ),
    ];
    for &(input, err) in cases {
        assert_eq!(
            client_head_every_split(input, true),
            Err(err),
            "{}",
            String::from_utf8_lossy(input)
        );
    }
}

/// A folded line still counts as one field line against the budgets.
#[test]
fn test_obs_fold_leniency_keeps_the_field_line_budget() {
    let limits = Limits::new().try_with_max_field_line(16).unwrap();
    let mut conn = ClientConn::with_limits(limits);
    conn.set_leniency(ClientLeniency::new().with_obs_fold_in_responses(true));
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
    let _feed_result = conn.feed(b"HTTP/1.1 200 OK\r\nX: aaaaaa\r\n bbbbbbbb\r\n\r\n");
    assert_eq!(conn.poll().unwrap_err().limit(), Some(LimitKind::FieldLine));
}

/// Requests are never parsed leniently: the server refuses every fold.
#[test]
fn test_server_never_tolerates_obs_fold() {
    let events = drive_server(
        &[b"GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n b\r\n\r\n"],
        Limits::new(),
    );
    assert_eq!(events.last(), Some(&Ev::Err(HttpRule::ObsFold)));
}

/// Interim heads are unfolded too, and the next head starts fresh.
#[test]
fn test_obs_fold_leniency_applies_to_each_head() {
    let input = b"HTTP/1.1 103 Early Hints\r\nLink: </a>,\r\n </b>\r\n\r\nHTTP/1.1 200 OK\r\nX: 1\r\n 2\r\nContent-Length: 0\r\n\r\n";
    let fields = client_head_every_split(input, true).expect("lenient");
    assert_eq!(field(&fields, "x"), Some(&b"1   2"[..]));
}

/// Framing fields count as they read unfolded: they delimit the body, folds
/// in the body and the trailers are left alone, and the next response, already
/// buffered, is unfolded in its turn.
#[test]
fn test_unfolded_framing_fields_delimit_the_body() {
    let opts = Opts {
        report_trailers: true,
        report_informational: false,
        unfold: true,
    };
    let limits = Limits::new().try_with_pipeline_depth(2).unwrap();
    let get = Request::get("/").header("host", "a");
    let accepted = |framing, rest: Vec<Ev>| Ok((framing, rest));
    let body = |b: &[u8]| Ev::Body(b.to_vec());
    for (fields, content, expected) in [
        (
            "Content-Length:\r\n 6",
            "a\r\n bc",
            accepted(
                BodyFraming::Length(std::num::NonZeroU64::new(6).unwrap()),
                vec![body(b"a\r\n bc"), Ev::End],
            ),
        ),
        (
            "Content-Length: 6\r\n\t\r\n ",
            "\r\n\tabc",
            accepted(
                BodyFraming::Length(std::num::NonZeroU64::new(6).unwrap()),
                vec![body(b"\r\n\tabc"), Ev::End],
            ),
        ),
        // A continuation is not a field, whatever it looks like.
        (
            "X: a\r\n Content-Length: 1\r\nContent-Length: 3",
            "abc",
            accepted(
                BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap()),
                vec![body(b"abc"), Ev::End],
            ),
        ),
        (
            "Content-Length: 1\r\n 2",
            "",
            Err(HttpRule::InvalidContentLength),
        ),
        (
            "Transfer-Encoding:\r\n\tchunked",
            "4\r\n\r\n a\r\n0\r\nT: 1\r\n\r\n",
            accepted(
                BodyFraming::Chunked,
                vec![
                    body(b"\r\n a"),
                    Ev::Trailers(vec![("T".into(), b"1".to_vec())]),
                    Ev::End,
                ],
            ),
        ),
        (
            "Transfer-Encoding: chunked",
            "0\r\nT: 1\r\n 2\r\n\r\n",
            accepted(BodyFraming::Chunked, vec![Ev::Err(HttpRule::ObsFold)]),
        ),
        (
            "Transfer-Encoding: x,\r\n chunked",
            "",
            Err(HttpRule::UnsupportedTransferEncoding),
        ),
        (
            "Transfer-Encoding:\r\n chunked\r\nContent-Length:\r\n 3",
            "",
            Err(HttpRule::ConflictingFraming),
        ),
    ] {
        let wire = format!(
            "HTTP/1.1 200 OK\r\n{fields}\r\n\r\n{content}HTTP/1.1 204 N\r\nN: 1\r\n 2\r\n\r\n"
        );
        let wire = wire.as_bytes();
        let bytes: Vec<&[u8]> = wire.chunks(1).collect();
        let cuts = (0..wire.len()).map(|cut| vec![&wire[..cut], &wire[cut..]]);
        for pieces in cuts.chain([bytes]) {
            let events = drive_client_heads(&[&get, &get], &pieces, limits, opts, |_| {});
            let (framing, rest) = match &expected {
                Err(error) => {
                    assert_eq!(events, [Ev::Err(*error)], "{fields:?}");
                    continue;
                }
                Ok(accepted) => accepted,
            };
            assert!(
                matches!(&events[0], Ev::Status { status: 200, framing: f, .. } if f == framing),
                "{fields:?}: {events:?}"
            );
            let next = Ev::Status {
                status: 204,
                headers: vec![("N".into(), b"1   2".to_vec())],
                framing: BodyFraming::None,
            };
            let refused = matches!(rest.last(), Some(Ev::Err(_)));
            let after = if refused { vec![] } else { vec![next, Ev::End] };
            let (body, following) = events[1..].split_at(rest.len());
            assert_eq!(body, rest, "{fields:?}");
            assert_eq!(following, after, "{fields:?}");
        }
    }
}

/// A head is read under the tolerance that was set when its first byte was
/// seen, and a change made while it arrives waits for the next one.
#[test]
fn test_leniency_is_decided_at_the_first_byte_of_a_head() {
    const FOLDED: &[u8] = b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 0\r\n\r\n";
    const INTERIM: &[u8] = b"HTTP/1.1 103 E\r\n\r\n";
    const CONTINUE: &[u8] = b"HTTP/1.1 100 C\r\n\r\n";
    let get = Request::get("/").header("host", "a");
    let upload = Request::put("/")
        .header("host", "a")
        .content_length(1)
        .expect_continue();
    let leniency = |on| ClientLeniency::new().with_obs_fold_in_responses(on);
    let start = |request: &Request, lenient| {
        let limits = Limits::new().try_with_pipeline_depth(2).unwrap();
        let mut conn = ClientConn::with_limits(limits);
        conn.set_leniency(leniency(lenient));
        conn.set_report_informational(true);
        conn.send_request(request, &mut Vec::new()).expect("send");
        conn
    };
    let feed = |conn: &mut ClientConn, bytes: &[u8]| assert_eq!(conn.feed(bytes), bytes.len());
    let check = |conn: &mut ClientConn, lenient: bool| match conn.poll() {
        Ok(ClientEvent::Response(r)) => {
            assert!(lenient);
            assert_eq!(r.header("x"), Some(&b"a   b"[..]));
        }
        Err(e) => assert_eq!((e, lenient), (HttpRule::ObsFold, false)),
        Ok(other) => panic!("unexpected {other:?}"),
    };
    for lenient in [false, true] {
        // Polled with nothing there, or fed and not polled: still open.
        for fed_first in [false, true] {
            let mut conn = start(&get, !lenient);
            assert!(matches!(conn.poll(), Ok(ClientEvent::NeedInput)));
            if fed_first {
                feed(&mut conn, FOLDED);
                conn.set_leniency(leniency(lenient));
            } else {
                conn.set_leniency(leniency(lenient));
                feed(&mut conn, FOLDED);
            }
            check(&mut conn, lenient);
        }

        // From the first byte on, also with the fold's line end held back.
        let continued = FOLDED.windows(7).position(|w| w == b"Content").unwrap();
        for cut in 1..FOLDED.len() - 1 {
            let mut conn = start(&get, lenient);
            feed(&mut conn, &FOLDED[..cut]);
            // The strict scanner refuses the continuation once it is whole.
            if !lenient && cut >= continued {
                assert_eq!(conn.poll().unwrap_err(), HttpRule::ObsFold, "{cut}");
                continue;
            }
            assert!(matches!(conn.poll(), Ok(ClientEvent::NeedInput)), "{cut}");
            conn.set_leniency(leniency(!lenient));
            feed(&mut conn, &FOLDED[cut..]);
            check(&mut conn, lenient);
        }

        // A change during a head is kept for the next one.
        let mut conn = start(&get, !lenient);
        feed(&mut conn, &INTERIM[..9]);
        assert!(matches!(conn.poll(), Ok(ClientEvent::NeedInput)));
        conn.set_leniency(leniency(lenient));
        feed(&mut conn, &[&INTERIM[9..], FOLDED].concat());
        assert!(matches!(conn.poll(), Ok(ClientEvent::Informational(_))));
        check(&mut conn, lenient);

        // After either interim event, with the final head buffered.
        for (request, interim) in [(&get, INTERIM), (&upload, CONTINUE)] {
            let mut conn = start(request, !lenient);
            feed(&mut conn, &[interim, FOLDED].concat());
            assert!(matches!(
                conn.poll(),
                Ok(ClientEvent::Informational(_) | ClientEvent::Continue)
            ));
            conn.set_leniency(leniency(lenient));
            check(&mut conn, lenient);
        }

        // Between two buffered responses.
        let mut conn = start(&get, !lenient);
        conn.send_request(&get, &mut Vec::new()).expect("pipeline");
        feed(&mut conn, &[b"HTTP/1.1 204 N\r\n\r\n", FOLDED].concat());
        assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        conn.set_leniency(leniency(lenient));
        check(&mut conn, lenient);
    }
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
