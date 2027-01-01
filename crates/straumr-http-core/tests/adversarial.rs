//! Adversarial review cases (RFC 9110 / RFC 9112), sans-IO.
//!
//! Each test pins one behaviour a hostile or merely unusual peer can
//! trigger: request-target forms and the authority they name, `Expect:
//! 100-continue`, cumulative chunk-extension budgets, interim-response
//! floods on the client, keep-alive after an early answer to a bodiless
//! request, header-name case, and integer edges. Vectors already covered
//! by `smuggling.rs` and `rfc_cases.rs` are not repeated here.

#[path = "adversarial/chunked.rs"]
mod chunked;
#[path = "adversarial/early_responses.rs"]
mod early_responses;
#[path = "adversarial/request_line.rs"]
mod request_line;
#[path = "adversarial/upgrade.rs"]
mod upgrade;

use straumr_http_core::{
    HttpRule, LimitKind, Limits, Response, UsageError,
    h1::{
        BodyFraming, BodyPlan, ClientConn, ClientEvent, Progress, Request, ServerConn, ServerEvent,
    },
};
use straumr_test_http1::{Ev, drive_client, drive_server, server_error};

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

#[test]
fn test_client_interim_flood_is_budgeted() {
    // Interim responses are budgeted by count (`max_interim`, 16 by
    // default) and together by bytes (the header budget), so a server
    // cannot keep a client busy forever without ever answering.
    let one = b"HTTP/1.1 100 Continue\r\n\r\n";
    let flood = one.repeat(2000);
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&flood],
        Limits::new(),
    );
    assert_eq!(events.last().and_then(Ev::over), Some(LimitKind::Interim));
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&flood],
        Limits::new().with_max_interim(u16::MAX),
    );
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::InterimBytes)
    );
    // Exactly `max_interim` interim responses are fine; one more is not.
    let mut at = one.repeat(16);
    at.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&at],
        Limits::new(),
    );
    assert!(events.contains(&Ev::End), "{events:?}");
    let mut over = one.repeat(17);
    over.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&over],
        Limits::new(),
    );
    assert_eq!(events.last().and_then(Ev::over), Some(LimitKind::Interim));

    // A handful of interim responses is normal (100, 103) and still works.
    let mut ok = one.repeat(3);
    ok.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n");
    ok.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz");
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&ok],
        Limits::new(),
    );
    assert!(matches!(events[0], Ev::Status { status: 200, .. }));
    assert!(events.contains(&Ev::Body(b"z".to_vec())));
}

#[test]
fn test_client_refuses_response_smuggling_shapes() {
    let get = Request::get("/").header("host", "a");
    for (input, err) in [
        (
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            HttpRule::ConflictingFraming,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            HttpRule::InvalidTransferEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\nz",
            HttpRule::InvalidContentLength,
        ),
        (
            b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
            HttpRule::BareLf,
        ),
        (b"HTTP/1.1 2000 OK\r\n\r\n", HttpRule::InvalidStartLine),
        (b"HTTP/1.1 099 X\r\n\r\n", HttpRule::InvalidStatus),
        (b"HTTP/1.1 200 O\x00K\r\n\r\n", HttpRule::InvalidStartLine),
    ] {
        let events = drive_client(&get, &[input], Limits::new());
        assert_eq!(
            events.last(),
            Some(&Ev::Err(err)),
            "{}",
            String::from_utf8_lossy(input)
        );
    }
    // Bytes after a complete response, with nothing asked: response
    // splitting is refused rather than queued.
    let mut conn = ClientConn::new();
    conn.send_request(&get, &mut Vec::new()).unwrap();
    let _feed_result =
        conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nzHTTP/1.1 200 OK\r\n\r\n");
    while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
    assert_eq!(conn.poll().unwrap_err(), HttpRule::UnexpectedData);
}

// ---------------------------------------------------------------------------
// Integer edges
// ---------------------------------------------------------------------------

#[test]
fn test_content_length_integer_edges() {
    let at = |n: &str| {
        let input = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {n}\r\n\r\n");
        let limits = Limits::new().with_max_body(straumr_http_core::BodyLimit(u64::MAX));
        let mut conn = ServerConn::with_limits(limits);
        let _feed_result = conn.feed(input.as_bytes());
        conn.poll().map(|e| match e {
            ServerEvent::Request(r) => r.framing(),
            _ => BodyFraming::None,
        })
    };
    assert_eq!(
        at("18446744073709551615"),
        Ok(BodyFraming::Length(
            std::num::NonZeroU64::new(u64::MAX).unwrap()
        ))
    );
    assert_eq!(
        at("18446744073709551616"),
        Err(HttpRule::InvalidContentLength)
    );
    assert_eq!(
        at("99999999999999999999999"),
        Err(HttpRule::InvalidContentLength)
    );
    assert_eq!(
        at("00000000000000000000001"),
        Ok(BodyFraming::Length(std::num::NonZeroU64::new(1).unwrap()))
    );
    assert_eq!(at("-0"), Err(HttpRule::InvalidContentLength));
}

// ---------------------------------------------------------------------------
// Attack vectors: 0.CL, Expect and unanswered pipelines
// ---------------------------------------------------------------------------

/// Runs `input` whole and split at every byte; all runs must agree.
fn whole_and_split(input: &[u8]) -> Vec<Ev> {
    let whole = drive_server(&[input], Limits::new());
    for cut in 1..input.len() {
        let split = drive_server(&[&input[..cut], &input[cut..]], Limits::new());
        assert_eq!(
            whole,
            split,
            "split at {cut} changed the result for {:?}",
            String::from_utf8_lossy(input)
        );
    }
    whole
}

fn targets(events: &[Ev]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|e| match e {
            Ev::Head { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect()
}

/// 0.CL desync: a GET with `Content-Length` and a body. A hop
/// that ignores the body on GET would read it as the next request; this
/// crate honours `Content-Length` on every method, so the body stays body
/// and the pipelined request after it is the second request.
#[test]
fn test_get_with_content_length_body_then_pipelined_request_frames_both() {
    let input = b"GET /a HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nGET /GET /b HTTP/1.1\r\nHost: a\r\n\r\n";
    let events = whole_and_split(input);
    assert_eq!(targets(&events), ["/a", "/b"], "{events:?}");
    assert!(events.contains(&Ev::Body(b"GET /".to_vec())), "{events:?}");
    let Ev::Head { framing, .. } = &events[0] else {
        panic!("{events:?}");
    };
    assert_eq!(
        *framing,
        BodyFraming::Length(std::num::NonZeroU64::new(5).unwrap())
    );
}

/// 0.CL: answering before the declared body was read closes the
/// connection, so whatever the peer sends as "body" is never parsed as a
/// request.
#[test]
fn test_early_answer_with_unread_body_closes_before_smuggled_request() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::UNAUTHORIZED),
        &mut out,
    )
    .unwrap();
    assert!(out.windows(17).any(|w| w == b"connection: close"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

/// Expect-based desync: obfuscated `Expect` values make hops disagree
/// on whether a body follows. Here `Expect` never changes framing: each
/// request is framed by its `Content-Length`, the pipelined request after
/// it is parsed as the second request, and `expects_continue()` is true
/// exactly for a `100-continue` list element (case-insensitive, OWS
/// trimmed) on an HTTP/1.1 request with a body.
#[test]
fn test_expect_variants_never_change_framing() {
    let cases: &[(&str, &str, bool)] = &[
        ("leading space", "Expect:  100-continue\r\n", true),
        ("leading tab", "Expect:\t100-continue\r\n", true),
        ("mixed case", "Expect: 100-Continue\r\n", true),
        ("trailing junk", "Expect: 100-continuex\r\n", false),
        ("unknown expectation", "Expect: foo\r\n", false),
        ("in a list", "Expect: foo, 100-continue\r\n", true),
        (
            "duplicate fields",
            "Expect: 100-continue\r\nExpect: 100-continue\r\n",
            true,
        ),
        ("empty", "Expect:\r\n", false),
    ];
    for (name, expect, continues) in cases {
        let input = format!(
            "POST /a HTTP/1.1\r\nHost: a\r\n{expect}Content-Length: 5\r\n\r\nhelloGET /b HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        let events = whole_and_split(input.as_bytes());
        assert_eq!(targets(&events), ["/a", "/b"], "{name}: {events:?}");
        assert!(events.contains(&Ev::Body(b"hello".to_vec())), "{name}");
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input.as_bytes());
        let ServerEvent::Request(req) = conn.poll().unwrap() else {
            panic!("{name}");
        };
        assert_eq!(
            req.framing(),
            BodyFraming::Length(std::num::NonZeroU64::new(5).unwrap()),
            "{name}"
        );
        assert_eq!(req.expects_continue(), *continues, "{name}");
    }

    // On a GET without a body there is nothing to wait for.
    let input =
        b"GET /a HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n";
    let events = whole_and_split(input);
    assert_eq!(targets(&events), ["/a", "/b"]);
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(input);
    let ServerEvent::Request(req) = conn.poll().unwrap() else {
        panic!();
    };
    assert_eq!(req.framing(), BodyFraming::None);
    assert!(!req.expects_continue());
}

/// Pipelining flood: a peer that pipelines 100,000 requests and never
/// reads a response gets exactly one request parsed. The rest waits in the
/// bounded input buffer: `feed` takes at most `Limits::buffer_capacity()`
/// bytes in all and then returns 0, and `poll` reports `AwaitingResponse`
/// until the response is written. Nothing taken is lost: once answered,
/// the next request is parsed.
#[test]
fn test_unanswered_pipelining_flood_stays_in_the_bounded_buffer() {
    let one: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let capacity = Limits::new().buffer_capacity();
    let mut conn = ServerConn::new();
    let mut taken = 0usize;
    let mut full = false;
    let mut kinds = Vec::with_capacity(100_000);
    for i in 0..100_000 {
        let n = conn.feed(one);
        if full {
            assert_eq!(n, 0, "offer {i}: feed took bytes after the buffer filled");
        }
        full |= n < one.len();
        taken += n;
        kinds.push(match conn.poll().unwrap() {
            ServerEvent::Request(_) => "Request",
            ServerEvent::RequestEnd => "RequestEnd",
            ServerEvent::AwaitingResponse => "AwaitingResponse",
            other => panic!("offer {i}: unexpected {other:?}"),
        });
    }
    assert!(full, "100,000 requests fit in the buffer");
    assert!(taken <= capacity, "took {taken} bytes, capacity {capacity}");
    assert!(conn.remaining_input().len() <= capacity);
    assert_eq!(kinds[..2], ["Request", "RequestEnd"]);
    assert!(
        kinds[2..].iter().all(|k| *k == "AwaitingResponse"),
        "{:?}",
        kinds.iter().find(|k| **k != "AwaitingResponse")
    );
    assert_eq!(conn.progress(), Progress::AwaitingResponse);

    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(r)) if r.path() == "/"));
}

/// Every variant of `HttpRule`, for the `from_error` checks below. The
/// enum is `#[non_exhaustive]`, so a new variant must be added here by hand.
const ALL_ERRORS: &[HttpRule] = &[
    HttpRule::InvalidStartLine,
    HttpRule::InvalidMethod,
    HttpRule::InvalidTarget,
    HttpRule::InvalidVersion,
    HttpRule::UnsupportedVersion,
    HttpRule::Http2Preface,
    HttpRule::InvalidStatus,
    HttpRule::BareCr,
    HttpRule::BareLf,
    HttpRule::ObsFold,
    HttpRule::InvalidHeaderName,
    HttpRule::WhitespaceBeforeColon,
    HttpRule::InvalidHeaderValue,
    HttpRule::MissingHost,
    HttpRule::InvalidHost,
    HttpRule::InvalidContentLength,
    HttpRule::DuplicateContentLength,
    HttpRule::ConflictingFraming,
    HttpRule::InvalidTransferEncoding,
    HttpRule::UnsupportedTransferEncoding,
    HttpRule::TransferEncodingInHttp10,
    HttpRule::InvalidChunkSize,
    HttpRule::InvalidChunkExtension,
    HttpRule::InvalidChunkTerminator,
    HttpRule::UnexpectedEof,
    HttpRule::UnexpectedData,
    HttpRule::UnexpectedUpgrade(straumr_http_core::UpgradeRefusal::NotOffered),
    straumr_http_core::BodyLimit(1).exceeded(),
];

/// Every refusal carries its exact status and static description.
#[test]
fn test_from_error_uses_the_status_and_static_text_of_every_variant() {
    assert_eq!(ALL_ERRORS.len(), 28);
    for e in ALL_ERRORS {
        let r = Response::from_error(e);
        assert_eq!(
            r.status().as_status(),
            straumr_http_core::RefusalStatus::for_request(*e).as_status(),
            "{e:?}"
        );
        let detail = e.message();
        assert_eq!(r.body_bytes(), Some(detail.as_bytes()), "{e:?}");
        assert!(r.closes(), "{e:?}");
    }
}

/// The answer to a refused request carries none of the refused
/// bytes, only the static text.
#[test]
fn test_error_answer_never_reflects_the_refused_bytes() {
    for (input, expected) in [
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\nX-ATTACKER\x00: 1\r\n\r\n"[..],
            HttpRule::InvalidHeaderName,
        ),
        (
            b"GET /<script>ATTACKER</script> HTTP/1.1\r\nHost: a\r\n\r\n",
            HttpRule::InvalidTarget,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: ATTACKER host\r\n\r\n",
            HttpRule::InvalidHost,
        ),
    ] {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input);
        let err = conn.poll().unwrap_err();
        assert_eq!(err, expected);
        let mut out = Vec::new();
        conn.respond(&Response::from_error(&err), &mut out).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 400 "));
        assert!(out.ends_with(err.to_string().as_bytes()));
        assert!(
            !out.windows(8).any(|w| w == b"ATTACKER"),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }
}
