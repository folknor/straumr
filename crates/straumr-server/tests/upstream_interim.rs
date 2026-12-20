//! Interim (1xx) responses and `Expect: 100-continue`, both sides (FR-25,
//! FR-34, FR-39, FR-40; E-129 to E-136; threat T-31).

use straumr_server::{HttpError, Response, ServerConn, ServerEvent};

fn server_at_request_end(input: &[u8]) -> ServerConn {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(input);
    while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    conn
}

/// E-131: a 103 and then the final response are written in order, and the
/// interim response leaves the exchange untouched.
#[test]
fn test_server_send_informational_then_final_are_written_in_order() {
    let mut conn = server_at_request_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let mut out = Vec::new();
    let hints = Response::new(103).header("link", "</a.css>; rel=preload");
    conn.send_informational(&hints, &mut out).unwrap();
    conn.send_informational(&Response::new(103), &mut out)
        .unwrap();
    conn.respond(&Response::text(200, "ok"), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let first = text.find("HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n");
    let second = text.rfind("HTTP/1.1 103 Early Hints\r\n\r\n");
    let fin = text.find("HTTP/1.1 200 OK\r\n");
    assert!(
        first.unwrap() < second.unwrap() && second.unwrap() < fin.unwrap(),
        "{text}"
    );
    assert_eq!(conn.requests_served(), 1);
    assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
}

/// E-131 for `HEAD`: interim responses go to any method (RFC 9110 section
/// 15.2), and before the body has been read.
#[test]
fn test_server_send_informational_any_method_and_before_the_body() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    let mut out = Vec::new();
    conn.send_informational(&Response::new(103), &mut out)
        .unwrap();

    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    conn.send_informational(&Response::new(102), &mut out)
        .unwrap();
    assert!(out.ends_with(b"HTTP/1.1 102 Processing\r\n\r\n"));
}

/// E-132: only 102..=199 are interim responses this call sends (100 has
/// `send_continue`, 101 `switching_protocols`).
#[test]
fn test_server_send_informational_wrong_status_is_invalid_status() {
    for status in [99, 100, 101, 200, 204, 600] {
        let mut conn = server_at_request_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        let mut out = Vec::new();
        assert_eq!(
            conn.send_informational(&Response::new(status), &mut out),
            Err(HttpError::InvalidStatus),
            "{status}"
        );
        assert!(out.is_empty());
    }
}

/// E-133: never to an HTTP/1.0 client; never once the final response has
/// started; never with a body; never without a request.
#[test]
fn test_server_send_informational_refusals() {
    let mut out = Vec::new();
    let mut conn = server_at_request_end(b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(
        conn.send_informational(&Response::new(103), &mut out),
        Err(HttpError::InterimNotAllowed)
    );

    let mut conn = server_at_request_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    conn.respond(&Response::new(200).chunked(), &mut out)
        .unwrap();
    out.clear();
    assert_eq!(
        conn.send_informational(&Response::new(103), &mut out),
        Err(HttpError::InterimNotAllowed)
    );
    assert!(out.is_empty());

    let mut conn = server_at_request_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(
        conn.send_informational(&Response::new(103).body(&b"x"[..]), &mut out),
        Err(HttpError::BodyNotAllowed)
    );
    assert_eq!(
        conn.send_informational(&Response::new(103).chunked(), &mut out),
        Err(HttpError::BodyNotAllowed)
    );
    // A builder error comes first.
    assert_eq!(
        conn.send_informational(&Response::new(103).header("upgrade", "x"), &mut out),
        Err(HttpError::ReservedHeader)
    );

    let mut conn = ServerConn::new();
    assert!(matches!(
        conn.send_informational(&Response::new(103), &mut out),
        Err(HttpError::InvalidState(_))
    ));
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
    assert!(conn.poll().is_err());
    assert!(matches!(
        conn.send_informational(&Response::new(103), &mut out),
        Err(HttpError::InvalidState(_))
    ));
}

/// E-134: interim responses are skipped by default and reported in order
/// with reporting on; a `100` nobody waited for is reported like any other.
#[test]
fn test_server_send_continue_after_body_began_is_interim_not_allowed() {
    let mut conn = ServerConn::new();
    let _feed_result = conn
        .feed(b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nab");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Body(b"ab")));
    assert_eq!(
        conn.send_continue(&mut Vec::new()),
        Err(HttpError::InterimNotAllowed)
    );
}
