use super::super::*;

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
