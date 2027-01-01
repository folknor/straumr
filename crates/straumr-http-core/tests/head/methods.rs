use super::super::*;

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
