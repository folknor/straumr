use super::super::*;

/// The reserved names, any case: `trailer`, `keep-alive`,
/// `proxy-connection` and `te` on both builders.
#[test]
fn test_reserved_names_are_refused_in_any_case() {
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
                conn.prepare_response(head)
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
        Limits::new()
            .try_with_max_field_line(straumr_http_core::ByteCount(64))
            .unwrap(),
    ] {
        let n = limits.max_field_line().0;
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
    let limits = Limits::new()
        .try_with_max_field_line(straumr_http_core::ByteCount(64))
        .unwrap();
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
        .try_with_max_header_bytes(straumr_http_core::ByteCount(40))
        .unwrap()
        .try_with_max_field_line(straumr_http_core::ByteCount(1024))
        .unwrap();
    let events = drive_server(&[&with_field_line(60)], limits);
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::HeaderBytes)
    );
}
