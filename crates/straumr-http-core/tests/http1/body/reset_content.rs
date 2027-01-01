use super::super::*;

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
                .prepare_response(ResponseHeadRef::new(RESET, &[], body))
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
