use super::*;

/// H2c smuggling: `Upgrade: h2c` with `HTTP2-Settings` is
/// never an upgrade offer; the request is served as plain HTTP/1.1 and the
/// connection stays keep-alive.
#[test]
fn test_h2c_upgrade_is_served_as_http11() {
    let input = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAA\r\n\r\nGET /next HTTP/1.1\r\nHost: a\r\n\r\n";
    let events = whole_and_split(input);
    assert_eq!(targets(&events), ["/", "/next"], "{events:?}");
    assert!(!events.iter().any(|e| matches!(e, Ev::Upgraded(_))));

    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(input);
    let ServerEvent::Request(req) = conn.poll().unwrap() else {
        panic!();
    };
    assert!(!req.is_upgrade());
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    let mut out = Vec::new();
    assert_eq!(
        conn.respond(&Response::switching_protocols("h2c"), &mut out),
        Err(UsageError::DeprecatedProtocol)
    );
    conn.respond(&Response::new(straumr_http_core::FinalStatus::OK), &mut out)
        .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(!out.windows(17).any(|w| w == b"connection: close"));
    assert!(!out.windows(7).any(|w| w.eq_ignore_ascii_case(b"upgrade")));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
}

/// `h2c` beside another protocol: the request is an upgrade
/// offer for the other protocol only.
#[test]
fn test_h2c_beside_websocket_offers_websocket_only() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c, websocket\r\n\r\n",
    );
    let ServerEvent::Request(req) = conn.poll().unwrap() else {
        panic!();
    };
    assert!(req.is_upgrade());
    assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
    let mut out = Vec::new();
    assert_eq!(
        conn.respond(&Response::switching_protocols("h2c"), &mut out),
        Err(UsageError::DeprecatedProtocol)
    );
    assert!(out.is_empty());
    conn.respond(&Response::switching_protocols("websocket"), &mut out)
        .unwrap();
    assert!(conn.is_upgraded());
}

/// A client never asks for h2c.
#[test]
fn test_client_refuses_to_offer_h2c() {
    let mut conn = ClientConn::new();
    for protocol in ["h2c", "H2C"] {
        let request = Request::get("/").header("host", "a").upgrade(protocol);
        assert_eq!(
            conn.send_request(&request, &mut Vec::new()),
            Err(UsageError::DeprecatedProtocol),
            "{protocol}"
        );
    }
    // The refusal left the connection usable.
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
}

/// Upgrade smuggling: a 101 must name a protocol the request
/// offered (RFC 9110 section 7.8). A refused 101 writes nothing and leaves
/// the connection in HTTP, able to send a normal response.
#[test]
fn test_switching_protocols_must_name_an_offered_protocol() {
    fn answer(offer: &str, protocol: &str) -> (Result<BodyPlan, UsageError>, ServerConn) {
        let mut conn = ServerConn::new();
        let input =
            format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: {offer}\r\n\r\n");
        let _feed_result = conn.feed(input.as_bytes());
        while !matches!(conn.poll(), Ok(ServerEvent::RequestEnd)) {}
        let mut out = Vec::new();
        let result = conn.respond(&Response::switching_protocols(protocol), &mut out);
        assert_eq!(result.is_ok(), !out.is_empty(), "{offer} / {protocol}");
        (result, conn)
    }

    let (result, mut conn) = answer("websocket", "ftp");
    assert_eq!(result, Err(UsageError::UpgradeNotOffered));
    assert!(!conn.is_upgraded());
    let mut out = Vec::new();
    conn.respond(&Response::upgrade_required("ftp"), &mut out)
        .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 426 Upgrade Required\r\n"));
    assert!(out.ends_with(b"\r\nconnection: upgrade\r\nupgrade: ftp\r\n\r\n"));
    assert!(!conn.is_upgraded());

    for (offer, protocol, ok) in [
        ("WebSocket", "websocket", true),
        ("websocket", "WEBSOCKET", true),
        ("websocket/13", "websocket", true),
        ("foo/2", "foo/2", true),
        ("foo/2", "foo/3", false),
        ("foo/2", "foo", true),
        ("foo", "foo/2", false),
        ("a, b, c", "c", true),
        ("a, b, c", "d", false),
    ] {
        let (result, conn) = answer(offer, protocol);
        assert_eq!(
            result.is_ok(),
            ok,
            "offer {offer:?}, 101 {protocol:?}: {result:?}"
        );
        assert_eq!(conn.is_upgraded(), ok);
        if !ok {
            assert_eq!(result, Err(UsageError::UpgradeNotOffered));
        }
    }
}

fn upgrade_request() -> Request {
    Request::get("/").header("host", "a").upgrade("websocket")
}

/// Upgrade smuggling: a client that asked to upgrade and got a final
/// answer other than 101 (a 426, or a plain 200) stays in HTTP. The answer
/// is read as an ordinary response framed by its own `Content-Length`, at
/// every split; the connection never reports `Upgraded`, and `progress()`
/// never says `Upgraded`.
#[test]
fn test_client_upgrade_answered_without_101_stays_http() {
    for (answer, status) in [
        (
            &b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 2\r\n\r\nno"[..],
            426,
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno", 200),
    ] {
        let whole = drive_client(&upgrade_request(), &[answer], Limits::new());
        let bytes: Vec<&[u8]> = answer.chunks(1).collect();
        let bytewise = drive_client(&upgrade_request(), &bytes, Limits::new());
        assert_eq!(whole, bytewise, "{status}: split changed the result");
        assert!(
            matches!(&whole[0], Ev::Status { status: s, .. } if *s == status),
            "{whole:?}"
        );
        assert_eq!(whole[1..], [Ev::Body(b"no".to_vec()), Ev::End], "{whole:?}");

        let mut conn = ClientConn::new();
        conn.send_request(&upgrade_request(), &mut Vec::new())
            .unwrap();
        assert_eq!(conn.feed(answer), answer.len());
        let mut seen = Vec::new();
        loop {
            let event = match conn.poll().unwrap() {
                ClientEvent::Response(r) => format!("Response {}", r.status()),
                ClientEvent::Body(b) => format!("Body {}", String::from_utf8_lossy(b)),
                ClientEvent::ResponseEnd => "ResponseEnd".to_string(),
                ClientEvent::Idle => break,
                other => panic!("{status}: unexpected {other:?}"),
            };
            seen.push(event);
            assert!(!conn.is_upgraded(), "{status}: {seen:?}");
            assert_ne!(conn.progress(), Progress::Upgraded, "{status}: {seen:?}");
        }
        assert_eq!(
            seen,
            [
                format!("Response {status}"),
                "Body no".into(),
                "ResponseEnd".into()
            ]
        );
        assert!(!conn.is_upgraded());
        assert_eq!(conn.progress(), Progress::Idle);
    }
}

/// A 101 with no `Upgrade` field, or an empty one, names no protocol
/// to switch to, so even in answer to a request that asked to upgrade it is
/// refused with `UnexpectedUpgrade` and the connection is closed, never
/// switched.
#[test]
fn test_client_101_without_an_upgrade_protocol_is_unexpected_upgrade() {
    for answer in [
        &b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\r\n"[..],
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade:\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: \r\n\r\n",
    ] {
        let shown = String::from_utf8_lossy(answer);
        let events = drive_client(&upgrade_request(), &[answer], Limits::new());
        assert_eq!(
            events,
            [Ev::Err(PeerError::UnexpectedUpgrade(
                straumr_http_core::UpgradeRefusal::MissingSelection
            ))],
            "{shown}"
        );

        let mut conn = ClientConn::new();
        conn.send_request(&upgrade_request(), &mut Vec::new())
            .unwrap();
        let _feed_result = conn.feed(answer);
        assert_eq!(
            conn.poll().unwrap_err(),
            PeerError::UnexpectedUpgrade(straumr_http_core::UpgradeRefusal::MissingSelection),
            "{shown}"
        );
        assert!(!conn.is_upgraded(), "{shown}");
        assert_eq!(conn.progress(), Progress::Closed, "{shown}");
        assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)), "{shown}");
    }
}

/// The server switches only once the upgrade request has been read
/// to its end. A 101 at the `Request` event, while the declared body is
/// still unread, is refused with `InvalidState` and writes nothing (the
/// unread body would otherwise reach the new protocol as its first bytes);
/// once the body is read, the same 101 succeeds.
#[test]
fn test_server_101_before_the_upgrade_request_body_is_read_is_refused() {
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\n";
    let mut conn = ServerConn::new();
    assert_eq!(conn.feed(head), head.len());
    let ServerEvent::Request(req) = conn.poll().unwrap() else {
        panic!("expected a request");
    };
    assert!(req.is_upgrade());
    let mut out = Vec::new();
    assert!(matches!(
        conn.respond(&Response::switching_protocols("websocket"), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert!(!conn.is_upgraded());

    assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
    let _feed_result = conn.feed(b"hello");
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Body(b"hello")));
    assert!(matches!(conn.poll().unwrap(), ServerEvent::RequestEnd));
    conn.respond(&Response::switching_protocols("websocket"), &mut out)
        .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 101 "));
    assert!(conn.is_upgraded());
    assert!(matches!(conn.poll().unwrap(), ServerEvent::Upgraded));
}

#[test]
fn upgrade_required_has_the_same_contract_on_each_response_path() {
    use straumr_http_core::{FinalStatus, InvalidState, OutgoingBody, ResponseHeadRef};
    let missing = UsageError::InvalidState(InvalidState::MissingUpgrade);
    let status = FinalStatus::UPGRADE_REQUIRED;
    for (list, expected) in [
        (Some("WebSocket"), Ok(BodyPlan::None)),
        (Some("foo/2, websocket/13"), Ok(BodyPlan::None)),
        (Some("a,,b"), Err(UsageError::InvalidHeaderValue)),
        (Some("a, H2C"), Err(UsageError::DeprecatedProtocol)),
        (None, Err(missing)),
    ] {
        let owned = list.map_or_else(|| Response::new(status), Response::upgrade_required);
        let mut borrowed = ResponseHeadRef::new(status, &[], OutgoingBody::Empty);
        borrowed.upgrade = list;
        let mut outputs = [vec![], vec![], vec![]];
        for (path, out) in outputs.iter_mut().enumerate() {
            let mut conn = ServerConn::new();
            let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            assert_eq!(conn.feed(request), request.len());
            assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
            assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
            for name in ["Connection", "Upgrade"] {
                let removed = Response::upgrade_required("ws").without_header(name);
                assert_eq!(conn.respond(&removed, out), Err(missing));
                assert!(out.is_empty());
            }
            let result = match path {
                0 => conn.respond(&owned, out),
                1 => conn
                    .prepare_response(&borrowed)
                    .map(|prepared| prepared.commit(None, out)),
                _ => conn.prepare_response(&owned).map(|p| p.commit(None, out)),
            };
            assert_eq!(result, expected, "{list:?} path {path}");
            assert_eq!(out.is_empty(), expected.is_err());
            assert!(!conn.is_upgraded());
        }
        assert_eq!(outputs[0], outputs[1]);
        assert_eq!(outputs[0], outputs[2]);
    }
}
