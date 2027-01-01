//! HTTP and WebSocket parsers at the upgrade boundary.
use straumr_server::Response;
use straumr_ws as ws;

#[test]
fn websocket_request_corpus_agrees_at_the_http_handoff() {
    use straumr_http_core::{
        FieldSpan, Limits,
        h1::{Parsed, ServerConn, ServerEvent, parse_request_head},
    };
    use ws::{AcceptPolicy, ServerHandshake};

    for (line, extra, valid_http, valid_ws) in [
        ("GET /a%20b?x=%2F HTTP/1.1", "", true, true),
        ("GET / HTTP/1.1", "Content-Length: 00\r\n", true, true),
        ("GET / HTTP/1.1", "Content-Length: 01\r\n", true, false),
        (
            "GET / HTTP/1.1",
            "Transfer-Encoding: chunked\r\n",
            true,
            false,
        ),
        (
            "GET / HTTP/1.1",
            "Content-Length: 0\r\nContent-Length: 00\r\n",
            false,
            false,
        ),
        (
            "GET / HTTP/1.1",
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
            false,
            false,
        ),
        ("GET / HTTP/1.1", "Host: x\r\n", false, false),
        ("GET / HTTP/1.1", "Host : x\r\n", false, false),
        ("GET / HTTP/1.1", "Sec-WebSocket-Key : x\r\n", false, false),
        ("GET / HTTP/1.1", "Sec-WebSocket-Key: x\r\n", true, false),
        ("GET /a%zz HTTP/1.1", "", false, false),
        ("GET /[x] HTTP/1.1", "", false, false),
        ("GET //other/x HTTP/1.1", "", true, false),
        ("GET http://other/x HTTP/1.1", "", true, false),
        ("GET / HTTP/1.0", "", true, false),
        ("GET / HTTP/1.2", "", true, false),
        ("\r\nGET / HTTP/1.1", "", true, true),
        ("\r\n\r\nGET / HTTP/1.1", "", true, true),
        ("\nGET / HTTP/1.1", "", false, false),
        ("\r\rGET / HTTP/1.1", "", false, false),
        ("\r\n GET / HTTP/1.1", "", false, false),
    ] {
        let text = format!(
            "{line}\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
        );
        let wire = text.as_bytes();
        let standalone = ServerHandshake::from_head(wire);
        assert_eq!(matches!(standalone, Ok(Some(_))), valid_ws, "{text:?}");
        let mut fields = [FieldSpan::default(); 8];
        let stateless = parse_request_head(wire, &Limits::new(), &mut fields);
        let mut server = ServerConn::new();
        assert_eq!(server.feed(wire), wire.len());
        let event = server.poll();
        match (stateless, event) {
            (Ok(Parsed::Complete { head, len }), Ok(ServerEvent::Request(request))) => {
                assert!(valid_http, "{text:?}");
                assert_eq!(len, wire.len());
                assert_eq!(head.view().framing(), request.framing());
                for view in [head.view(), request] {
                    assert_eq!(
                        AcceptPolicy::new().upgrade(&view, None).is_ok(),
                        valid_ws,
                        "{text:?}"
                    );
                    assert_eq!(
                        ServerHandshake::from_http(&view).map(|h| Some((h, len))),
                        standalone,
                        "{text:?}"
                    );
                }
            }
            (Err(a), Err(b)) => {
                assert!(!valid_http, "{text:?}");
                assert_eq!(a, straumr_http_core::h1::ParseError::Peer(b));
                assert!(standalone.is_err());
            }
            other => panic!("{text:?} {other:?}"),
        }
    }
}

/// An empty line that a client sent after its last request is not part of the
/// opening that follows, however the bytes arrive.
#[test]
fn websocket_opens_behind_a_request_with_a_stray_empty_line() {
    use straumr_http_core::{
        FinalStatus,
        h1::{ServerConn, ServerEvent},
    };

    let first = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab\r\n";
    let opening = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let wire = [first, opening].concat();
    for cut in 0..=wire.len() {
        let mut server = ServerConn::new();
        let mut pieces = [&wire[..cut], &wire[cut..]].into_iter();
        let mut accepted = None;
        while accepted.is_none() {
            match server.poll().unwrap() {
                ServerEvent::NeedInput => {
                    let piece = pieces.next().expect("the opening is complete");
                    assert_eq!(server.feed(piece.as_bytes()), piece.len());
                }
                ServerEvent::Request(head) if head.path() == "/ws" => {
                    assert_eq!(head.raw().bytes(), opening.as_bytes());
                    accepted = Some(ws::AcceptPolicy::new().upgrade(&head, None).is_ok());
                }
                ServerEvent::RequestEnd => {
                    let answer = Response::new(FinalStatus::NO_CONTENT);
                    server.respond(&answer, &mut Vec::new()).unwrap();
                }
                ServerEvent::Request(_) | ServerEvent::Body(_) => {}
                other => panic!("cut {cut}: {other:?}"),
            }
        }
        assert_eq!(accepted, Some(true), "cut {cut}");
    }
}

#[test]
fn websocket_response_corpus_matches_http_client_heads() {
    use straumr_http_core::{
        FieldSpan, Limits,
        h1::{ClientConn, ClientEvent, Parsed, Request as HttpRequest, parse_response_head},
    };

    use straumr_proxy::{Handshake, HandshakeError as Error, Proxy, ProxyViolation, Step, Target};

    let proxy = Proxy::parse("http://proxy.example:8080").unwrap();
    let target = Target::new("https", "example.com", 443).unwrap();
    let handshake = ws::ClientHandshake::with_nonce(*b"the sample nonce");
    for (line, extra, valid_http, valid_ws) in [
        ("HTTP/1.1 101", "", true, true),
        ("HTTP/1.1 101 Switch", "", true, true),
        (
            "HTTP/1.1 101",
            "Transfer-Encoding: chunked\r\n",
            false,
            false,
        ),
        ("HTTP/1.1 101", "Sec-WebSocket-Accept : x\r\n", false, false),
        ("HTTP/1.1 101", "Sec-WebSocket-Accept: x\r\n", true, false),
        ("HTTP/1.2 101", "", true, false),
        ("HTTP/1.0 101", "", true, false),
        ("HTTP/1.1 999 ", "", false, false),
        ("HTTP/1.1 099 ", "", false, false),
    ] {
        let text = format!(
            "{line}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n{extra}\r\n"
        );
        let wire = text.as_bytes();
        // A CONNECT client distinguishes a syntactically valid but
        // unsolicited 101 from a malformed response to the same request.
        let mut tunnel = Handshake::new(&proxy, &target).unwrap();
        let Step::Send { bytes: request, .. } = tunnel.step().unwrap() else {
            panic!()
        };
        let n = request.len();
        tunnel.sent(n).unwrap();
        tunnel.flushed().unwrap();
        let error = wire
            .iter()
            .try_for_each(|byte| tunnel.received(std::slice::from_ref(byte)))
            .unwrap_err();
        use std::error::Error as _;
        use straumr_http_core::HttpRule;
        let expected = if valid_http {
            HttpRule::UnexpectedUpgrade(straumr_http_core::UpgradeRefusal::NotOffered)
        } else if extra.starts_with("Transfer-Encoding") {
            HttpRule::InvalidTransferEncoding
        } else if extra.starts_with("Sec-WebSocket-Accept ") {
            HttpRule::WhitespaceBeforeColon
        } else {
            HttpRule::InvalidStatus
        };
        assert!(
            matches!(error,Error::Protocol(ProxyViolation::HttpResponse(why)) if why==expected),
            "{text:?}: {error:?}"
        );
        assert_eq!(
            error.source().unwrap().downcast_ref::<HttpRule>(),
            Some(&expected)
        );
        let standalone = handshake.verify_head(wire);
        assert_eq!(
            matches!(
                standalone,
                Ok(Some((ws::OpeningResponse::Opened { .. }, _)))
            ),
            valid_ws,
            "{text:?}"
        );
        let mut fields = [FieldSpan::default(); 8];
        let result = parse_response_head(
            wire,
            &Limits::new(),
            straumr_http_core::h1::ResponseContext::origin(straumr_http_core::Method::GET),
            &mut fields,
        );
        let mut client = ClientConn::new();
        let request = HttpRequest::get("/")
            .header("host", "x")
            .upgrade("websocket");
        client.send_request(&request, &mut Vec::new()).unwrap();
        assert_eq!(client.feed(wire), wire.len());
        match (result, client.poll()) {
            (Ok(Parsed::Complete { head, len }), Ok(ClientEvent::Response(response))) => {
                assert!(valid_http, "{text:?}");
                assert_eq!(len, wire.len());
                for view in [head.view(), response] {
                    assert_eq!(
                        handshake
                            .verify_http(&view)
                            .map(|answer| answer.map(|a| (a, len))),
                        standalone,
                        "{text:?}"
                    );
                }
            }
            (Err(a), Err(b)) => {
                assert!(!valid_http, "{text:?}");
                assert_eq!(a, straumr_http_core::h1::ParseError::Peer(b));
                assert!(standalone.is_err());
            }
            other => panic!("{text:?} {other:?}"),
        }
    }
}
