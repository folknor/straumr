//! The opening handshake end to end: request and response heads as raw
//! bytes (the standalone path), the `(name, value)` path that composes with
//! an HTTP layer, the facts a server needs for its policy (Origin, Host,
//! target), refusals, and RFC 6455's own example.

use crate::common;

use proptest::prelude::*;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, ConfigError, HeadReader, HttpRule, OriginPolicy, RequestRefusal,
    ResponseRejected, ServerHandshake, accept_key,
};

#[test]
fn entropy_failure_is_reported_at_construction() {
    use straumr_base::entropy::{EntropyError, entropy_source};

    let cause = EntropyError::Os(42);
    let fail = entropy_source(move |_| Err(cause));
    assert!(matches!(
        ClientHandshake::try_with_entropy(std::sync::Arc::clone(&fail)),
        Err(error) if error == cause
    ));
    assert!(matches!(
        straumr_ws::Connection::try_client_with_entropy(fail),
        Err(error) if error == cause
    ));
}

#[test]
fn configured_protocol_lists_match_wire_constraints() {
    let policy = AcceptPolicy::new();
    assert_eq!(
        policy.clone().with_required_protocols(&[]),
        Err(ConfigError::EmptyProtocols)
    );
    assert_eq!(
        policy.with_protocols(&["chat", "chat"]),
        Err(ConfigError::DuplicateProtocol(1))
    );
    let names: Vec<_> = (0..=ServerHandshake::MAX_PROTOCOLS)
        .map(|i| format!("v{i}"))
        .collect();
    let tokens: Vec<_> = names.iter().map(String::as_str).collect();
    let client = ClientHandshake::with_nonce([0; 16]);
    let full = ClientHandshake::with_nonce([0; 16])
        .with_protocols(&tokens[1..])
        .unwrap();
    let mut wire = Vec::new();
    full.write_request("a", "/", &mut wire).unwrap();
    let (parsed, _) = ServerHandshake::from_head(&wire).unwrap().unwrap();
    assert!(parsed.protocols().eq(tokens[1..].iter().copied()));
    assert!(AcceptPolicy::new().with_protocols(&tokens).is_ok());
    assert_eq!(
        client.with_protocols(&tokens).unwrap_err(),
        ConfigError::TooManyProtocols {
            count: tokens.len(),
            limit: ServerHandshake::MAX_PROTOCOLS
        }
    );
}

#[test]
fn request_budget_excludes_prefix_and_rolls_back_on_overflow() {
    let plain = ClientHandshake::with_nonce([0; 16]);
    let raised = ClientHandshake::with_nonce([0; 16])
        .try_with_max_request_head(20_000)
        .unwrap();
    for (client, most) in [
        (plain, ClientHandshake::DEFAULT_MAX_REQUEST_HEAD),
        (raised, 20_000),
    ] {
        assert_eq!(client.max_request_head(), most);
        let mut out = vec![42];
        client.write_request("a", "/", &mut out).unwrap();
        let path = format!("/{}", "x".repeat(most - (out.len() - 1)));
        out.truncate(1);
        client.write_request("a", &path, &mut out).unwrap();
        assert_eq!(out.len(), most + 1);
        // A server with the same budget reads it.
        let mut reader = HeadReader::new().try_with_max_request_head(most).unwrap();
        assert_eq!(reader.server(&out[1..]).unwrap().unwrap().1, most);
        out.truncate(1);
        assert_eq!(
            client.write_request("a", &(path + "x"), &mut out),
            Err(ConfigError::RequestTooLarge {
                bytes: most + 1,
                limit: most
            })
        );
        assert_eq!(out, [42]);
    }
}

/// Every reader of a raw request goes by the budget it was given, also after a reset, and the
/// bounds are inclusive.
#[test]
fn the_request_budget_can_be_set() {
    use straumr_ws::{Acceptor, HeadReadError};
    let mut wire = REQUEST.as_bytes().to_vec();
    wire.extend_from_slice(b"X-Pad: ");
    wire.resize(40_000 - 4, b'p');
    wire.extend_from_slice(b"\r\n\r\n");
    let policy = |most| AcceptPolicy::new().try_with_max_request_head(most).unwrap();

    assert!(
        Acceptor::with_policy(policy(40_000))
            .accept(&wire)
            .unwrap()
            .is_some()
    );
    for small in [policy(39_999), AcceptPolicy::new()] {
        let budget = small.max_request_head();
        let refused = Acceptor::with_policy(small).accept(&wire).unwrap_err();
        let HeadReadError::Rejected(RequestRefusal::HeadTooLarge(limit)) = refused else {
            panic!("expected size refusal")
        };
        assert_eq!(limit.max(), budget as u64);
        assert!(
            RequestRefusal::HeadTooLarge(limit)
                .to_string()
                .contains(&budget.to_string())
        );
    }
    let mut reader = HeadReader::new().try_with_max_request_head(40_000).unwrap();
    for _ in 0..2 {
        assert_eq!(reader.server(&wire).unwrap().unwrap().1, wire.len());
        reader.reset();
    }

    let client = ClientHandshake::template();
    let largest = 16 * 1024 * 1024;
    for bytes in [256, largest] {
        assert_eq!(policy(bytes).max_request_head(), bytes);
        let client = client.clone().try_with_max_response_head(bytes).unwrap();
        assert_eq!(client.max_response_head(), bytes);
    }
    for bytes in [0, 255, largest + 1, usize::MAX] {
        let request = AcceptPolicy::new()
            .try_with_max_request_head(bytes)
            .unwrap_err();
        assert_eq!(
            client.clone().try_with_max_request_head(bytes),
            Err(ConfigError::Limit(request))
        );
        let response = client
            .clone()
            .try_with_max_response_head(bytes)
            .unwrap_err();
        assert_eq!(request.budget.to_string(), "max_request_head");
        assert_eq!(response.budget.to_string(), "max_response_head");
        for error in [request, response] {
            assert_eq!(
                (error.value, error.min, error.max),
                (bytes as u64, 256, largest as u64)
            );
        }
    }
}

/// RFC 6455 section 1.2's request.
const RFC_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\n\
Host: server.example.com\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Origin: http://example.com\r\n\
Sec-WebSocket-Protocol: chat, superchat\r\n\
Sec-WebSocket-Version: 13\r\n\
\r\n";

fn request_with(extra: &str, drop: &str) -> Vec<u8> {
    let mut out = String::new();
    for line in std::str::from_utf8(RFC_REQUEST)
        .unwrap()
        .split("\r\n")
        .filter(|l| !l.is_empty())
    {
        if drop.is_empty() || !line.to_ascii_lowercase().starts_with(drop) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str(extra);
    out.push_str("\r\n");
    out.into_bytes()
}

#[test]
fn test_from_head_rfc6455_request_accepted() {
    let mut wire = RFC_REQUEST.to_vec();
    wire.extend_from_slice(&[0x81, 0x80, 1, 2, 3, 4]); // a frame right behind
    let (hs, len) = ServerHandshake::from_head(&wire).unwrap().unwrap();
    assert_eq!(len, RFC_REQUEST.len());
    assert_eq!(hs.target(), "/chat");
    assert_eq!(hs.host(), "server.example.com");
    assert_eq!(hs.origin(), Some("http://example.com"));
    assert_eq!(hs.protocols().collect::<Vec<_>>(), ["chat", "superchat"]);
    assert_eq!(hs.accept_key().as_str(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    // RFC 6455 section 1.3's response, with the protocol chosen.
    let mut response = Vec::new();
    AcceptPolicy::new()
        .with_origins(OriginPolicy::allow(&["http://example.com"]).unwrap())
        .with_protocols(&["chat"])
        .unwrap()
        .check(&hs)
        .unwrap()
        .write_response(&mut response);
    assert_eq!(
        response,
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nsec-websocket-protocol: chat\r\n\r\n"
    );
}

#[test]
fn test_from_head_incomplete_returns_none() {
    for cut in 0..RFC_REQUEST.len() {
        assert_eq!(
            ServerHandshake::from_head(&RFC_REQUEST[..cut]),
            Ok(None),
            "cut at {cut}"
        );
    }
}

#[test]
fn test_from_head_and_from_request_same_result() {
    let (from_head, _) = ServerHandshake::from_head(RFC_REQUEST).unwrap().unwrap();
    let headers = [
        ("Host", &b"server.example.com"[..]),
        ("Upgrade", b"websocket"),
        ("Connection", b"Upgrade"),
        ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ("Origin", b"http://example.com"),
        ("Sec-WebSocket-Protocol", b"chat, superchat"),
        ("Sec-WebSocket-Version", b"13"),
    ];
    let from_pairs =
        ServerHandshake::from_request(&straumr_ws::Method::GET, "/chat", headers).unwrap();
    assert_eq!(from_head, from_pairs);
}

#[test]
fn test_origin_absent_accepted_repeated_refused() {
    let (hs, _) = ServerHandshake::from_head(&request_with("", "origin"))
        .unwrap()
        .unwrap();
    assert_eq!(hs.origin(), None);
    for bad in [
        "Origin: http://evil.example\r\n", // a second Origin
        "",
    ] {
        let wire = if bad.is_empty() {
            request_with("Origin: http://a b\r\n", "origin")
        } else {
            request_with(bad, "")
        };
        assert_eq!(
            ServerHandshake::from_head(&wire),
            Err(RequestRefusal::InvalidOrigin),
            "{bad:?}"
        );
    }
}

#[test]
fn test_host_missing_or_repeated_refused() {
    assert_eq!(
        ServerHandshake::from_head(&request_with("", "host")),
        Err(RequestRefusal::InvalidHost)
    );
    assert_eq!(
        ServerHandshake::from_head(&request_with("Host: other\r\n", "")),
        Err(RequestRefusal::InvalidHost)
    );
}

#[test]
fn test_upgrade_connection_mixed_case_lists_accepted() {
    let wire = b"GET / HTTP/1.1\r\nhost: a\r\nUPGRADE: h2c, WebSocket\r\n\
connection: keep-alive\r\nConnection: x, UpGrAdE\r\n\
sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version:   13  \r\n\r\n";
    assert!(ServerHandshake::from_head(wire).unwrap().is_some());
}

#[test]
fn test_from_head_malformed_heads_refused() {
    for bad in [
        &b"GET /chat HTTP/1.0\r\nHost: a\r\n\r\n"[..],
        b"GET  /chat HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /chat HTTP/1.1 \r\nHost: a\r\n\r\n",
        b"GET /chat\r\nHost: a\r\n\r\n",
        b"GET /chat HTTP/1.1\nHost: a\r\n\r\n",
        b"GET /chat HTTP/1.1\r\nHost: a\n\r\n",
        b"GET /chat HTTP/1.1\r\nHost: a\rb\r\n\r\n",
        b"GET /chat HTTP/1.1\r\nHost : a\r\n\r\n",
        b"GET /chat HTTP/1.1\r\n Host: a\r\n\r\n",
        b"GET /chat HTTP/1.1\r\nHost a\r\n\r\n",
        b"GET /chat HTTP/1.1\r\n: a\r\n\r\n",
        b"GET /chat HTTP/1.1\r\nHost: a\x01b\r\n\r\n",
        b"G(T /chat HTTP/1.1\r\nHost: a\r\n\r\n",
        b"\nGET /chat HTTP/1.1\r\nHost: a\r\n\r\n",
        b"\r\rGET /chat HTTP/1.1\r\nHost: a\r\n\r\n",
        b"\r\n\nGET /chat HTTP/1.1\r\nHost: a\r\n\r\n",
        b"\r\n GET /chat HTTP/1.1\r\nHost: a\r\n\r\n",
    ] {
        assert!(
            matches!(
                ServerHandshake::from_head(bad),
                Err(RequestRefusal::MalformedHead | RequestRefusal::HttpHead(_))
            ),
            "{bad:?}"
        );
    }
    // A bare LF is refused as soon as it arrives, not after 16 KiB.
    assert_eq!(
        ServerHandshake::from_head(b"GET / HTTP/1.1\n"),
        Err(RequestRefusal::HttpHead(HttpRule::BareLf))
    );
}

/// Empty lines before the opening are no part of it, but use up its budget,
/// and the first frame is what follows the head.
#[test]
fn test_empty_lines_before_the_opening_are_skipped_and_counted() {
    let plain = ServerHandshake::from_head(RFC_REQUEST).unwrap().unwrap().0;
    let room = (AcceptPolicy::DEFAULT_MAX_REQUEST_HEAD - RFC_REQUEST.len()) / 2;
    for lines in [1, 2, room] {
        let wire = [&b"\r\n".repeat(lines), RFC_REQUEST, b"\x89\x80\0\0\0\0"].concat();
        let head = 2 * lines + RFC_REQUEST.len();
        let mut reader = HeadReader::new();
        for end in 0..head {
            assert_eq!(reader.server(&wire[..end]), Ok(None), "{end}");
        }
        assert_eq!(reader.server(&wire), Ok(Some((plain.clone(), head))));
        assert_eq!(
            ServerHandshake::from_head(&wire),
            Ok(Some((plain.clone(), head)))
        );
        let policy =
            AcceptPolicy::new().with_origins(OriginPolicy::allow(&["http://example.com"]).unwrap());
        let mut accepted = straumr_ws::Acceptor::with_policy(policy)
            .accept(&wire)
            .unwrap()
            .unwrap();
        assert_eq!(accepted.leftover.as_ptr(), wire[head..].as_ptr());
        accepted.connection.feed_all(accepted.leftover);
        assert!(matches!(
            accepted.connection.poll(),
            Ok(straumr_ws::Event::Ping(bytes)) if bytes.as_ref()==b""
        ));
    }
    let over = [&b"\r\n".repeat(room + 1), RFC_REQUEST].concat();
    assert!(matches!(
        ServerHandshake::from_head(&over),
        Err(RequestRefusal::HeadTooLarge(_))
    ));
    // A peer that sends nothing else is not waited for without end.
    let lines = b"\r\n".repeat(AcceptPolicy::DEFAULT_MAX_REQUEST_HEAD / 2);
    assert!(matches!(
        ServerHandshake::from_head(&lines),
        Err(RequestRefusal::HeadTooLarge(_))
    ));
    // A client's peer may send none.
    let client = ClientHandshake::with_nonce(*b"the sample nonce");
    assert_eq!(
        client.verify_head(b"\r\n"),
        Err(ResponseRejected::HttpHead(HttpRule::InvalidStartLine))
    );
    assert_eq!(
        client.verify_head(b"HTTP/1.1 103 E\r\n\r\n\r\n"),
        Err(ResponseRejected::HttpHead(HttpRule::InvalidStartLine))
    );
}

#[test]
fn test_head_over_budget_refused_431() {
    let mut big = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    big.resize(AcceptPolicy::DEFAULT_MAX_REQUEST_HEAD, b'p');
    assert!(matches!(
        ServerHandshake::from_head(&big),
        Err(RequestRefusal::HeadTooLarge(_))
    ));
    assert_eq!(ServerHandshake::from_head(&big).unwrap_err().status(), 431);
    big.truncate(AcceptPolicy::DEFAULT_MAX_REQUEST_HEAD - 1);
    assert_eq!(ServerHandshake::from_head(&big), Ok(None));
}

#[test]
fn test_refusal_each_status_written() {
    let mut out = Vec::new();
    RequestRefusal::UnsupportedVersion.write_response(&mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 426 Upgrade Required\r\ncontent-length: 0\r\nconnection: close\r\n\
connection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\n\r\n"
    );
    let mut explicit = Vec::new();
    straumr_ws::write_refusal(
        RequestRefusal::UnsupportedVersion.status(),
        None,
        &mut explicit,
    );
    assert_eq!(explicit, out);
    out.clear();
    RequestRefusal::InvalidKey.write_response(&mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    out.clear();
    ServerHandshake::from_head(&vec![b'a'; AcceptPolicy::DEFAULT_MAX_REQUEST_HEAD])
        .unwrap_err()
        .write_response(&mut out);
    assert!(out.starts_with(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"));
}

#[test]
fn test_client_handshake_raw_heads_round_trip() {
    let source = straumr_base::entropy::entropy_source(|bytes| {
        bytes.copy_from_slice(b"the sample nonce");
        Ok(())
    });
    let client = ClientHandshake::try_with_entropy(source)
        .unwrap()
        .with_protocols(&["chat", "superchat"])
        .unwrap()
        .with_origin("http://example.com")
        .unwrap();
    assert_eq!(client.key(), "dGhlIHNhbXBsZSBub25jZQ==");
    let mut request = Vec::new();
    client
        .write_request("server.example.com", "/chat", &mut request)
        .unwrap();
    let (server, len) = ServerHandshake::from_head(&request).unwrap().unwrap();
    assert_eq!(len, request.len());
    assert_eq!(server.origin(), Some("http://example.com"));
    assert_eq!(server.host(), "server.example.com");

    let mut response = Vec::new();
    AcceptPolicy::new()
        .with_origins(OriginPolicy::allow(&["http://example.com"]).unwrap())
        .with_protocols(&["superchat"])
        .unwrap()
        .check(&server)
        .unwrap()
        .write_response(&mut response);
    response.extend_from_slice(&[0x81, 0x00]); // first frame right behind
    let (answer, head_len) = client.verify_head(&response).unwrap().unwrap();
    assert_eq!(
        answer,
        straumr_ws::OpeningResponse::Opened {
            protocol: Some("superchat")
        }
    );
    assert_eq!(&response[head_len..], [0x81, 0x00]);
    for cut in 0..head_len {
        assert_eq!(client.verify_head(&response[..cut]), Ok(None));
    }
}

#[test]
fn test_client_verify_head_bad_responses_refused() {
    let client = ClientHandshake::with_nonce([1; 16]);
    let wire = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n";
    let (straumr_ws::OpeningResponse::Refused(refusal), len) =
        client.verify_head(wire).unwrap().unwrap()
    else {
        panic!("unexpected upgrade")
    };
    assert_eq!(
        (refusal.status(), len),
        (straumr_http_core::status::FORBIDDEN, wire.len())
    );
    assert_eq!(refusal.header("Content-Length"), Some(&b"0"[..]));
    assert_eq!(
        client.verify_head(b"HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"),
        Err(ResponseRejected::AcceptMismatch)
    );
    assert_eq!(
        client.verify_head(b"HTTP/1.0 101 OK\r\n\r\n"),
        Err(ResponseRejected::MalformedHead)
    );
    assert_eq!(
        client.verify_head(b"HTTP/1.1 1O1 OK\r\n\r\n"),
        Err(ResponseRejected::HttpHead(HttpRule::InvalidStatus))
    );
    for bad in [
        "http://a b",
        "http://a/",
        "https://a:",
        "garbage",
        " https://a",
        "https://a\t",
        "https://a\u{e6}",
        "https://a\u{b}",
    ] {
        assert_eq!(
            ClientHandshake::with_nonce([1; 16]).with_origin(bad),
            Err(ConfigError::InvalidOrigin)
        );
    }
}

#[test]
fn opening_key_requires_canonical_base64_for_sixteen_bytes() {
    for key in [
        "dGhlIHNhbXBsZSBub25jZR==",
        "dGhlIHNhbXBsZSBub25jZQ=",
        "dGhlIHNhbXBsZSBub25jZQA=",
        "-GhlIHNhbXBsZSBub25jZQ==",
    ] {
        let request = request_with(
            &format!("Sec-WebSocket-Key: {key}\r\n"),
            "sec-websocket-key:",
        );
        assert!(matches!(
            ServerHandshake::from_head(&request),
            Err(RequestRefusal::InvalidKey)
        ));
    }
}

#[test]
fn test_accept_key_rfc6455_example_matches() {
    // RFC 6455 section 1.3.
    assert_eq!(
        accept_key(b"dGhlIHNhbXBsZSBub25jZQ==").as_str(),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(common::PARSER_CASES))]

    #[test]
    fn prop_from_head_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        drop(ServerHandshake::from_head(&bytes));
        let _with_nonce_result = ClientHandshake::with_nonce([0; 16]).verify_head(&bytes);
    }

    #[test]
    fn prop_from_head_never_panics_near_valid(
        index in any::<usize>(),
        byte in any::<u8>(),
        cut in any::<usize>(),
    ) {
        let mut wire = RFC_REQUEST.to_vec();
        let i = index % wire.len();
        wire[i] = byte;
        wire.truncate(cut % (wire.len() + 1));
        if let Ok(Some((hs, len))) = ServerHandshake::from_head(&wire) {
            prop_assert!(len <= wire.len());
            prop_assert_eq!(hs.accept_key().as_str().len(), 28);
        }
    }

    #[test]
    fn prop_any_16_byte_nonce_is_accepted(nonce in any::<[u8; 16]>()) {
        let client = ClientHandshake::with_nonce(nonce);
        let mut request = Vec::new();
        client.write_request("h", "/", &mut request).unwrap();
        let (server, _) = ServerHandshake::from_head(&request).unwrap().unwrap();
        let mut response = Vec::new();
        AcceptPolicy::new().check(&server).unwrap().write_response(&mut response);
        prop_assert_eq!(
            client.verify_head(&response),
            Ok(Some((straumr_ws::OpeningResponse::Opened {protocol: None}, response.len())))
        );
    }
}

/// Whoever has read the head from the wire has limited it, and this adds nothing to that.
#[test]
fn a_head_from_an_http_layer_has_the_limits_of_that_layer() {
    let mut fields = base_fields();
    let tokens: Vec<_> = (0..ServerHandshake::MAX_PROTOCOLS)
        .map(|i| format!("v{i}"))
        .collect();
    let offered = tokens.join(", ");
    fields.push(("Sec-WebSocket-Protocol", offered.as_bytes()));
    let target = format!("/{}", "x".repeat(100_000));
    let hs =
        ServerHandshake::from_request(&straumr_ws::Method::GET, &target, fields.iter().copied())
            .unwrap();
    assert_eq!(hs.target(), target);
    assert_eq!(hs.host(), "a.example");
    assert_eq!(hs.origin(), None);
    assert!(hs.protocols().eq(tokens.iter().map(String::as_str)));

    let page = [("Content-Security-Policy", &[b'p'; 100_000][..])];
    let client = ClientHandshake::with_nonce([0; 16]);
    assert!(matches!(
        client.verify(straumr_http_core::status::FORBIDDEN, page),
        Ok(Some(straumr_ws::OpeningResponse::Refused(refusal))) if refusal.status() == 403
    ));

    // What yields fields without end is stopped all the same.
    let endless = || std::iter::repeat(("a", &b""[..]));
    let made = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", endless());
    let Err(refused @ RequestRefusal::HttpHead(many)) = made else {
        panic!("{made:?}");
    };
    assert_eq!(many.limit(), Some(straumr_http_core::LimitKind::Headers));
    assert_eq!(refused.status(), 431);
    // With the setting and its number.
    assert_eq!(refused.to_string(), many.to_string());
    assert_eq!(
        client.verify(straumr_http_core::status::FORBIDDEN, endless()),
        Err(ResponseRejected::HttpHead(many))
    );
}

fn base_fields() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("Host", b"a.example"),
        ("Upgrade", b"websocket"),
        ("Connection", b"Upgrade"),
        ("Sec-WebSocket-Version", b"13"),
        ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ]
}

#[test]
fn protocol_contract_invalid_extensions_refused_before_negotiation() {
    for offer in [
        "",
        ", ,",
        "a; b=\"c d\"",
        "\"quoted",
        "a; b=\"\"",
        "a; b=\"c",
        "a; b=\"c\\,d\"",
        "a; b=\"c;d\"",
        "a; b=\"c\\\"\"",
        "a; b=\"c\"extra",
        "a; b=",
        "a;",
        "a; =b",
        "a; b=c=d",
        "a, bad offer",
        "a; b=two words",
    ] {
        let wire = request("/", &format!("Sec-WebSocket-Extensions: {offer}"));
        assert_eq!(
            ServerHandshake::from_head(&wire),
            Err(RequestRefusal::MalformedHead),
            "{offer}"
        );
        let mut fields = base_fields();
        fields.push(("Sec-WebSocket-Extensions", offer.as_bytes()));
        fields.push(("Sec-WebSocket-Extensions", offer.as_bytes()));
        assert_eq!(
            ServerHandshake::from_request(&straumr_ws::Method::GET, "/", fields),
            Err(RequestRefusal::MalformedHead),
            "{offer}"
        );
    }
}

#[test]
fn protocol_contract_bodyless_upgrade_cannot_expect_continue() {
    let wire = request("/", "Content-Length: 0\r\nExpect: other, 100-Continue");
    assert_eq!(
        ServerHandshake::from_head(&wire),
        Err(RequestRefusal::UnexpectedBody)
    );
}

#[test]
fn protocol_contract_rejects_ambiguous_switches() {
    let client = ClientHandshake::with_nonce(*b"the sample nonce");
    for (upgrade, extra, rejection) in [
        ("websocket, websocket", "", ResponseRejected::MissingUpgrade),
        ("websocket,", "", ResponseRejected::MissingUpgrade),
        (
            "websocket",
            "Upgrade: WebSocket\r\n",
            ResponseRejected::MissingUpgrade,
        ),
    ] {
        let wire = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: {upgrade}\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n{extra}\r\n"
        );
        assert_eq!(client.verify_head(wire.as_bytes()), Err(rejection));
    }
}

/// A 1xx ends with its head whatever its fields say (RFC 9112 section 6.3),
/// so a `Content-Length` there neither fails the opening nor eats a frame.
#[test]
fn a_content_length_on_an_informational_response_has_no_effect() {
    let client = ClientHandshake::with_nonce(*b"the sample nonce");
    for length in [0, 7] {
        let head = format!(
            "HTTP/1.1 103 Early Hints\r\nContent-Length: {length}\r\n\r\n\
            HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Content-Length: {length}\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        );
        let wire = [head.as_bytes(), b"\x81\x05frame"].concat();
        assert_eq!(
            client.verify_head(&wire),
            Ok(Some((
                straumr_ws::OpeningResponse::Opened { protocol: None },
                head.len()
            )))
        );
    }
}

#[test]
fn protocol_contract_unique_nonempty_offers() {
    for fields in [
        "Sec-WebSocket-Protocol:",
        "Sec-WebSocket-Protocol: , ,",
        "Sec-WebSocket-Protocol: a, b, a",
        "Sec-WebSocket-Protocol: a, b\r\nsec-websocket-protocol: a",
    ] {
        assert_eq!(
            ServerHandshake::from_head(&request("/", fields)),
            Err(RequestRefusal::InvalidProtocol)
        );
    }
    let client = ClientHandshake::with_nonce([3; 16]);
    assert_eq!(
        ClientHandshake::with_nonce([3; 16]).with_protocols(&["a", "b", "a"]),
        Err(ConfigError::DuplicateProtocol(2))
    );
    let mut wire = Vec::new();
    client
        .with_protocols(&["a", "A"])
        .unwrap()
        .write_request("a", "/", &mut wire)
        .unwrap();
    let (request, _) = ServerHandshake::from_head(&wire).unwrap().unwrap();
    assert!(request.protocols().eq(["a", "A"]));
}

#[test]
fn protocol_contract_invalid_host_always_fails_origin_check() {
    for policy in [
        OriginPolicy::same_origin(),
        OriginPolicy::allow(&["https://a"]).unwrap(),
        OriginPolicy::any_origin(),
    ] {
        for host in ["", "a/b", "u@a", "a:65536", "a:", "a:0", "a..", " a", "a\t"] {
            for origin in [None, Some("https://a")] {
                assert!(
                    !policy.permits(origin, host),
                    "{policy:?} {host:?} {origin:?}"
                );
            }
        }
    }
}

/// Valid offers are declined by omitting the field from the response.
#[test]
fn test_server_extension_offers_declined() {
    for offer in [
        &b"permessage-deflate; client_max_window_bits"[..],
        b"permessage-deflate",
        b"a; b=\"c\\d\"; e, f; g = h",
        b"a, ,b; c = \"XYZ\"; d=23",
    ] {
        let mut fields = base_fields();
        fields.push(("Sec-WebSocket-Extensions", offer));
        fields.push(("Sec-WebSocket-Extensions", offer));
        let h = straumr_ws::ServerHandshake::from_request(&straumr_ws::Method::GET, "/", fields)
            .unwrap();
        let policy = straumr_ws::AcceptPolicy::new();
        let decision = policy.check(&h).unwrap();
        assert!(
            decision
                .response_fields()
                .all(|(name, _)| name != "sec-websocket-extensions")
        );
        let mut response = Vec::new();
        let _ = h.accept(&policy, &mut response).unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(!response.contains("extensions"), "{response}");
    }
}

#[test]
fn test_client_verify_unoffered_extension_refused() {
    let client = straumr_ws::ClientHandshake::with_nonce(*b"the sample nonce");
    // Nothing was offered, so not even an empty field may come back.
    for accepted in [&b"permessage-deflate"[..], b"x-unknown; a=1", b"", b", ,"] {
        let fields: [(&str, &[u8]); 4] = [
            ("Upgrade", b"websocket"),
            ("Connection", b"Upgrade"),
            ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ("Sec-WebSocket-Extensions", accepted),
        ];
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, fields),
            Err(straumr_ws::ResponseRejected::UnexpectedExtension)
        );
    }
}

/// An HTTP layer gives the value without the whitespace around it. That is one rule for
/// every field of either head, whatever the field is.
#[test]
fn fields_given_as_parts_have_no_whitespace_around_their_values() {
    let client = ClientHandshake::with_nonce(*b"the sample nonce");
    let answer: Vec<(&str, &[u8])> = vec![
        ("Upgrade", b"websocket"),
        ("Connection", b"Upgrade"),
        ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ("Sec-WebSocket-Extensions", b","),
    ];
    let refused = HttpRule::InvalidHeaderValue;
    for (before, after) in [(" ", ""), ("", "\t")] {
        let pad = |fields: &[(&'static str, &[u8])], at: usize| {
            let (name, value) = fields[at];
            (name, [before.as_bytes(), value, after.as_bytes()].concat())
        };
        for at in 0..answer.len() {
            let (name, value) = pad(&answer, at);
            let mut fields = answer.clone();
            fields[at] = (name, &value);
            assert_eq!(
                client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, fields),
                Err(ResponseRejected::HttpHead(refused)),
                "{name}"
            );
        }
        let request = base_fields();
        for at in 0..request.len() {
            let (name, value) = pad(&request, at);
            let mut fields: Vec<(&str, &[u8])> = request.clone();
            fields[at] = (name, &value);
            assert_eq!(
                ServerHandshake::from_request(&straumr_ws::Method::GET, "/", fields),
                Err(RequestRefusal::HttpHead(refused)),
                "{name}"
            );
        }
    }
}

#[test]
fn test_extra_headers_reserved_and_bad_values_refused() {
    let mut out = Vec::new();
    for (name, value) in [
        ("Host", &b"x"[..]),
        ("connection", b"close"),
        ("pRoXy-AuThOrIzAtIoN", b"Basic xxx"),
        ("Proxy-Connection", b"keep-alive"),
        ("Keep-Alive", b"timeout=5"),
        ("TE", b"trailers"),
        ("Trailer", b"x"),
        ("Expect", b"100-continue"),
        ("SEC-WEBSOCKET-PROTOCOL", b"x"),
        ("Content-Length", b"0"),
        ("bad name", b"x"),
        ("x-ok", b"a\r\nb"),
        ("x-ok", b" padded"),
    ] {
        let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_header(name, value);
        assert_eq!(
            h,
            Err(if matches!(name, "bad name" | "x-ok") {
                ConfigError::InvalidExtraHeader
            } else {
                ConfigError::ReservedHeader
            }),
            "{name}"
        );
    }
    assert!(out.is_empty());
    let (server, _) = straumr_ws::ServerHandshake::from_head(
        b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap()
    .unwrap();
    let decision = AcceptPolicy::new().check(&server).unwrap();
    assert_eq!(
        decision.write_response_with(&[("Sec-WebSocket-Accept", b"x")], &mut out),
        Err(ConfigError::ReservedHeader)
    );
    assert!(out.is_empty());
    decision
        .write_response_with(&[("set-cookie", b"a=b; HttpOnly")], &mut out)
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(text.ends_with("set-cookie: a=b; HttpOnly\r\n\r\n"));
}

#[test]
fn http_upgrade_pairs_the_negotiated_fields_with_policy_limits() {
    use straumr_http_core::{
        FieldSpan, Limits,
        h1::{Parsed, parse_request_head},
    };
    use straumr_ws::Upgrade;

    let mut fields = [FieldSpan::default(); 16];
    let Parsed::Complete { head, .. } =
        parse_request_head(RFC_REQUEST, &Limits::new(), &mut fields).unwrap()
    else {
        panic!("incomplete request");
    };
    let request = head.view();
    assert_eq!(
        AcceptPolicy::new().upgrade(&request, None).unwrap_err(),
        RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin)
    );
    let policy = AcceptPolicy::new()
        .with_origins(OriginPolicy::allow(&["http://example.com"]).unwrap())
        .with_required_protocols(&["superchat", "chat"])
        .unwrap()
        .with_limits(straumr_ws::Limits::new().with_max_message(8192));
    let (response, connection) = policy.upgrade(&request, None).unwrap().into_state();
    assert_eq!(response.status(), 101);
    assert_eq!(response.upgrade_protocol(), Some(b"websocket".as_slice()));
    let mut server = straumr_http_core::h1::ServerConn::new();
    assert_eq!(server.feed(RFC_REQUEST), RFC_REQUEST.len());
    while !matches!(
        server.poll().unwrap(),
        straumr_http_core::h1::ServerEvent::RequestEnd
    ) {}
    let mut wire = Vec::new();
    server.respond(&response, &mut wire).unwrap();
    assert_eq!(wire,b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nsec-websocket-protocol: superchat\r\n\r\n");
    let recovered = Upgrade::recover(Box::new(connection)).unwrap();
    assert_eq!(recovered.limits().max_message(), 8192);
    let wrong = Upgrade::recover(Box::new(straumr_ws::Connection::server())).unwrap_err();
    assert_eq!(wrong, straumr_ws::WrongUpgradeState);
    assert!(Upgrade::recover(Box::new(())).is_err());
    assert!(Upgrade::recover(Box::new(straumr_test_ws::client([7; 32]))).is_err());
}

#[test]
fn shrinking_after_an_interim_response_is_a_sticky_reader_error() {
    use straumr_ws::HeadReadError;

    let client = ClientHandshake::with_nonce([1; 16]);
    let mut reader = client.reader();
    let bytes = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 ";
    assert_eq!(reader.read(bytes), Ok(None));
    assert_eq!(reader.read(&[]), Err(HeadReadError::BufferShrank));
    assert_eq!(reader.read(bytes), Err(HeadReadError::BufferShrank));
    reader.reset();
    assert_eq!(reader.read(bytes), Ok(None));
}

#[test]
fn core_target_rules_apply_to_urls_writers_and_external_headers() {
    let client = ClientHandshake::with_nonce([7; 16]);
    for target in ["/a%zz", "/a%0", "/a%", "/[a]", "/x#f", "/a\\b", "/x?y=|"] {
        let mut out = Vec::new();
        assert_eq!(
            client.write_request("a", target, &mut out),
            Err(ConfigError::InvalidTarget)
        );
        assert!(out.is_empty());
        assert!(straumr_ws::WsUrl::parse(&format!("ws://a{target}")).is_err());
        assert_eq!(
            ServerHandshake::from_request(&straumr_ws::Method::GET, target, base_fields()),
            Err(RequestRefusal::HttpHead(HttpRule::InvalidTarget))
        );
    }
    for status in [0, 99, 600, 999] {
        assert!(straumr_http_core::Status::new(status).is_none());
        let wire = format!("HTTP/1.1 {status:03} Bad\r\n\r\n");
        assert_eq!(
            client.verify_head(wire.as_bytes()),
            Err(ResponseRejected::HttpHead(HttpRule::InvalidStatus))
        );
    }
    for (name, value, expected) in [
        ("Content-Length", &b"00"[..], Ok(())),
        (
            "Content-Length",
            b"00001",
            Err(RequestRefusal::UnexpectedBody),
        ),
        (
            "X",
            b"x\r\nHost: y",
            Err(RequestRefusal::HttpHead(HttpRule::BareCr)),
        ),
        (
            "Host ",
            b"x",
            Err(RequestRefusal::HttpHead(HttpRule::InvalidHeaderName)),
        ),
    ] {
        let mut fields = base_fields();
        fields.push((name, value));
        assert_eq!(
            ServerHandshake::from_request(&straumr_ws::Method::GET, "/", fields).map(|_| ()),
            expected
        );
    }
}

const REQUEST: &str = "GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

fn request(target: &str, extra: &str) -> Vec<u8> {
    let mut head = REQUEST.replacen("/chat", target, 1);
    if !extra.is_empty() {
        head.push_str(extra);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head.into_bytes()
}

#[test]
fn test_server_target_origin_form_only() {
    let url = straumr_ws::WsUrl::parse("ws://a//x%20y").unwrap();
    assert!(!ServerHandshake::accepts_target(url.target()));
    assert!(ServerHandshake::accepts_target("/x%20y"));
    let mut wire = Vec::new();
    ClientHandshake::with_nonce([0; 16])
        .write_request(url.authority(), url.target(), &mut wire)
        .unwrap();
    assert!(wire.starts_with(b"GET //x%20y HTTP/1.1"));
    assert_eq!(
        ServerHandshake::from_head(&wire),
        Err(RequestRefusal::MalformedHead)
    );
    // An absolute-form target carries its own authority, which would
    // override the Host the policy checked.
    let form = RequestRefusal::MalformedHead;
    let syntax = RequestRefusal::HttpHead(HttpRule::InvalidTarget);
    for (target, refusal) in [
        ("http://evil.example/chat", form),
        ("//evil.example/chat", form),
        ("*", syntax),
        ("chat", syntax),
    ] {
        let head = request(target, "");
        assert_eq!(
            ServerHandshake::from_head(&head).err(),
            Some(refusal),
            "{target}"
        );
    }
    assert!(
        ServerHandshake::from_head(&request("/chat?x=1", ""))
            .unwrap()
            .is_some()
    );
}

#[test]
fn test_debug_omits_targets_subprotocols_and_header_values() {
    let (h, _) = ServerHandshake::from_head(&request(
        "/s3cret/chat?token=s3cret",
        "Sec-WebSocket-Protocol: chat, s3cret\r\nCookie: id=s3cret\r\nAuthorization: Bearer s3cret",
    ))
    .unwrap()
    .unwrap();
    let text = format!("{h:?}");
    assert!(
        text.contains("target_bytes: 25") && text.contains("protocols: 2"),
        "{text}"
    );
    assert!(!text.contains("s3cret"), "{text}");

    let c = ClientHandshake::with_nonce([7; 16])
        .with_header("Authorization", b"Bearer s3cret")
        .unwrap()
        .with_header("Cookie", b"id=s3cret")
        .unwrap()
        .with_protocols(&["chat", "s3cret"])
        .unwrap();
    let text = format!("{c:?}");
    assert!(
        text.contains("Authorization") && !text.contains("s3cret"),
        "{text}"
    );
}

#[test]
fn test_head_reader_error_sticky_until_reset() {
    // After an error the reader must not resume scanning mid-stream and
    // parse what follows as a fresh head.
    let mut reader = HeadReader::new();
    let bad = request("http://evil.example/", "");
    assert_eq!(
        reader.server(&bad).err(),
        Some(straumr_ws::HeadReadError::Rejected(
            RequestRefusal::MalformedHead
        ))
    );
    let good = request("/chat", "");
    assert_eq!(
        reader.server(&good).err(),
        Some(straumr_ws::HeadReadError::Rejected(
            RequestRefusal::MalformedHead
        ))
    );
    reader.reset();
    assert!(reader.server(&good).unwrap().is_some());
}

/// A client fails a response whose `Upgrade` names more than
/// `websocket` (RFC 6455 section 4.1).
#[test]
fn test_client_upgrade_must_be_websocket_alone() {
    let client = ClientHandshake::with_nonce(*b"the sample nonce");
    let fields = |upgrade: &'static [u8]| {
        [
            ("Upgrade", upgrade),
            ("Connection", &b"Upgrade"[..]),
            ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ]
    };
    assert_eq!(
        client.verify(
            straumr_http_core::status::SWITCHING_PROTOCOLS,
            fields(b"WebSocket")
        ),
        Ok(Some(straumr_ws::OpeningResponse::Opened { protocol: None }))
    );
    assert_eq!(
        client.verify(
            straumr_http_core::status::SWITCHING_PROTOCOLS,
            fields(b"websocket, h2c")
        ),
        Err(ResponseRejected::MissingUpgrade)
    );
}

#[test]
fn test_driver_opening_debug_omits_wire_values() {
    let prepared = || {
        ClientHandshake::with_nonce(*b"the sample nonce")
            .with_origin("https://private.example")
            .unwrap()
            .with_protocols(&["token42"])
            .unwrap()
    };
    let client = prepared();
    let mut opening = straumr_ws::ClientOpening::new(
        prepared(),
        straumr_ws::Destination::new("private.example", "/").unwrap(),
    )
    .unwrap();
    let policy = AcceptPolicy::new().with_protocols(&["token42"]).unwrap();
    let accepted = straumr_ws::Acceptor::with_policy(policy.clone())
        .accept(opening.request())
        .unwrap()
        .unwrap()
        .buffered();
    assert_eq!(accepted.handshake.selected_protocol(), Some("token42"));
    let decision = policy.check(&accepted.handshake).unwrap();
    let (answer, _) = client.verify_head(&accepted.response).unwrap().unwrap();
    let opened = opening.feed(&accepted.response).unwrap().unwrap();
    assert_eq!(opened.protocol.as_deref(), Some("token42"));
    for text in [
        format!("{client:?}"),
        format!("{accepted:?}"),
        format!(
            "{:?} {:#?}",
            accepted.handshake.accept_key(),
            accepted.handshake.accept_key()
        ),
        format!("{decision:?}"),
        format!("{:?}", decision.response_fields()),
        format!("{answer:?}"),
        format!("{opened:?}"),
        format!("{:?}", opened.protocol),
    ] {
        for value in [
            "private.example",
            "token42",
            client.key(),
            accepted.handshake.accept_key().as_str(),
        ] {
            assert!(!text.contains(value), "{text}");
        }
        assert!(
            !text.contains(&format!("{:?}", accepted.response)),
            "{text}"
        );
        assert!(
            !text.contains(&format!("{:?}", accepted.handshake.accept_key().as_bytes())),
            "{text}"
        );
    }
}

#[test]
fn test_accepted_request_preserves_server_preference() {
    let mut wire = Vec::new();
    ClientHandshake::with_nonce([0; 16])
        .with_protocols(&["a", "b"])
        .unwrap()
        .write_request("a", "/", &mut wire)
        .unwrap();
    let policy = AcceptPolicy::new().with_protocols(&["b", "a"]).unwrap();
    let accepted = straumr_ws::Acceptor::with_policy(policy)
        .accept(&wire)
        .unwrap()
        .unwrap();
    assert_eq!(accepted.handshake.protocols().next(), Some("a"));
    assert_eq!(accepted.handshake.selected_protocol(), Some("b"));
}

#[test]
fn test_configuration_entries_are_indexed_and_redacted() {
    let errors = [
        AcceptPolicy::new()
            .with_hosts(&["a", "private host"])
            .unwrap_err(),
        straumr_ws::OriginPolicy::allow(&["https://a", "private origin"]).unwrap_err(),
        AcceptPolicy::new()
            .with_protocols(&["a", "private token"])
            .unwrap_err(),
    ];
    assert_eq!(
        errors,
        [
            ConfigError::HostEntry(1),
            ConfigError::OriginEntry(1),
            ConfigError::InvalidProtocol(1)
        ]
    );
    for error in errors {
        let text = error.to_string();
        assert!(text.contains("index 1"));
        assert!(!text.contains("private"));
    }
}

#[test]
fn test_server_opening_borrows_large_suffix_only_from_final_chunk() {
    let mut strict = straumr_ws::ServerOpening::new(AcceptPolicy::new());
    for bytes in [RFC_REQUEST, &[][..]] {
        assert!(matches!(
            strict.feed(bytes),
            Err(straumr_ws::HeadReadError::Rejected(RequestRefusal::Policy(
                straumr_ws::PolicyRefusal::Origin
            )))
        ));
    }
    let policy = AcceptPolicy::new()
        .with_origins(straumr_ws::OriginPolicy::allow(&["http://example.com"]).unwrap());
    let mut opening = straumr_ws::ServerOpening::new(policy);
    let (last, head) = RFC_REQUEST.split_last().unwrap();
    for byte in head {
        assert!(opening.feed(std::slice::from_ref(byte)).unwrap().is_none());
    }
    let mut chunk = vec![0; AcceptPolicy::DEFAULT_MAX_REQUEST_HEAD * 2];
    chunk[0] = *last;
    let accepted = opening.feed(&chunk).unwrap().unwrap();
    assert_eq!(accepted.leftover.as_ptr(), chunk[1..].as_ptr());
    assert_eq!(accepted.leftover.len(), chunk.len() - 1);
    assert!(matches!(
        opening.feed(&[]),
        Err(straumr_ws::HeadReadError::Accepted)
    ));
}
