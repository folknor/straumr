//! The opening handshake end to end: request and response heads as raw
//! bytes (the standalone path), the `(name, value)` path that composes with
//! an HTTP layer, the facts a server needs for its policy (Origin, Host,
//! target), refusals, and RFC 6455's own example.

use proptest::prelude::*;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, HandshakeError, OriginPolicy, ServerHandshake, accept_key,
};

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
        b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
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
    let from_pairs = ServerHandshake::from_request("GET", "/chat", headers).unwrap();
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
            Err(HandshakeError::InvalidOrigin),
            "{bad:?}"
        );
    }
}

#[test]
fn test_host_missing_or_repeated_refused() {
    assert_eq!(
        ServerHandshake::from_head(&request_with("", "host")),
        Err(HandshakeError::InvalidHost)
    );
    assert_eq!(
        ServerHandshake::from_head(&request_with("Host: other\r\n", "")),
        Err(HandshakeError::InvalidHost)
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
        b"\r\nGET /chat HTTP/1.1\r\nHost: a\r\n\r\n",
    ] {
        assert_eq!(
            ServerHandshake::from_head(bad),
            Err(HandshakeError::MalformedHead),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    // A bare LF is refused as soon as it arrives, not after 16 KiB.
    assert_eq!(
        ServerHandshake::from_head(b"GET / HTTP/1.1\n"),
        Err(HandshakeError::MalformedHead)
    );
}

#[test]
fn test_head_over_budget_refused_431() {
    let mut big = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    big.resize(ServerHandshake::MAX_HEAD, b'p');
    assert_eq!(
        ServerHandshake::from_head(&big),
        Err(HandshakeError::HeadTooLarge)
    );
    assert_eq!(HandshakeError::HeadTooLarge.status(), 431);
    big.truncate(ServerHandshake::MAX_HEAD - 1);
    assert_eq!(ServerHandshake::from_head(&big), Ok(None));
}

#[test]
fn test_refusal_each_status_written() {
    let mut out = Vec::new();
    HandshakeError::UnsupportedVersion.write_response(&mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 426 Upgrade Required\r\nsec-websocket-version: 13\r\n\
content-length: 0\r\nconnection: close\r\n\r\n"
    );
    out.clear();
    HandshakeError::InvalidKey.write_response(&mut out);
    assert_eq!(
        out,
        b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    out.clear();
    HandshakeError::HeadTooLarge.write_response(&mut out);
    assert!(out.starts_with(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"));
}

#[test]
fn test_client_handshake_raw_heads_round_trip() {
    let client = ClientHandshake::with_nonce(*b"the sample nonce")
        .with_protocols(&["chat", "superchat"])
        .with_origin("http://example.com");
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
    let (verified, head_len) = client.verify_head(&response).unwrap().unwrap();
    assert_eq!(verified.protocol, Some("superchat"));
    assert_eq!(&response[head_len..], [0x81, 0x00]);
    for cut in 0..head_len {
        assert_eq!(client.verify_head(&response[..cut]), Ok(None));
    }
}

#[test]
fn test_client_verify_head_bad_responses_refused() {
    let client = ClientHandshake::with_nonce([1; 16]);
    assert_eq!(
        client.verify_head(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n"),
        Err(HandshakeError::NotSwitching(403))
    );
    assert_eq!(
        client.verify_head(b"HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"),
        Err(HandshakeError::AcceptMismatch)
    );
    assert_eq!(
        client.verify_head(b"HTTP/1.0 101 OK\r\n\r\n"),
        Err(HandshakeError::MalformedHead)
    );
    assert_eq!(
        client.verify_head(b"HTTP/1.1 1O1 OK\r\n\r\n"),
        Err(HandshakeError::MalformedHead)
    );
    let mut out = Vec::new();
    assert_eq!(
        ClientHandshake::with_nonce([0; 16])
            .with_origin("http://a b")
            .write_request("a", "/", &mut out),
        Err(HandshakeError::InvalidRequest)
    );
    assert!(out.is_empty());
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
            Err(HandshakeError::InvalidKey)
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
    #![proptest_config(ProptestConfig::with_cases(2048))]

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
            client.verify_head(&response).map(|r| r.map(|(v, len)| (v.protocol, len))),
            Ok(Some((None, response.len())))
        );
    }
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

/// Every offer is declined, by an answer that does not mention it: what
/// OkHttp (the ntfy app) and browsers offer, and nonsense.
#[test]
fn test_server_extension_offers_declined() {
    for offer in [
        &b"permessage-deflate; client_max_window_bits"[..],
        b"permessage-deflate",
        b"a; b=\"c d\"",
        b"\"quoted",
        b"",
    ] {
        let mut fields = base_fields();
        fields.push(("Sec-WebSocket-Extensions", offer));
        fields.push(("Sec-WebSocket-Extensions", offer));
        let h = straumr_ws::ServerHandshake::from_request("GET", "/", fields).unwrap();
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
    for accepted in [&b"permessage-deflate"[..], b"x-unknown; a=1", b"", b" , "] {
        let fields: [(&str, &[u8]); 4] = [
            ("Upgrade", b"websocket"),
            ("Connection", b"Upgrade"),
            ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ("Sec-WebSocket-Extensions", accepted),
        ];
        assert_eq!(
            client.verify(101, fields),
            Err(straumr_ws::HandshakeError::UnexpectedExtension)
        );
    }
}

#[test]
fn test_extra_headers_reserved_and_bad_values_refused() {
    let mut out = Vec::new();
    for (name, value) in [
        ("Host", &b"x"[..]),
        ("connection", b"close"),
        ("SEC-WEBSOCKET-PROTOCOL", b"x"),
        ("Content-Length", b"0"),
        ("bad name", b"x"),
        ("x-ok", b"a\r\nb"),
        ("x-ok", b" padded"),
    ] {
        let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_header(name, value);
        assert_eq!(
            h.write_request("a", "/", &mut out),
            Err(straumr_ws::HandshakeError::InvalidExtraHeader),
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
        Err(straumr_ws::HandshakeError::InvalidExtraHeader)
    );
    assert!(out.is_empty());
    decision
        .write_response_with(&[("set-cookie", b"a=b; HttpOnly")], &mut out)
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(text.ends_with("set-cookie: a=b; HttpOnly\r\n\r\n"));
}
