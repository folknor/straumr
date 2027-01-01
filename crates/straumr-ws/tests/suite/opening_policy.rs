use crate::common;
use straumr_ws::{
    AcceptPolicy, OriginPolicy, RequestRefusal, ServerHandshake, ServerOpening, SubprotocolFault,
};

fn accept(wire: &[u8]) -> Result<Option<straumr_ws::Accepted<'_>>, RequestRefusal> {
    common::accept(&AcceptPolicy::new(), wire)
}

trait ReplaceHost {
    fn replace_host(&self, host: &str) -> Vec<u8>;
}

impl ReplaceHost for Vec<u8> {
    fn replace_host(&self, host: &str) -> Vec<u8> {
        String::from_utf8_lossy(self)
            .replace("Host: chat.example", &format!("Host: {host}"))
            .into_bytes()
    }
}

fn request(extra: &str) -> Vec<u8> {
    format!(
        "GET /chat HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
    .into_bytes()
}

// T-1: cross-site WebSocket hijacking.

#[test]
fn test_attack_cswsh_foreign_origin_refused_403() {
    let wire = request("Origin: https://evil.example\r\n");
    let refused = accept(&wire).unwrap_err();
    assert_eq!(
        refused,
        RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin)
    );
    assert_eq!(refused.status(), 403);
    let mut out = Vec::new();
    refused.write_response(&mut out);
    assert!(out.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert!(out.ends_with(b"content-length: 0\r\nconnection: close\r\n\r\n"));
}

#[test]
fn test_attack_cswsh_lookalike_origins_refused() {
    for origin in [
        "https://chat.example.evil.net",
        "https://evilchat.example",
        "https://chat.example@evil.net",
        "https://chat.example:8443",
        "null",
        "https://chat.example/path",
        "https://chat.example/",
    ] {
        let wire = request(&format!("Origin: {origin}\r\n"));
        assert_eq!(
            accept(&wire).unwrap_err(),
            RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin),
            "{origin}"
        );
    }
}

#[test]
fn test_attack_cswsh_same_origin_forms_accepted() {
    for origin in [
        "https://chat.example",
        "HTTPS://CHAT.EXAMPLE",
        "https://chat.example:443",
    ] {
        let wire = request(&format!("Origin: {origin}\r\n"));
        assert!(accept(&wire).unwrap().is_some(), "{origin}");
    }
    // No Origin: not a browser, so no ambient credentials; accepted by the
    // default policy, refused when the policy says so.
    assert!(accept(&request("")).unwrap().is_some());
    let strict = AcceptPolicy::new().with_origins(OriginPolicy::same_origin().allow_missing(false));
    assert_eq!(
        common::accept(&strict, &request("")).unwrap_err(),
        RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin)
    );
}

#[test]
fn test_attack_cswsh_two_origins_refused() {
    let wire = request("Origin: https://chat.example\r\nOrigin: https://evil.example\r\n");
    assert_eq!(accept(&wire).unwrap_err(), RequestRefusal::RepeatedOrigin);
}

// T-3: request smuggling through a body on the upgrade request.

#[test]
fn test_attack_smuggled_body_refused_400() {
    use RequestRefusal::{HttpHead, UnexpectedBody};
    use straumr_ws::HttpRule;
    let duplicate = HttpHead(HttpRule::DuplicateContentLength);
    for (extra, expected) in [
        ("Content-Length: 5\r\n", UnexpectedBody),
        ("Transfer-Encoding: chunked\r\n", UnexpectedBody),
        ("Content-Length: 0\r\nContent-Length: 5\r\n", duplicate),
        ("Content-Length: 0\r\nContent-Length: 00\r\n", duplicate),
        (
            "Content-Length: 00\r\nTransfer-Encoding: chunked\r\n",
            HttpHead(HttpRule::ConflictingFraming),
        ),
        ("Content-Length: 01\r\n", UnexpectedBody),
        (
            "Content-Length: 0, 0\r\n",
            HttpHead(HttpRule::InvalidContentLength),
        ),
        (
            "transfer-encoding: identity\r\n",
            HttpHead(HttpRule::InvalidTransferEncoding),
        ),
    ] {
        let refused = ServerHandshake::from_head(&request(extra)).unwrap_err();
        assert_eq!(refused, expected, "{extra:?}");
        assert_eq!(refused.status(), 400);
    }
    let fields = [
        ("Host", &b"chat.example"[..]),
        ("Upgrade", b"websocket"),
        ("Connection", b"Upgrade"),
        ("Sec-WebSocket-Version", b"13"),
        ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ("Transfer-Encoding", b"chunked"),
    ];
    assert_eq!(
        ServerHandshake::from_request(&straumr_ws::Method::GET, "/", fields),
        Err(RequestRefusal::UnexpectedBody)
    );
}

#[test]
fn test_attack_smuggled_body_zero_length_accepted() {
    for zero in ["0", "00", "000000000000000000000000"] {
        let wire = request(&format!("Content-Length: {zero}\r\n"));
        let (_, len) = ServerHandshake::from_head(&wire).unwrap().unwrap();
        assert_eq!(len, wire.len());
    }
}

// T-4: algorithmic complexity in the head reader.

#[test]
fn test_attack_slow_head_bytewise_matches_one_shot() {
    let mut wire =
        request(&"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n".repeat(200));
    wire.extend_from_slice(b"\x81\x80\x00\x00\x00\x00");
    let (one_shot, len) = ServerHandshake::from_head(&wire).unwrap().unwrap();
    let mut opening = ServerOpening::new();
    for byte in wire[..len - 1].chunks(1) {
        opening = common::more(opening.feed(byte).unwrap());
    }
    let requested = opening.feed(&wire[len - 1..]).unwrap().done().unwrap();
    assert!(requested.handshake() == &one_shot);
    let accepted = requested.accept(&AcceptPolicy::new()).unwrap();
    assert_eq!(accepted.leftover, &wire[len..]);
}

#[test]
fn test_attack_slow_head_oversized_refused_431() {
    // 16 KiB with no blank line, one byte per read.
    let mut wire = b"GET / HTTP/1.1\r\n".to_vec();
    while wire.len() < straumr_ws::ServerOpening::DEFAULT_MAX_REQUEST_HEAD {
        wire.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    let mut opening = ServerOpening::new();
    let mut read = 0;
    let refused = loop {
        match opening.feed(&wire[read..=read]) {
            Ok(fed) => opening = common::more(fed),
            Err(refused) => break refused,
        }
        read += 1;
    };
    assert_eq!(
        read,
        straumr_ws::ServerOpening::DEFAULT_MAX_REQUEST_HEAD - 1
    );
    assert!(matches!(refused, RequestRefusal::HeadTooLarge(_)));
}

// T-2: DNS rebinding.

#[test]
fn test_attack_dns_rebinding_foreign_host_refused_403() {
    let policy = AcceptPolicy::new()
        .with_origins(OriginPolicy::any_origin())
        .with_hosts(&["chat.example"])
        .unwrap();
    let wire = request("").replace_host("attacker.example");
    let e = common::accept(&policy, &wire).unwrap_err();
    assert_eq!(
        (e, e.status()),
        (
            RequestRefusal::Policy(straumr_ws::PolicyRefusal::Host),
            straumr_http_core::RefusalStatus::FORBIDDEN
        )
    );
}

// T-5: header flood.

#[test]
fn test_attack_header_flood_refused() {
    let many: String = (0..1000)
        .map(|i| format!("Sec-WebSocket-Protocol: {i}\r\n"))
        .take(ServerHandshake::MAX_PROTOCOLS + 36)
        .collect();
    assert_eq!(
        accept(&request(&many)).unwrap_err(),
        RequestRefusal::InvalidProtocol(SubprotocolFault::TooMany {
            count: ServerHandshake::MAX_PROTOCOLS + 1,
            limit: ServerHandshake::MAX_PROTOCOLS
        })
    );
    // Offers are ignored, so only the head's budget bounds them.
    let offers = "Sec-WebSocket-Extensions: e\r\n".repeat(1000);
    assert!(matches!(
        accept(&request(&offers)).unwrap_err(),
        RequestRefusal::HeadTooLarge(_)
    ));
    let huge = format!(
        "X-Pad: {}\r\n",
        "a".repeat(straumr_ws::ServerOpening::DEFAULT_MAX_REQUEST_HEAD)
    );
    assert!(matches!(
        accept(&request(&huge)).unwrap_err(),
        RequestRefusal::HeadTooLarge(_)
    ));
}
