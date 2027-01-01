//! The heads of an opening and what is decided by them. The targets are ws-net's, adapted.

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, ClientOpening, Destination, Fed, NotOpened, OriginPolicy,
    RequestRefusal, ServerHandshake, ServerOpening,
};

use crate::url;

/// An opening agrees with the reader of whole heads, however the head is cut.
fn server_head(data: &[u8], marks: &mut Marks) {
    let Some((&step, bytes)) = data.split_first() else {
        return;
    };
    let step = usize::from(step % 32) + 1;
    let mut opening = ServerOpening::new();
    let mut end = 0;
    let got = loop {
        straumr_fuzz_engine::turn();
        let piece = &bytes[end..(end + step).min(bytes.len())];
        end += piece.len();
        match opening.feed(piece) {
            Ok(Fed::More(_)) if end == bytes.len() => break Ok(None),
            Ok(Fed::More(more)) => opening = more,
            Ok(Fed::Done(requested)) => break Ok(Some((requested, piece.len()))),
            Err(refused) => break Err(refused),
        }
    };
    let whole = ServerHandshake::from_head(&bytes[..end]);
    let (requested, last) = match got {
        Ok(None) => return assert_eq!(whole, Ok(None)),
        Err(refused) => return assert_eq!(whole, Err(refused)),
        Ok(Some(found)) => found,
    };
    let (h, len) = whole.unwrap().unwrap();
    assert!(requested.handshake() == &h);
    assert!(len <= end && !h.host().is_empty());
    marks.reached("request");
    let accepted = requested.accept(&AcceptPolicy::new());
    assert_eq!(accepted.is_ok(), AcceptPolicy::new().check(&h).is_ok());
    if let Ok(accepted) = accepted {
        assert!(accepted.leftover.len() < last);
        assert_eq!(accepted.leftover, &bytes[len..end]);
        marks.reached("accepted");
    }
}

fn client_head(data: &[u8], marks: &mut Marks) {
    let handshake = || {
        ClientHandshake::with_nonce(*b"the sample nonce")
            .with_protocols(&["chat", "v2"])
            .unwrap()
    };
    let client = handshake();
    let one_shot = client.verify_head(data);
    let opening = ClientOpening::new(handshake(), Destination::new("a", "/").unwrap()).unwrap();
    // The first byte tells where it is cut, whatever else it is.
    let cut = usize::from(data.first().copied().unwrap_or(0)).min(data.len());
    let fed = match opening.feed(&data[..cut]) {
        Ok(Fed::More(more)) => more.feed(&data[cut..]).map(|fed| (fed.done(), data.len())),
        other => other.map(|fed| (fed.done(), cut)),
    };
    match (&one_shot, fed) {
        (Ok(None), Ok((None, _))) => {}
        (Ok(Some((answer, len))), Ok((Some(opened), end))) => {
            let straumr_ws::OpeningResponse::Opened { protocol } = answer else {
                panic!("opened by a refusal")
            };
            assert_eq!(opened.protocol.as_ref(), protocol.as_ref());
            assert_eq!(opened.leftover, &data[*len..end]);
        }
        (Ok(Some((answer, _))), Err(NotOpened::Refused(refusal))) => {
            assert_eq!(answer, &straumr_ws::OpeningResponse::Refused(refusal));
        }
        (Err(whole), Err(NotOpened::Response(cut))) => assert_eq!(*whole, cut),
        (whole, cut) => panic!("{whole:?} {cut:?}"),
    }
    if let Ok(Some((straumr_ws::OpeningResponse::Opened { protocol }, len))) = one_shot {
        assert!(protocol.as_deref().is_none_or(|p| p == "chat" || p == "v2"));
        let start = data[..len - 4]
            .windows(4)
            .rposition(|w| w == b"\r\n\r\n")
            .map_or(0, |i| i + 4);
        let text = String::from_utf8_lossy(&data[start..len]);
        assert!(text.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(
            !text
                .to_ascii_lowercase()
                .contains("\r\nsec-websocket-extensions:")
        );
        marks.reached("opened");
    }
}

/// Only web origins are let in, and an entry of the list always is, unless the
/// Host is one that no policy accepts.
fn origin_policy(data: &[u8], marks: &mut Marks) {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '\n');
    let entry = parts.next().unwrap_or("");
    let origin = parts.next();
    let host = parts.next().unwrap_or("");
    let web = origin.is_none_or(|o| {
        let lower = o.to_ascii_lowercase();
        lower.starts_with("http://") || lower.starts_with("https://")
    });
    assert!(web || !OriginPolicy::same_origin().permits(origin, host));
    let valid_host = OriginPolicy::any_origin().permits(None, host);
    assert_eq!(
        valid_host,
        OriginPolicy::any_origin().permits(origin, host),
        "{host:?}"
    );
    // Whitespace belongs to the field, not to its value.
    assert!(
        !valid_host || !host.contains(char::is_whitespace),
        "{host:?}"
    );
    assert!(!valid_host || !host.ends_with(':'), "{host:?}");
    let web = web && origin.is_none_or(|o| !o.contains(char::is_whitespace));
    assert!(web || !OriginPolicy::same_origin().permits(origin, host));
    assert!(valid_host || !OriginPolicy::same_origin().permits(origin, host));
    if let Ok(list) = OriginPolicy::allow(&[entry]) {
        let permitted = list.permits(origin, host);
        assert!((web && valid_host) || !permitted);
        // Whoever says nothing about the origin is no browser.
        if permitted && origin.is_some() {
            marks.reached("permitted");
        }
        assert!(
            permitted || !valid_host || origin != Some(entry),
            "{entry:?}"
        );
    }
}

/// A key is accepted exactly when it is the base64 of 16 bytes.
fn handshake_key(data: &[u8], marks: &mut Marks) {
    let fields = [
        ("Host", &b"a"[..]),
        ("Upgrade", b"websocket"),
        ("Connection", b"Upgrade"),
        ("Sec-WebSocket-Version", b"13"),
        ("Sec-WebSocket-Key", data),
    ];
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let value = |c: &u8| alphabet.iter().position(|a| a == c);
    // 22 characters carry 132 bits: the last four must be zero.
    let canonical = data.len() == 24
        && data.ends_with(b"==")
        && data[..22].iter().all(|c| value(c).is_some())
        && value(&data[21]).is_some_and(|v| v % 16 == 0);
    // The HTTP adapter rejects malformed field values before the key check.
    let bad_byte = data.iter().find(|&&b| (b < 32 && b != b'\t') || b == 127);
    let padded =
        matches!(data.first(), Some(b' ' | b'\t')) || matches!(data.last(), Some(b' ' | b'\t'));
    let expected = if canonical {
        Ok(())
    } else if !padded && bad_byte == Some(&b'\r') {
        Err(RequestRefusal::HttpHead(straumr_ws::HttpRule::BareCr))
    } else if padded || bad_byte.is_some() {
        Err(RequestRefusal::HttpHead(
            straumr_ws::HttpRule::InvalidHeaderValue,
        ))
    } else {
        Err(RequestRefusal::InvalidKey)
    };
    assert_eq!(
        ServerHandshake::from_request(&straumr_ws::Method::GET, "/", fields).map(|_| ()),
        expected
    );
    if canonical {
        marks.reached("key");
    }
}

const REQUEST: &[u8] = b"\x07GET /chat HTTP/1.1\r\nHost: a.example:80\r\nUpgrade: websocket\r\n\
    Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Origin: http://a.example\r\nSec-WebSocket-Protocol: chat, v2\r\nSec-WebSocket-Version: 13\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
    Sec-WebSocket-Protocol: chat\r\n\r\n";

pub const WORDS: &[&[u8]] = &[
    b"\r\n",
    b"\r\n\r\n",
    b": ",
    b",",
    b"\"",
    b"[::1]",
    b"Content-Length: 0\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Sec-WebSocket-Extensions: permessage-deflate\r\n",
    b"Upgrade: websocket\r\n",
    b"Connection: Upgrade\r\n",
    b"Host: a\r\n",
];

pub const TARGETS: &[Target] = &[
    Target {
        name: "server_head",
        run: server_head,
        words: WORDS,
        seeds: || vec![Seed::new("request", REQUEST, &["request", "accepted"])],
        mutate: None,
    },
    Target {
        name: "client_head",
        run: client_head,
        words: WORDS,
        seeds: || vec![Seed::new("response", RESPONSE, &["opened"])],
        mutate: None,
    },
    Target {
        name: "origin_policy",
        run: origin_policy,
        words: url::WORDS,
        seeds: || {
            let listed = b"https://a.example\nhttps://a.example\na.example";
            vec![Seed::new("listed", listed, &["permitted"])]
        },
        mutate: None,
    },
    Target {
        name: "handshake_key",
        run: handshake_key,
        words: &[b"==", b"="],
        seeds: || vec![Seed::new("RFC 6455", b"dGhlIHNhbXBsZSBub25jZQ==", &["key"])],
        mutate: None,
    },
];
