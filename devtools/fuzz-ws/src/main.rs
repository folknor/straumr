//! `straumr-ws-fuzz TARGET SECONDS [SEED]`, or `replay TARGET FILE`.
//!
//! The targets up to the differential one are ws-net's, adapted.

mod drivers;
mod line;
mod losses;
mod openings;
mod pump;

#[path = "../../../crates/straumr-ws/tests/common/masks.rs"]
mod masks;

use straumr_fuzz_engine::{Marks, Seed, Target};

use std::{
    io::{self, Read, Write},
    time::Duration,
};

use straumr_ws::{
    AcceptPolicy, ClientHandshake, CloseCode, Connection, Event, HeadReadError, HeadReader,
    Keepalive, Limits, Millis, OriginPolicy, PreparedMessage, RequestRefusal, ServerHandshake,
    State, WsError, WsUrl, frame::FrameHeader,
};

/// Every header that decodes encodes to the same bytes, and every prefix of it
/// asks for more.
fn frame_header(data: &[u8], marks: &mut Marks) {
    if let Ok(Some((header, len))) = FrameHeader::decode(data) {
        let mut out = Vec::new();
        header.encode(&mut out).expect("an accepted header encodes");
        assert_eq!(out, &data[..len]);
        assert_eq!(header.encoded_len(), len);
        for cut in 0..len {
            assert!(matches!(FrameHeader::decode(&data[..cut]), Ok(None)));
        }
        marks.reached("header");
    }
}

#[derive(Debug, PartialEq)]
enum Seen {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, String)>),
    Error(WsError),
}

impl Seen {
    fn is_message(&self) -> bool {
        matches!(self, Self::Text(_) | Self::Binary(_))
    }
}

/// Feeds `pieces`, polling between, with the output drained after each event.
fn run(conn: &mut Connection, pieces: &[&[u8]], all: bool) -> (Vec<Seen>, Vec<u8>) {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        loop {
            let n = if all {
                conn.feed_all(rest);
                rest.len()
            } else {
                conn.feed(rest)
            };
            rest = &rest[n..];
            loop {
                let event = match conn.poll() {
                    Ok(Event::Text(t)) => Seen::Text(t.to_string()),
                    Ok(Event::Binary(b)) => Seen::Binary(b.to_vec()),
                    Ok(Event::Ping(p)) => Seen::Ping(p.to_vec()),
                    Ok(Event::Pong(p)) => Seen::Pong(p.to_vec()),
                    Ok(Event::Close(c)) => {
                        Seen::Close(c.map(|f| (f.code.as_u16(), f.reason.to_string())))
                    }
                    Ok(_) => break,
                    Err(e) => Seen::Error(e),
                };
                seen.push(event);
                out.extend_from_slice(conn.output());
                conn.advance_output(usize::MAX);
            }
            if rest.is_empty() || n == 0 {
                break;
            }
        }
    }
    out.extend_from_slice(conn.output());
    conn.advance_output(usize::MAX);
    (seen, out)
}

/// The same events and output however the input is cut, whole frames out, and
/// memory within the budgets.
fn connection(data: &[u8], marks: &mut Marks, make: fn(u8) -> Connection) {
    let Some((&select, data)) = data.split_first() else {
        return;
    };
    let limits = match select % 3 {
        0 => Limits::new()
            .try_with_max_frame(200)
            .unwrap()
            .with_max_message(500)
            .with_max_output(300)
            .try_with_input_buffer(256)
            .unwrap()
            .with_retain(0),
        1 => Limits::new(),
        _ => Limits::new()
            .try_with_max_frame(u64::MAX)
            .unwrap()
            .with_max_message(u64::MAX)
            .with_max_output(u64::MAX),
    };
    let make = || make(select).with_limits(limits);
    let mut pieces = Vec::new();
    let mut rest = data;
    let mut i = 0;
    while !rest.is_empty() {
        let size = (usize::from(data[i % data.len()]) % 64 + 1).min(rest.len());
        let (piece, tail) = rest.split_at(size);
        pieces.push(piece);
        rest = tail;
        i += 1;
    }
    let mut conn = make();
    let whole = run(&mut conn, &[data], false);
    assert_eq!(whole, run(&mut make(), &pieces, false), "in pieces");
    assert_eq!(whole, run(&mut make(), &[data], true), "feed_all");
    assert_eq!(whole, run(&mut make(), &pieces, true), "feed_all in pieces");
    if whole.0.iter().any(Seen::is_message) {
        marks.reached("message");
    }
    let mut out = &whole.1[..];
    while !out.is_empty() {
        let (h, n) = FrameHeader::decode(out).unwrap().expect("whole frames");
        out = &out[n + usize::try_from(h.payload_len).unwrap()..];
        marks.reached("answer");
    }
    if select % 3 == 0 {
        assert!(conn.memory_in_use() as u64 <= 256 + 500 + 300 + Limits::CONTROL_HEADROOM + 4096);
    }
}

fn connection_server(data: &[u8], marks: &mut Marks) {
    connection(data, marks, |_| Connection::server());
}

fn connection_client(data: &[u8], marks: &mut Marks) {
    connection(data, marks, |select| masks::client([select; 32]));
}

/// A sequence of calls, input, and ticks: a refused call changes nothing, the
/// state only moves forward, and the output stays within its budget.
fn connection_api(data: &[u8], marks: &mut Marks) {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let rank = |s: State| match s {
        State::Open => 0,
        State::Closing => 1,
        _ => 2,
    };
    let limits = Limits::new()
        .with_max_output(u64::from(first) * 16)
        .try_with_send_frame(130)
        .unwrap();
    let keepalive = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_millis(50)).unwrap())
        .with_idle_timeout(Duration::from_millis(400))
        .with_message_timeout(Duration::from_millis(200));
    let mut conn = if first & 1 == 0 {
        Connection::server()
    } else {
        masks::client([first; 32])
    }
    .with_limits(limits)
    .with_keepalive(keepalive);
    let prepared = PreparedMessage::text("prepared");
    let mut now = 0u64;
    let mut last = conn.state();
    while let Some((&op, tail)) = rest.split_first() {
        let n = usize::from(tail.first().copied().unwrap_or(0)) % 141;
        let (arg, after) = tail.split_at(n.min(tail.len()));
        rest = after;
        let before_out = conn.output().to_vec();
        let before_state = conn.state();
        let result: Result<(), WsError> = match op % 14 {
            0 => conn.send_text(&String::from_utf8_lossy(arg)),
            1 => conn.send_binary(arg),
            2 => conn.send_text_fragment("frag", op & 0x80 != 0),
            3 => conn.send_binary_fragment(arg, op & 0x80 != 0),
            4 => conn.send_ping(arg),
            5 => conn.send_pong(arg),
            6 => conn.close(CloseCode::new(u16::from(op) * 37 + 990), "bye"),
            7 => conn.send_prepared(&prepared),
            8 => {
                if op & 0x80 != 0 {
                    conn.feed_all(arg);
                } else {
                    let _outcome = conn.feed(arg);
                }
                conn.poll().map(drop)
            }
            9 => {
                now += u64::from(op);
                conn.on_time(Millis(now)).map(drop)
            }
            10 => {
                conn.advance_output(n);
                Ok(())
            }
            11 => {
                conn.release_memory();
                Ok(())
            }
            12 => {
                let _ = conn.detach_message(&mut Vec::new());
                Ok(())
            }
            _ => {
                if op & 0x40 != 0 {
                    conn.wipe();
                }
                Ok(())
            }
        };
        if result.is_ok() && conn.output().len() > before_out.len() {
            marks.reached("sent");
        }
        if result.is_err_and(|e| e.close_code().is_none()) {
            assert_eq!(conn.output(), &before_out[..], "a refused call wrote");
            assert_eq!(conn.state(), before_state);
        }
        let state = conn.state();
        assert!(rank(state) >= rank(last), "{last:?} -> {state:?}");
        last = state;
        let over = if state == State::Open {
            Limits::AUTOMATIC_HEADROOM
        } else {
            Limits::CONTROL_HEADROOM
        };
        assert!(conn.buffered_output() as u64 <= limits.max_output() + over);
    }
}

/// The resumable reader agrees with the one-shot one.
fn server_head(data: &[u8], marks: &mut Marks) {
    let Some((&step, bytes)) = data.split_first() else {
        return;
    };
    let step = usize::from(step % 32) + 1;
    let mut reader = HeadReader::new();
    let mut end = 0;
    let got = loop {
        end = (end + step).min(bytes.len());
        let r = reader.server(&bytes[..end]);
        if !matches!(r, Ok(None)) || end == bytes.len() {
            break r;
        }
    };
    assert_eq!(
        got,
        ServerHandshake::from_head(&bytes[..end]).map_err(HeadReadError::Rejected)
    );
    if let Ok(Some((h, len))) = got {
        assert!(len <= end && !h.host().is_empty());
        marks.reached("request");
        let mut out = Vec::new();
        if let Ok(decision) = AcceptPolicy::new().check(&h) {
            decision.write_response(&mut out);
            marks.reached("accepted");
        }
    }
}

fn client_head(data: &[u8], marks: &mut Marks) {
    let client = ClientHandshake::with_nonce(*b"the sample nonce")
        .with_protocols(&["chat", "v2"])
        .unwrap();
    let one_shot = client.verify_head(data).map_err(HeadReadError::Rejected);
    assert_eq!(one_shot, HeadReader::new().client(&client, data));
    if let Ok(Some((straumr_ws::OpeningResponse::Opened { protocol }, len))) = one_shot {
        assert!(protocol.is_none_or(|p| p == "chat" || p == "v2"));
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
        let lower = o.trim_matches([' ', '\t']).to_ascii_lowercase();
        lower.starts_with("http://") || lower.starts_with("https://")
    });
    assert!(web || !OriginPolicy::same_origin().permits(origin, host));
    let valid_host = OriginPolicy::any_origin().permits(None, host);
    assert_eq!(
        valid_host,
        OriginPolicy::any_origin().permits(origin, host),
        "{host:?}"
    );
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
        Err(RequestRefusal::HttpHead(straumr_ws::PeerError::BareCr))
    } else if padded || bad_byte.is_some() {
        Err(RequestRefusal::HttpHead(
            straumr_ws::PeerError::InvalidHeaderValue,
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

/// What a URL gives back parses to the same URL, and can be asked for.
fn url(data: &[u8], marks: &mut Marks) {
    let text = String::from_utf8_lossy(data);
    let u = match WsUrl::parse(&text) {
        Ok(u) => u,
        Err(straumr_ws::UrlError::Connector) => {
            drivers::refused(&text);
            return marks.reached("connector");
        }
        Err(_) => return,
    };
    let scheme = if u.scheme() == straumr_ws::Scheme::Wss {
        "wss"
    } else {
        "ws"
    };
    let again = format!("{scheme}://{}{}", u.authority(), u.target());
    assert_eq!(WsUrl::parse(&again), Ok(u.clone()), "{again}");
    drivers::route(&again);
    let mut request = Vec::new();
    ClientHandshake::with_nonce([0; 16])
        .write_request(u.authority(), u.target(), &mut request)
        .expect("a parsed URL can be requested");
    // A server reads the same, but for a path like an authority.
    match ServerHandshake::from_head(&request) {
        Ok(Some((h, _))) => assert_eq!((h.host(), h.target()), (u.authority(), u.target())),
        other => assert!(u.target().starts_with("//"), "{other:?}"),
    }
    marks.reached("url");
}

struct Memory<'a>(&'a [u8]);

impl Read for Memory<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.0.read(buf)
    }
}

impl Write for Memory<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Against tungstenite. One sequence is a prefix of the other: ws-net's engine
/// stops at the first bad byte of a text and at a length that is not minimal,
/// tungstenite later or not at all.
fn differential(data: &[u8], marks: &mut Marks) {
    use tungstenite::{
        Message as Theirs,
        protocol::{Role, WebSocket, WebSocketConfig},
    };
    let limits = Limits::new()
        .with_max_message(64 << 20)
        .with_max_output(u64::MAX);
    let mut conn = Connection::server().with_limits(limits);
    let (mut ours, _) = run(&mut conn, &[data], true);
    ours.retain(|s| !matches!(s, Seen::Close(_) | Seen::Error(_)));
    let config = WebSocketConfig::default()
        .max_frame_size(Some(usize::try_from(limits.max_frame()).unwrap()))
        .max_message_size(Some(usize::try_from(limits.max_message()).unwrap()));
    let mut ws = WebSocket::from_raw_socket(Memory(data), Role::Server, Some(config));
    let mut theirs = Vec::new();
    loop {
        match ws.read() {
            Ok(Theirs::Text(t)) => theirs.push(Seen::Text(t.as_str().to_string())),
            Ok(Theirs::Binary(b)) => theirs.push(Seen::Binary(b.to_vec())),
            Ok(Theirs::Ping(p)) => theirs.push(Seen::Ping(p.to_vec())),
            Ok(Theirs::Pong(p)) => theirs.push(Seen::Pong(p.to_vec())),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let common = ours.len().min(theirs.len());
    assert_eq!(ours[..common], theirs[..common]);
    if ours[..common].iter().any(Seen::is_message) {
        marks.reached("message");
    }
}

const REQUEST: &[u8] = b"\x07GET /chat HTTP/1.1\r\nHost: a.example:80\r\nUpgrade: websocket\r\n\
    Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Origin: http://a.example\r\nSec-WebSocket-Protocol: chat, v2\r\nSec-WebSocket-Version: 13\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
    Sec-WebSocket-Protocol: chat\r\n\r\n";
const HEAD_WORDS: &[&[u8]] = &[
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
const FRAME_WORDS: &[&[u8]] = &[
    &[0x81, 0x82, 0, 0, 0, 0, b'h', b'i'],
    &[0x01, 0x83, 0, 0, 0, 0, 0xE2, 0x82, 0xAC],
    &[0x80, 0x80, 1, 2, 3, 4],
    &[0x82, 0xFE, 0, 126, 0, 0, 0, 0],
    &[0x82, 0xFF, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    &[0x89, 0x84, 0, 0, 0, 0, 1, 2, 3, 4],
    &[0x88, 0x82, 0, 0, 0, 0, 3, 0xE8],
    &[0x81, 0x02, b'h', b'i'],
    &[0x89, 0x00],
    &[0x88, 0x02, 3, 0xE8],
];
const URL_WORDS: &[&[u8]] = &[
    b"ws://",
    b"wss://",
    b"http://",
    b"https://",
    b"[::1]",
    b":80",
    b":443",
    b"127.0.0.1",
    b"%20",
    b"/",
    b"?",
    b"a.example",
    b"\n",
    b"@",
    b"null",
];

const TARGETS: &[Target] = &[
    Target {
        name: "frame_header",
        run: frame_header,
        words: FRAME_WORDS,
        seeds: || vec![Seed::new("text", b"\x81\x05", &["header"])],
        mutate: None,
    },
    Target {
        name: "connection_server",
        run: connection_server,
        words: FRAME_WORDS,
        seeds: || {
            vec![
                Seed::new("text", b"\x00\x81\x81\0\0\0\0a", &["message"]),
                Seed::new("ping", b"\x00\x89\x81\0\0\0\0a", &["answer"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "connection_client",
        run: connection_client,
        words: FRAME_WORDS,
        seeds: || {
            vec![
                Seed::new("text", b"\x00\x81\x01a", &["message"]),
                Seed::new("ping", b"\x00\x89\x01a", &["answer"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "connection_api",
        run: connection_api,
        words: FRAME_WORDS,
        seeds: || vec![Seed::new("a text", b"\x20\x00\x03abc", &["sent"])],
        mutate: None,
    },
    Target {
        name: "server_head",
        run: server_head,
        words: HEAD_WORDS,
        seeds: || vec![Seed::new("request", REQUEST, &["request", "accepted"])],
        mutate: None,
    },
    Target {
        name: "client_head",
        run: client_head,
        words: HEAD_WORDS,
        seeds: || vec![Seed::new("response", RESPONSE, &["opened"])],
        mutate: None,
    },
    Target {
        name: "origin_policy",
        run: origin_policy,
        words: URL_WORDS,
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
    Target {
        name: "url",
        run: url,
        words: URL_WORDS,
        seeds: || {
            vec![
                Seed::new("wss", b"wss://a.example:8443/x?y=%20", &["url"]),
                Seed::new("bad name", b"ws://xn--a:80/x", &["connector"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "differential",
        run: differential,
        words: FRAME_WORDS,
        seeds: || vec![Seed::new("text", b"\x81\x81\0\0\0\0a", &["message"])],
        mutate: None,
    },
    Target {
        name: "blocking_driver",
        run: drivers::blocking,
        words: FRAME_WORDS,
        seeds: drivers::seeds,
        mutate: None,
    },
    Target {
        name: "async_driver",
        run: drivers::async_driver,
        words: FRAME_WORDS,
        seeds: drivers::seeds,
        mutate: None,
    },
    Target {
        name: "openings",
        run: openings::openings,
        words: HEAD_WORDS,
        seeds: openings::seeds,
        mutate: None,
    },
    Target {
        name: "http_pump",
        run: pump::pump,
        words: &[],
        seeds: pump::seeds,
        mutate: None,
    },
    Target {
        name: "blocking_losses",
        run: losses::blocking_driver,
        words: FRAME_WORDS,
        seeds: losses::blocking_seeds,
        mutate: None,
    },
    Target {
        name: "async_losses",
        run: losses::async_driver,
        words: FRAME_WORDS,
        seeds: losses::polled_seeds,
        mutate: None,
    },
];

fn main() -> io::Result<()> {
    straumr_fuzz_engine::main(TARGETS, std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}

#[test]
fn seeds_and_regressions() -> io::Result<()> {
    straumr_fuzz_engine::smoke(TARGETS, std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}
