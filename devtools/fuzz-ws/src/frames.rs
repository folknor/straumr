//! Frames and the engine over them. All but the differential target are ws-net's, adapted.

use std::{
    io::{self, Read, Write},
    time::Duration,
};

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_test_ws::client;
use straumr_ws::{
    CloseCode, CloseFrame, Connection, ConnectionOptions, Event, Keepalive, Limits, Millis,
    PreparedMessage, State, WsError, frame::FrameHeader,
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
            straumr_fuzz_engine::turn();
            let n = if all {
                conn.feed_all(rest);
                rest.len()
            } else {
                conn.feed(rest)
            };
            rest = &rest[n..];
            loop {
                straumr_fuzz_engine::turn();
                let event = match conn.poll() {
                    Ok(Event::Text(t)) => Seen::Text(t.to_string()),
                    Ok(Event::Binary(b)) => Seen::Binary(b.to_vec()),
                    Ok(Event::Ping(p)) => Seen::Ping(p.to_vec()),
                    Ok(Event::Pong(p)) => Seen::Pong(p.to_vec()),
                    Ok(Event::Close(c)) => {
                        Seen::Close(c.map(|f| (f.code().as_u16(), f.reason().to_string())))
                    }
                    Ok(_) => break,
                    Err(e) => Seen::Error(e),
                };
                seen.push(event);
                out.extend_from_slice(conn.output());
                conn.advance_output(conn.output().len()).unwrap();
            }
            if rest.is_empty() || n == 0 {
                break;
            }
        }
    }
    out.extend_from_slice(conn.output());
    conn.advance_output(conn.output().len()).unwrap();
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
    let make = || {
        let mut conn = make(select);
        conn.set_limits(limits);
        conn
    };
    let mut pieces = Vec::new();
    let mut rest = data;
    let mut i = 0;
    while !rest.is_empty() {
        straumr_fuzz_engine::turn();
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
        straumr_fuzz_engine::turn();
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
    connection(data, marks, |select| client([select; 32]));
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
        client([first; 32])
    };
    conn.set_limits(limits);
    conn.set_keepalive(keepalive, Duration::ZERO);
    let prepared = PreparedMessage::new("prepared", &Default::default()).unwrap();
    let mut now = 0u64;
    let mut last = conn.state();
    while let Some((&op, tail)) = rest.split_first() {
        straumr_fuzz_engine::turn();
        let n = usize::from(tail.first().copied().unwrap_or(0)) % 141;
        let (arg, after) = tail.split_at(n.min(tail.len()));
        rest = after;
        let before_out = conn.output().to_vec();
        let before_state = conn.state();
        let result = match op % 14 {
            0 => conn
                .send_text(&String::from_utf8_lossy(arg))
                .map_err(straumr_ws::Error::Send),
            1 => conn.send_binary(arg).map_err(straumr_ws::Error::Send),
            2 => conn
                .send_text_fragment("frag", op & 0x80 != 0)
                .map_err(straumr_ws::Error::Send),
            3 => conn
                .send_binary_fragment(arg, op & 0x80 != 0)
                .map_err(straumr_ws::Error::Send),
            4 => conn.send_ping(arg).map_err(straumr_ws::Error::Send),
            5 => conn.send_pong(arg).map_err(straumr_ws::Error::Send),
            6 => {
                // The operation is told by `op % 14`, so its parity says nothing.
                let code = if (op / 14) & 1 == 0 {
                    1000 + u16::from(arg.last().copied().unwrap_or(0) % 16)
                } else {
                    u16::from_be_bytes([op, arg.last().copied().unwrap_or(0)])
                };
                match CloseCode::new(code) {
                    Some(code) => conn
                        .close(CloseFrame::new(code, "bye").unwrap())
                        .map_err(straumr_ws::Error::Send),
                    None => Ok(()),
                }
            }
            7 => conn
                .send_prepared(&prepared)
                .map_err(straumr_ws::Error::Send),
            8 => {
                if op & 0x80 != 0 {
                    conn.feed_all(arg);
                } else {
                    let _outcome = conn.feed(arg);
                }
                conn.poll().map(drop).map_err(straumr_ws::Error::Protocol)
            }
            9 => {
                now += u64::from(op);
                conn.on_time(Millis(now))
                    .map(drop)
                    .map_err(straumr_ws::Error::Protocol)
            }
            10 => {
                let excess = n > conn.output().len();
                assert_eq!(conn.advance_output(n).is_err(), excess);
                Ok(())
            }
            11 => {
                conn.release_memory();
                Ok(())
            }
            12 => {
                let _ = conn.detach_message(&mut Vec::new()).unwrap();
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
        if matches!(result, Err(straumr_ws::Error::Send(_))) {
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
    let mut conn = ConnectionOptions::new().with_limits(limits).server();
    let (mut ours, _) = run(&mut conn, &[data], true);
    ours.retain(|s| !matches!(s, Seen::Close(_) | Seen::Error(_)));
    let config = WebSocketConfig::default()
        .max_frame_size(Some(usize::try_from(limits.max_frame()).unwrap()))
        .max_message_size(Some(usize::try_from(limits.max_message()).unwrap()));
    let mut ws = WebSocket::from_raw_socket(Memory(data), Role::Server, Some(config));
    let mut theirs = Vec::new();
    loop {
        straumr_fuzz_engine::turn();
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

pub const WORDS: &[&[u8]] = &[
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

pub const TARGETS: &[Target] = &[
    Target {
        name: "frame_header",
        run: frame_header,
        words: WORDS,
        seeds: || vec![Seed::new("text", b"\x81\x05", &["header"])],
        mutate: None,
    },
    Target {
        name: "connection_server",
        run: connection_server,
        words: WORDS,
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
        words: WORDS,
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
        words: WORDS,
        seeds: || vec![Seed::new("a text", b"\x20\x00\x03abc", &["sent"])],
        mutate: None,
    },
    Target {
        name: "differential",
        run: differential,
        words: WORDS,
        seeds: || vec![Seed::new("text", b"\x81\x81\0\0\0\0a", &["message"])],
        mutate: None,
    },
];
