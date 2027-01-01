//! Shared helpers: frame builders and a driver that runs a connection over
//! input split into pieces, draining its output after every poll the way a
//! real I/O loop does.

use straumr_ws::{
    AcceptPolicy, Accepted, Connection, Event, Fed, RequestRefusal, ServerOpening, WsError,
    frame::Opcode,
};

// Structured round trips and models do more work per case than parser probes.
pub const MODEL_CASES: u32 = 512;
pub const PARSER_CASES: u32 = 2_048;

pub const KEY: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ev {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, String)>),
    Err(WsError),
}

impl Ev {
    /// Drivers handle NeedInput and Closed themselves, then record every other outcome.
    pub fn from_poll(result: Result<Event<'_>, WsError>) -> Self {
        match result {
            Ok(Event::Text(t)) => Self::Text(t.to_owned()),
            Ok(Event::Binary(b)) => Self::Binary(b.to_vec()),
            Ok(Event::Ping(p)) => Self::Ping(p.to_vec()),
            Ok(Event::Pong(p)) => Self::Pong(p.to_vec()),
            Ok(Event::Close(frame)) => {
                Self::Close(frame.map(|f| (f.code().as_u16(), f.reason().to_owned())))
            }
            Ok(other) => panic!("unexpected event {other:?}"),
            Err(e) => Self::Err(e),
        }
    }
}

/// After NeedInput a nonempty feed must move the driver forward.
pub fn feed_progress(conn: &mut Connection, pending: &[u8], phase: &str) -> usize {
    let n = conn.feed(pending);
    assert!(
        n > 0,
        "{phase}: feed stalled with {} bytes left",
        pending.len()
    );
    n
}

/// A frame from raw parts: `b0` is the first header byte (FIN, RSV,
/// opcode), the payload is masked with `KEY` when `mask` is set, and the
/// length is minimally encoded.
pub fn raw(b0: u8, mask: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    raw_into(&mut out, b0, mask, payload);
    out
}

pub fn raw_into(out: &mut Vec<u8>, b0: u8, mask: bool, payload: &[u8]) {
    out.push(b0);
    let m = if mask { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        out.push(m | u8::try_from(len).unwrap());
    } else if len <= 0xffff {
        out.push(m | 126);
        out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    } else {
        out.push(m | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        out.extend_from_slice(&KEY);
    }
    let start = out.len();
    out.extend_from_slice(payload);
    if mask {
        for (i, byte) in out[start..].iter_mut().enumerate() {
            *byte ^= KEY[i % KEY.len()];
        }
    }
}

/// A masked frame as a client sends it.
pub fn client_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    raw(opcode | if fin { 0x80 } else { 0 }, true, payload)
}

/// An unmasked frame as a server sends it.
pub fn server_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    raw(opcode | if fin { 0x80 } else { 0 }, false, payload)
}

pub fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(reason.as_bytes());
    p
}

/// Decodes a byte stream of frames (unmasking as needed).
pub fn decode_frames(mut bytes: &[u8]) -> Vec<(Opcode, bool, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let opcode = Opcode::from_u8(bytes[0] & 15).expect("known opcode");
        let fin = bytes[0] & 128 != 0;
        assert_eq!(bytes[0] & 112, 0);
        let masked = bytes[1] & 128 != 0;
        let marker = bytes[1] & 127;
        bytes = &bytes[2..];
        if opcode.is_control() {
            assert!(fin && marker <= 125);
        }
        let len = match marker {
            126 => {
                let len = usize::from(u16::from_be_bytes(bytes[..2].try_into().unwrap()));
                assert!(len >= 126);
                bytes = &bytes[2..];
                len
            }
            127 => {
                let len = u64::from_be_bytes(bytes[..8].try_into().unwrap());
                assert!((65536..=i64::MAX as u64).contains(&len));
                bytes = &bytes[8..];
                usize::try_from(len).unwrap()
            }
            len => usize::from(len),
        };
        let (key, rest) = bytes.split_at(if masked { 4 } else { 0 });
        let mut payload = rest[..len].to_vec();
        for (byte, mask) in payload.iter_mut().zip(key.iter().cycle()) {
            *byte ^= mask;
        }
        frames.push((opcode, fin, payload));
        bytes = &rest[len..];
    }
    frames
}

/// Feeds `pieces` (then EOF if `eof`), polling and draining output after
/// every poll. Returns the events and the raw output.
pub fn drive(conn: &mut Connection, pieces: &[&[u8]], eof: bool) -> (Vec<Ev>, Vec<u8>) {
    let mut events = Vec::new();
    let mut out = Vec::new();
    let mut next = 0;
    let mut pending: &[u8] = &[];
    let mut eof_fed = false;
    for _ in 0..10_000_000 {
        let result = conn.poll();
        let stop = match result {
            Ok(Event::NeedInput) => {
                assert!(!eof_fed, "NeedInput after EOF");
                while pending.is_empty() && next < pieces.len() {
                    pending = pieces[next];
                    next += 1;
                }
                if pending.is_empty() {
                    if eof {
                        conn.feed_eof();
                        eof_fed = true;
                        false
                    } else {
                        true
                    }
                } else {
                    let n = feed_progress(conn, pending, "piecewise driver");
                    pending = &pending[n..];
                    false
                }
            }
            Ok(Event::Closed) => true,
            result => {
                events.push(Ev::from_poll(result));
                false
            }
        };
        let o = conn.output().to_vec();
        conn.advance_output(o.len()).unwrap();
        out.extend_from_slice(&o);
        if stop {
            return (events, out);
        }
    }
    panic!("driver did not terminate");
}

/// Splits `input` at the given cut points (taken modulo the length).
pub fn split<'a>(input: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    if input.is_empty() {
        return vec![input];
    }
    let mut points: Vec<usize> = cuts.iter().map(|c| c % input.len()).collect();
    points.sort_unstable();
    points.dedup();
    let mut pieces = Vec::new();
    let mut last = 0;
    for p in points {
        pieces.push(&input[last..p]);
        last = p;
    }
    pieces.push(&input[last..]);
    pieces
}

/// What `policy` makes of a request that comes in one piece, if all of it is there.
pub fn accept<'a>(
    policy: &AcceptPolicy,
    wire: &'a [u8],
) -> Result<Option<Accepted<'a>>, RequestRefusal> {
    ServerOpening::new()
        .feed(wire)?
        .done()
        .map(|requested| requested.accept(policy))
        .transpose()
}

/// The opening that goes on behind a piece of its head.
#[track_caller]
pub fn more<T, D>(fed: Fed<T, D>) -> T {
    match fed {
        Fed::More(opening) => opening,
        Fed::Done(_) => panic!("the head is complete"),
    }
}
