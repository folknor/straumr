//! straumr-server's gzip encoder. `gzip` runs replies through the public API, so
//! it has the framing, the filters and the reuse of encoders as they ship.
//! `huffman` is the code construction alone: a block takes the smallest of three
//! forms, so a bad code can hide behind one of the other two.
//!
//! An input of the engine is far shorter than a block or the window, so it is a
//! script that says how to make the bodies, and how to cut them.
use std::{io, panic::resume_unwind, thread};
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http_core::{RequestHead, ServerConn, ServerEvent};
use straumr_server::{
    FinalStatus, Response,
    web::{Compression, Reply},
};
use zlib_rs::{Inflate, InflateFlush, Status};

#[path = "../../../crates/straumr-server/src/web/compress/huffman.rs"]
mod huffman;

/// Of all the bodies of an input. Several blocks, so that positions wrap.
const MAX_BYTES: usize = 256 * 1024;
const MAX_BODIES: usize = 8;
/// Keeps an input well inside [the time limit](straumr_fuzz_engine::INPUT_LIMIT).
const MAX_PIECES: usize = 20_000;
/// The most that one block of the encoder holds.
const BLOCK: usize = 65_535;

#[derive(Default)]
struct Body {
    bytes: Vec<u8>,
    /// How much to write at once, and whether to flush after it. Only a flush
    /// has the encoder see the cut: the web layer joins writes.
    pieces: Vec<(usize, bool)>,
    /// The source fails instead of ending, which leaves the encoder half fed.
    abandoned: bool,
}

/// xorshift32, the same in every run.
struct Noise(u32);
impl Noise {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        (self.0 >> 8) as usize % n
    }
    /// Each number up to the last is rarer than the one before by the golden ratio,
    /// as in the Fibonacci numbers. That makes for long codes.
    fn skewed(&mut self) -> usize {
        let mut n = 0;
        while n < 29 && self.below(10_000) >= 3_820 {
            n += 1;
        }
        n
    }
}

/// A distance that has this code in DEFLATE.
fn distance(code: usize, noise: &mut Noise) -> usize {
    if code < 4 {
        return code + 1;
    }
    let extra = code / 2 - 1;
    ((2 + code % 2) << extra) + 1 + noise.below(1 << extra)
}

struct Script<'a> {
    rest: &'a [u8],
    noise: Noise,
}
impl Script<'_> {
    fn byte(&mut self) -> usize {
        let Some((&byte, rest)) = self.rest.split_first() else {
            return 0;
        };
        self.rest = rest;
        byte.into()
    }
    fn word(&mut self) -> usize {
        self.byte() | self.byte() << 8
    }

    /// What the next step adds to a body.
    fn bytes(&mut self, op: usize, before: &[u8], room: usize) -> Vec<u8> {
        let byte = |n: usize| n.to_le_bytes()[0];
        let mut out = Vec::new();
        match op {
            0 => {
                let (now, rest) = self.rest.split_at((1 + self.byte()).min(self.rest.len()));
                out.extend_from_slice(now);
                self.rest = rest;
            }
            1 => out.resize(1 + self.word(), byte(self.byte())),
            2 => {
                let (len, symbols) = (1 + self.word(), 1 + self.byte());
                out.extend((0..len).map(|_| byte(self.noise.below(symbols))));
            }
            // With up to seven even ones after each, so that fewer are matches.
            3 => {
                let (len, gap) = (1 + self.word(), 1 + self.byte() % 8);
                out.extend((0..len).map(|i| match i % gap {
                    0 => byte(self.noise.skewed()),
                    _ => byte(32 + self.noise.below(224)),
                }));
            }
            // From up to twice as far back as the format allows.
            4 => {
                let (dist, len) = (1 + self.word(), 1 + self.word());
                out.extend_from_slice(&before[before.len().saturating_sub(dist)..]);
                if !out.is_empty() {
                    out = out.iter().copied().cycle().take(len).collect();
                }
            }
            // Many short copies, with some distances much rarer than others.
            _ => {
                let (count, first) = (1 + self.word() % 16_384, self.byte());
                out.extend_from_slice(before);
                for _ in 0..count {
                    let code = (first + self.noise.skewed()) % 30;
                    let from = out.len().checked_sub(distance(code, &mut self.noise));
                    if let Some(from) = from {
                        for at in from..from + 5 {
                            out.push(out[at]);
                        }
                    }
                    out.push(byte(self.noise.below(256)));
                }
                drop(out.drain(..before.len()));
            }
        }
        out.truncate(room);
        out
    }

    fn bodies(mut self) -> Vec<Body> {
        let mut bodies = vec![Body::default()];
        let (mut room, mut pieces) = (MAX_BYTES, MAX_PIECES);
        let (mut size, mut flush) = (usize::MAX, false);
        // Without a limit left there is nothing more to put into a body.
        while !self.rest.is_empty() && room > 0 && pieces > 0 {
            let count = bodies.len();
            let Some(body) = bodies.last_mut() else {
                break;
            };
            match self.byte() % 8 {
                6 => {
                    size = 1 + self.word();
                    flush = self.byte() % 2 != 0;
                }
                7 => {
                    body.abandoned = self.byte() % 2 != 0;
                    if count == MAX_BODIES {
                        break;
                    }
                    bodies.push(Body::default());
                }
                op => {
                    let new = self.bytes(op, &body.bytes, room);
                    room -= new.len();
                    // The cuts that are left have to do for all of it.
                    for piece in new.chunks(size.max(new.len().div_ceil(pieces))) {
                        body.pieces.push((piece.len(), flush));
                        pieces -= 1;
                    }
                    body.bytes.extend(new);
                }
            }
        }
        bodies
    }
}

/// A reply behind the encoder.
fn packed(reply: Reply, head: &RequestHead<'_>) -> io::Result<Vec<u8>> {
    let options = Compression {
        min_length: 0,
        ..Compression::default()
    };
    let reply = reply.compress_with(head, options);
    let coding = reply.response().header_value("content-encoding");
    assert_eq!(coding, Some(&b"gzip"[..]));
    let mut out = Vec::new();
    reply.write_to(&mut out).map(|()| out)
}

/// Run on a thread of its own, which has no encoder to use again. So an input
/// does the same whatever ran before it. The caller waits, as the counters of the
/// engine are for one thread at a time.
fn alone<T: Send>(run: impl FnOnce(&RequestHead<'_>) -> T + Send) -> T {
    let run = || {
        let mut conn = ServerConn::new();
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let Ok(ServerEvent::Request(head)) = conn.poll() else {
            panic!("a request")
        };
        run(&head)
    };
    thread::scope(|s| s.spawn(run).join()).unwrap_or_else(|panic| resume_unwind(panic))
}

/// Bodies one after the other with the same encoder, cut into pieces, some of
/// them broken off. Each that ends has to come back from another implementation,
/// may not be longer than stored blocks are, and is the same as from a new
/// encoder that got it in even pieces.
fn gzip(data: &[u8], marks: &mut Marks) {
    let script = Script {
        rest: data,
        noise: Noise(0x2545_F491),
    };
    let bodies = script.bodies();
    let broken = bodies.iter().any(|body| body.abandoned);
    let used = alone(|head| {
        let mut done = Vec::new();
        for body in bodies {
            let bytes = body.bytes.clone();
            let writer = Reply::writer(Response::new(FinalStatus::OK), None, move |out| {
                let mut rest = &body.bytes[..];
                for (len, flush) in body.pieces {
                    let (piece, after) = rest.split_at(len);
                    out.write_all(piece)?;
                    if flush {
                        out.flush()?;
                    }
                    rest = after;
                }
                assert!(rest.is_empty());
                if body.abandoned {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                Ok(())
            });
            match packed(writer, head) {
                Ok(out) if !body.abandoned => done.push((bytes, out)),
                Err(e) if body.abandoned => {
                    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
                }
                other => panic!("{:?}", other.map(|out| out.len())),
            }
        }
        done
    });
    if broken {
        marks.reached("abandoned");
    }
    for (bytes, out) in used {
        assert_eq!(out[..10], [31, 139, 8, 0, 0, 0, 0, 0, 4, 255]);
        let blocks = bytes.len().div_ceil(BLOCK).max(1);
        assert!(out.len() <= 18 + bytes.len() + 5 * blocks);

        // This checks the sum and the length at the end as well.
        let mut dec = Inflate::new(true, 31);
        let mut plain = vec![0; bytes.len() + 1];
        let status = dec.decompress(&out, &mut plain, InflateFlush::Finish);
        assert_eq!(status, Ok(Status::StreamEnd));
        assert_eq!(dec.total_in(), out.len() as u64);
        assert_eq!(dec.total_out(), bytes.len() as u64);
        plain.truncate(bytes.len());
        assert!(plain == bytes, "another body");
        let some = !bytes.is_empty();

        let whole = Response::new(FinalStatus::OK).body(bytes);
        let new = alone(|head| packed(whole.into(), head)).expect("a whole body");
        assert!(out == new, "cuts or reuse show");
        if some {
            marks.reached("body");
        }
    }
}

/// The lengths and codes for each alphabet and limit that the encoder has. A
/// decoder gives out codes by length and then by symbol, each the next number,
/// and they have to use up all there are.
fn huffman(data: &[u8], marks: &mut Marks) {
    let (&shape, input) = data.split_first().unwrap_or((&0, &[]));
    let (symbols, limit) = [(286, 14), (30, 15), (19, 7)][usize::from(shape % 3)];
    let mut freq = vec![0; symbols];
    for (freq, &byte) in freq.iter_mut().zip(input) {
        if byte != 0 {
            *freq = (1 + u32::from(byte & 15)) << (byte >> 4);
        }
    }
    let mut lens = vec![0xFF; symbols];
    huffman::lengths(&freq, limit, &mut lens);
    let mut codes = vec![0xFFFF; symbols];
    huffman::codes(&lens, &mut codes);

    for symbol in 0..symbols {
        assert_eq!(lens[symbol] == 0, freq[symbol] == 0, "{symbol}");
        assert!(u32::from(lens[symbol]) <= limit, "{symbol}");
    }
    // In units of the shortest step there is.
    let mut next = 0u32;
    for len in 1..=limit {
        for symbol in (0..symbols).filter(|&s| u32::from(lens[s]) == len) {
            let code = (next >> (limit - len)).reverse_bits() >> (32 - len);
            assert_eq!(u32::from(codes[symbol]), code, "{symbol}");
            next += 1 << (limit - len);
        }
    }
    let all = match lens.iter().filter(|&&len| len != 0).count() {
        0 => 0,
        // It has one bit, and the other half stays free.
        1 => 1 << (limit - 1),
        _ => 1 << limit,
    };
    assert_eq!(next, all);
    if all == 1 << limit {
        marks.reached("code");
    }
}

/// Steps of a script, lengths less one and the low byte first.
const STEPS: &[&[u8]] = &[
    // As much as a block holds, and one more.
    b"\x02\xfe\xff\xff",
    b"\x02\xff\xff\xff",
    b"\x01\xfe\xff\x00",
    b"\x02\xff\x7f\x03",
    b"\x03\xfe\xff\x00",
    b"\x03\xfe\xff\x04",
    // From as far as a match reaches, and one more.
    b"\x04\xff\x7f\x00\x04",
    b"\x04\x00\x80\x00\x04",
    b"\x04\x00\x00\x01\x01",
    b"\x04\x22\x00\xff\x3f",
    b"\x05\xff\x1f\x00",
    b"\x05\xff\x1f\x14",
    // Cuts: every byte, a bit less than what the web layer joins, a block.
    b"\x06\x00\x00\x01",
    b"\x06\xfe\x3f\x01",
    b"\x06\xfe\xff\x01",
    b"\x06\xfe\xff\x00",
    b"\x07\x00",
    b"\x07\x01",
    b"\x00\x23{\"lat\":55.1234567,\"lon\":12.7654321},",
];

pub(super) const TARGETS: &[Target] = &[
    Target {
        name: "gzip",
        run: gzip,
        words: STEPS,
        seeds: || {
            let script = b"\x02\xff\x7f\xff\x04\xff\x7f\xff\xff\x07\x01\x06\x10\x02\x01\x00\x04hello\x04\x04\x00\x40\x00";
            vec![Seed::new("two bodies", script, &["body", "abandoned"])]
        },
        mutate: None,
    },
    Target {
        name: "huffman",
        run: huffman,
        words: &[
            b"\x01\x11\x21\x31\x41\x51\x61\x71\x81\x91\xa1\xb1\xc1\xd1\xe1\xf1",
            b"\x01\x01\x02\x03\x05\x08\x0d\x1a\x28\x36\x46\x56",
            b"\x00\x00\x00\x00\x00\x00\x00\x00",
        ],
        seeds: || {
            let steep = b"\x00\x01\x11\x21\x31\x41\x51\x61\x71\x81\x91\xa1\xb1\xc1\xd1\xe1\xf1";
            vec![Seed::new("steep", steep, &["code"])]
        },
        mutate: None,
    },
];
