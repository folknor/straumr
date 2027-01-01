//! What an input says: four bytes about the whole, and then pairs of a tag and an argument.

use std::collections::VecDeque;
use std::io::ErrorKind;

use straumr_fuzz_engine::{
    Rng,
    wire::{Cue, Side},
};
use straumr_tls::tls::{AlertDescription, ProtocolVersion};

/// All that one input can have sent each way.
const BUDGET: usize = 192 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Driver {
    Blocking,
    Tokio,
    Futures,
}

/// What the transport says once nothing else can happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finale {
    Over,
    Fails,
    Silence,
}

/// How a read is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plain,
    /// The caller ends the wait after a loss.
    PastLoss,
    /// The same, and it has to hear of the loss first. Only of a blocking one.
    UntilLoss,
    /// Without sending first. Only of a blocking one.
    PastOutput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read(Mode, usize),
    Write(usize),
    Flush,
    Close,
    /// Only of a blocking one.
    Update,
}

/// Records that the peer never sealed.
#[derive(Clone, Copy, Debug)]
pub enum Forgery {
    Goodbye,
    Alert,
    Data,
    Sealed,
    /// The last record once more.
    Again,
}

/// What the peer does once it has shaken hands.
#[derive(Clone, Copy, Debug)]
pub enum Deed {
    Say(usize),
    Update,
    Close,
    Abort(AlertDescription),
    /// It goes on once it has so much of the application's data.
    Gate(usize),
    Forge(Forgery),
    /// The byte so far on is changed on the way.
    Bend(usize, u8),
    /// The next record does not arrive.
    Drop,
}

use crate::tls_peers::Endpoint;

pub struct Script {
    pub driver: Driver,
    pub version: ProtocolVersion,
    pub endpoint: Endpoint,
    /// An asynchronous read gives the end before it has answered it.
    pub end_first: bool,
    /// A blocking transport can be asked not to wait.
    pub waits: bool,
    /// It says `TimedOut` if nothing has come.
    pub times_out: bool,
    /// Reader and writer are one task.
    pub one_task: bool,
    /// Every poll has a waker of its own.
    pub new_wakers: bool,
    pub finale: Finale,
    pub strict: bool,
    pub gone: bool,
    pub bend: Option<(usize, u8)>,
    /// By side, for the handshake and for what follows.
    pub cues: [[Vec<(u16, Cue)>; 2]; 2],
    /// With how many polls an asynchronous one has patience.
    pub ops: Vec<(Op, usize)>,
    pub deeds: VecDeque<Deed>,
}

pub const INPUT: u8 = 0;
pub const OUTPUT: u8 = 1;
pub const APPLICATION: u8 = 2;
pub const PEER: u8 = 3;
/// Of a cue: not for the handshake but for what follows.
pub const OPEN: u8 = 4;

/// Canonical tags for authored scripts. The decoder also accepts aliases.
pub(super) mod encoding {
    use super::{APPLICATION, PEER};
    pub(crate) const BLOCKING: u8 = 0;
    pub(crate) const FUTURES: u8 = 1;
    pub(crate) const TOKIO: u8 = 2;
    pub(crate) const TLS13: u8 = 1 << 2;
    pub(crate) const SERVER: u8 = 1 << 3;
    pub(crate) const END_FIRST: u8 = 1 << 4;
    pub(crate) const WAITS: u8 = 1 << 5;
    pub(crate) const ONE_TASK: u8 = 1 << 6;
    pub(crate) const TIMES_OUT: u8 = 1 << 7;

    pub(crate) const FAILS: u8 = 1;
    pub(crate) const SILENCE: u8 = 2;
    pub(crate) const STRICT: u8 = 1 << 2;
    pub(crate) const GONE: u8 = 1 << 3;
    pub(crate) const NEW_WAKERS: u8 = 1 << 4;

    /// Cues. The scale of a piece or a failure goes on top.
    pub(crate) const PIECES: u8 = 0;
    pub(crate) const ALL: u8 = 1 << 3;
    pub(crate) const NOTHING: u8 = 2 << 3;
    pub(crate) const PUT_OFF: u8 = 3 << 3;
    pub(crate) const INTERRUPTED: u8 = 4 << 3;
    pub(crate) const YIELDED: u8 = 5 << 3;
    pub(crate) const BREAKS: u8 = 6 << 3;
    pub(crate) const PANICS: u8 = BREAKS | 3 << 6;

    pub(crate) const READ: u8 = APPLICATION;
    pub(crate) const READ_PAST_LOSS: u8 = APPLICATION | 1 << 2;
    pub(crate) const READ_UNTIL_LOSS: u8 = APPLICATION | 2 << 2;
    pub(crate) const READ_PAST_OUTPUT: u8 = APPLICATION | 3 << 2;
    pub(crate) const WRITE: u8 = APPLICATION | 4 << 2;
    pub(crate) const FLUSH: u8 = APPLICATION | 5 << 2;
    pub(crate) const CLOSE: u8 = APPLICATION | 6 << 2;
    pub(crate) const UPDATE: u8 = APPLICATION | 7 << 2;
    /// Gives up after a poll or a few.
    pub(crate) const BRIEF: u8 = 1 << 7;

    pub(crate) const SAY: u8 = PEER;
    pub(crate) const SAY_MUCH: u8 = PEER | 1 << 2;
    pub(crate) const NEW_KEYS: u8 = PEER | 2 << 2;
    pub(crate) const GOODBYE: u8 = PEER | 3 << 2;
    pub(crate) const ABORT: u8 = PEER | 4 << 2;
    pub(crate) const GATE: u8 = PEER | 5 << 2;
    pub(crate) const FORGE: u8 = PEER | 6 << 2;
    pub(crate) const BEND: u8 = PEER | 7 << 2;
    pub(crate) const DROP: u8 = PEER | 7 << 2 | 7 << 5;
}

fn cue(tag: u8, argument: u8, side: Side, blocking: bool) -> (u16, Cue) {
    let many = 1 + u16::from(argument);
    let scale = usize::from(tag >> 6);
    match tag & 0b0011_1000 {
        encoding::PIECES => (many, Cue::Take([1, 3, 17, 200][scale])),
        encoding::ALL => (many, Cue::Take(usize::MAX)),
        encoding::NOTHING => (1 + u16::from(argument % 4), Cue::Nothing),
        encoding::PUT_OFF => (many, Cue::PutOff),
        encoding::INTERRUPTED => (many, Cue::Interrupted),
        encoding::YIELDED => (1 + u16::from(argument % 8), Cue::Yielded),
        encoding::BREAKS => {
            let kind = match (side, scale) {
                (_, 3) => return (1, Cue::Throw),
                // To a blocking read this is no failure.
                (Side::Input, 1) if !blocking => ErrorKind::TimedOut,
                (Side::Input, _) => ErrorKind::ConnectionReset,
                (Side::Output, 1) => ErrorKind::TimedOut,
                (Side::Output, _) => ErrorKind::BrokenPipe,
            };
            (1, Cue::Fails(kind))
        }
        _ => (1, Cue::Over),
    }
}

fn deed(tag: u8, argument: u8) -> Deed {
    let small = usize::from(argument);
    match tag & 0b0001_1111 {
        encoding::SAY => Deed::Say(1 + small),
        encoding::SAY_MUCH => Deed::Say((1 + small) * 64),
        encoding::NEW_KEYS => Deed::Update,
        encoding::GOODBYE => Deed::Close,
        encoding::ABORT => Deed::Abort(match argument % 3 {
            0 => AlertDescription::HandshakeFailure,
            1 => AlertDescription::InternalError,
            _ => AlertDescription::DecodeError,
        }),
        encoding::GATE => Deed::Gate(small),
        encoding::FORGE => Deed::Forge(match argument % 5 {
            0 => Forgery::Goodbye,
            1 => Forgery::Alert,
            2 => Forgery::Data,
            3 => Forgery::Sealed,
            _ => Forgery::Again,
        }),
        _ if tag == encoding::DROP => Deed::Drop,
        _ => Deed::Bend(small, 1 << (tag >> 5)),
    }
}

fn op(tag: u8, argument: u8) -> (Op, usize) {
    let size = usize::from(argument) * [1, 5, 80, 1][usize::from(tag >> 5 & 3)];
    let op = match tag & 0b0001_1111 {
        encoding::READ => Op::Read(Mode::Plain, size),
        encoding::READ_PAST_LOSS => Op::Read(Mode::PastLoss, size),
        encoding::READ_UNTIL_LOSS => Op::Read(Mode::UntilLoss, size),
        encoding::READ_PAST_OUTPUT => Op::Read(Mode::PastOutput, size),
        encoding::WRITE => Op::Write(size),
        encoding::FLUSH => Op::Flush,
        encoding::CLOSE => Op::Close,
        _ => Op::Update,
    };
    let patience = if tag & encoding::BRIEF == 0 {
        usize::MAX
    } else {
        1 + usize::from(argument % 3)
    };
    (op, patience)
}

prefix!(Header {
    first,
    second,
    low,
    high
});
impl Header {
    pub(super) fn new(first: u8, second: u8, place: u16) -> Self {
        let [low, high] = place.to_le_bytes();
        Self {
            first,
            second,
            low,
            high,
        }
    }
}

#[test]
fn header_order_and_aliases() {
    assert_eq!(Header::new(1, 2, 0x0403).with(&[5]), [1, 2, 3, 4, 5]);
    assert!(Script::read(&[1, 2, 3]).is_none());
    let script = Script::read(&[3, 3, 1, 0, 9]).unwrap();
    assert_eq!(script.driver, Driver::Tokio);
    assert_eq!(script.bend, Some((0, 1)));
    assert!(script.ops.is_empty());
}

impl Script {
    pub fn read(data: &[u8]) -> Option<Self> {
        let (
            Header {
                first,
                second,
                low,
                high,
            },
            pairs,
        ) = Header::read(data)?;
        let driver = match first & 3 {
            encoding::BLOCKING => Driver::Blocking,
            encoding::FUTURES => Driver::Futures,
            _ => Driver::Tokio,
        };
        use encoding::{
            END_FIRST, GONE, NEW_WAKERS, ONE_TASK, SERVER, STRICT, TIMES_OUT, TLS13, WAITS,
        };
        let place = usize::from(u16::from_le_bytes([low, high]));
        let mut script = Self {
            driver,
            version: if first & TLS13 != 0 {
                ProtocolVersion::TLSv1_3
            } else {
                ProtocolVersion::TLSv1_2
            },
            endpoint: if first & SERVER != 0 {
                Endpoint::Server
            } else {
                Endpoint::Client
            },
            end_first: first & END_FIRST != 0,
            waits: first & WAITS != 0,
            one_task: first & ONE_TASK != 0,
            times_out: first & TIMES_OUT != 0,
            finale: match second & 3 {
                encoding::FAILS => Finale::Fails,
                encoding::SILENCE => Finale::Silence,
                _ => Finale::Over,
            },
            strict: second & STRICT != 0,
            gone: second & GONE != 0,
            new_wakers: second & NEW_WAKERS != 0,
            bend: place.checked_sub(1).map(|at| (at, 1 << (second >> 5))),
            cues: Default::default(),
            ops: Vec::new(),
            deeds: VecDeque::new(),
        };
        let (mut said, mut written) = (0, 0);
        for &[tag, argument] in pairs.as_chunks::<2>().0 {
            let phase = usize::from(tag & OPEN != 0);
            let blocking = driver == Driver::Blocking;
            match tag & 3 {
                INPUT => script.cues[0][phase].push(cue(tag, argument, Side::Input, blocking)),
                OUTPUT => script.cues[1][phase].push(cue(tag, argument, Side::Output, blocking)),
                APPLICATION => {
                    let (op, patience) = op(tag, argument);
                    if let Op::Write(size) = op {
                        written += size;
                        if written > BUDGET {
                            continue;
                        }
                    }
                    script.ops.push((op, patience));
                }
                _ => {
                    let deed = deed(tag, argument);
                    if let Deed::Say(size) = deed {
                        said += size;
                        if said > BUDGET {
                            continue;
                        }
                    }
                    script.deeds.push_back(deed);
                }
            }
        }
        Some(script)
    }
}

/// Keeps the pairs in step, which an edit by bytes hardly does.
pub fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    if input.len() < Header::LEN {
        input.resize(Header::LEN, 0);
    }
    for _ in 0..1 + rng.below(4) {
        let pairs = (input.len() - Header::LEN) / 2;
        let at = Header::LEN + 2 * rng.below(pairs + 1);
        match rng.below(8) {
            0 => {
                let (mut header, _) = Header::read(input).unwrap();
                let flag = if rng.below(2) == 0 {
                    &mut header.first
                } else {
                    &mut header.second
                };
                *flag ^= 1 << rng.below(8);
                input[..Header::LEN].copy_from_slice(&header.bytes());
            }
            1 => {
                // A place in the handshake, or none.
                let place = if rng.below(2) == 0 {
                    0
                } else {
                    rng.below(1600)
                };
                let [low, high, ..] = place.to_le_bytes();
                let (mut h, _) = Header::read(input).unwrap();
                h.low = low;
                h.high = high;
                input[..Header::LEN].copy_from_slice(&h.bytes());
            }
            2 if at + 1 < input.len() => input[at + 1] = rng.byte(),
            3 if at + 1 < input.len() => input[at] ^= 4 << rng.below(6),
            4 if at + 1 < input.len() => {
                let last = 1 + rng.below(((input.len() - at) / 2).min(8));
                drop(input.drain(at..at + 2 * last));
            }
            5 if at + 1 < input.len() => {
                let pair = [input[at], input[at + 1]];
                let to = Header::LEN + 2 * rng.below(pairs + 1);
                drop(input.splice(to..to, pair));
            }
            6 if other.len() >= Header::LEN + 2 => {
                let there = (other.len() - Header::LEN) / 2;
                let from = rng.below(there);
                let many = 1 + rng.below((there - from).min(16));
                let piece = &other[Header::LEN + 2 * from..Header::LEN + 2 * (from + many)];
                drop(input.splice(at..at, piece.iter().copied()));
            }
            _ => drop(input.splice(at..at, [rng.byte(), rng.byte()])),
        }
    }
}

#[test]
fn canonical_script_keeps_scale_patience_and_throw_separate() {
    use encoding::*;
    let script = Script::read(&[
        TOKIO | TLS13,
        STRICT,
        0,
        0,
        WRITE | BRIEF | 2 << 5,
        5,
        UPDATE,
        0,
        INPUT | OPEN | PANICS,
        0,
        OUTPUT | BREAKS,
        0,
    ])
    .unwrap();
    assert_eq!(script.driver, Driver::Tokio);
    assert!(script.version == ProtocolVersion::TLSv1_3 && script.strict);
    assert_eq!(script.ops, [(Op::Write(400), 3), (Op::Update, usize::MAX)]);
    assert_eq!(script.cues[0][1], [(1, Cue::Throw)]);
    assert_eq!(script.cues[1][0], [(1, Cue::Fails(ErrorKind::BrokenPipe))]);
}
