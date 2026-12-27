//! What an input says: four bytes about the whole, and then pairs of a tag and an argument.

use std::collections::VecDeque;
use std::io::ErrorKind;

use straumr_fuzz_engine::{
    Rng,
    wire::{Cue, Side},
};
use straumr_tls::tls::AlertDescription;

/// A failure of this kind is a panic of the transport.
pub const PANIC: ErrorKind = ErrorKind::Unsupported;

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

pub struct Script {
    pub driver: Driver,
    pub tls13: bool,
    pub at_server: bool,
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

fn cue(tag: u8, argument: u8, side: Side, blocking: bool) -> (u16, Cue) {
    let many = 1 + u16::from(argument);
    let scale = usize::from(tag >> 6);
    match tag >> 3 & 7 {
        0 => (many, Cue::Take([1, 3, 17, 200][scale])),
        1 => (many, Cue::Take(usize::MAX)),
        2 => (1 + u16::from(argument % 4), Cue::Nothing),
        3 => (many, Cue::PutOff),
        4 => (many, Cue::Interrupted),
        5 => (1 + u16::from(argument % 8), Cue::Yielded),
        6 => {
            let kind = match (side, scale) {
                (_, 3) => PANIC,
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
    match tag >> 2 & 7 {
        0 => Deed::Say(1 + small),
        1 => Deed::Say((1 + small) * 64),
        2 => Deed::Update,
        3 => Deed::Close,
        4 => Deed::Abort(match argument % 3 {
            0 => AlertDescription::HandshakeFailure,
            1 => AlertDescription::InternalError,
            _ => AlertDescription::DecodeError,
        }),
        5 => Deed::Gate(small),
        6 => Deed::Forge(match argument % 5 {
            0 => Forgery::Goodbye,
            1 => Forgery::Alert,
            2 => Forgery::Data,
            3 => Forgery::Sealed,
            _ => Forgery::Again,
        }),
        _ if tag >> 5 == 7 => Deed::Drop,
        _ => Deed::Bend(small, 1 << (tag >> 5)),
    }
}

fn op(tag: u8, argument: u8) -> (Op, usize) {
    let size = usize::from(argument) * [1, 5, 80, 1][usize::from(tag >> 5 & 3)];
    let op = match tag >> 2 & 7 {
        0 => Op::Read(Mode::Plain, size),
        1 => Op::Read(Mode::PastLoss, size),
        2 => Op::Read(Mode::UntilLoss, size),
        3 => Op::Read(Mode::PastOutput, size),
        4 => Op::Write(size),
        5 => Op::Flush,
        6 => Op::Close,
        _ => Op::Update,
    };
    let patience = if tag & 0x80 == 0 {
        usize::MAX
    } else {
        1 + usize::from(argument % 3)
    };
    (op, patience)
}

impl Script {
    /// More calls or polls than anything can take: each uses up a cue, or gets further.
    pub fn calls(&self) -> usize {
        let cues = self.cues.iter().flatten().flatten();
        10_000 + 2 * cues.map(|&(calls, _)| usize::from(calls)).sum::<usize>()
    }

    pub fn read(data: &[u8]) -> Option<Self> {
        let (&[first, second, low, high], pairs) = data.split_first_chunk::<4>()?;
        let driver = match first & 3 {
            0 => Driver::Blocking,
            1 => Driver::Futures,
            _ => Driver::Tokio,
        };
        let has = |byte: u8, bit: u8| byte & 1 << bit != 0;
        let place = usize::from(u16::from_le_bytes([low, high]));
        let mut script = Self {
            driver,
            tls13: has(first, 2),
            at_server: has(first, 3),
            end_first: has(first, 4),
            waits: has(first, 5),
            one_task: has(first, 6),
            times_out: has(first, 7),
            finale: match second & 3 {
                1 => Finale::Fails,
                2 => Finale::Silence,
                _ => Finale::Over,
            },
            strict: has(second, 2),
            gone: has(second, 3),
            new_wakers: has(second, 4),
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
    if input.len() < 4 {
        input.resize(4, 0);
    }
    for _ in 0..1 + rng.below(4) {
        let pairs = (input.len() - 4) / 2;
        let at = 4 + 2 * rng.below(pairs + 1);
        match rng.below(8) {
            0 => input[rng.below(2)] ^= 1 << rng.below(8),
            1 => {
                // A place in the handshake, or none.
                let place = if rng.below(2) == 0 {
                    0
                } else {
                    rng.below(1600)
                };
                let [low, high, ..] = place.to_le_bytes();
                input[2..4].copy_from_slice(&[low, high]);
            }
            2 if at + 1 < input.len() => input[at + 1] = rng.byte(),
            3 if at + 1 < input.len() => input[at] ^= 4 << rng.below(6),
            4 if at + 1 < input.len() => {
                let last = 1 + rng.below(((input.len() - at) / 2).min(8));
                drop(input.drain(at..at + 2 * last));
            }
            5 if at + 1 < input.len() => {
                let pair = [input[at], input[at + 1]];
                let to = 4 + 2 * rng.below(pairs + 1);
                drop(input.splice(to..to, pair));
            }
            6 if other.len() >= 6 => {
                let there = (other.len() - 4) / 2;
                let from = rng.below(there);
                let many = 1 + rng.below((there - from).min(16));
                let piece = &other[4 + 2 * from..4 + 2 * (from + many)];
                drop(input.splice(at..at, piece.iter().copied()));
            }
            _ => drop(input.splice(at..at, [rng.byte(), rng.byte()])),
        }
    }
}
