//! Decode fuzzer input into timed scripts for the shared line.
use std::{io, sync::Arc, time::Duration};
use straumr_fuzz_engine::wire::{Break, Cue, End, Found, Full, Side, Way, Wire};
pub use straumr_test_ws::line::*;

/// How an input ends the connection. The last one is the word of the peer of a TLS stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Last {
    Silence,
    Eof,
    Fails(io::ErrorKind),
    Alert,
}

pub fn alert() -> io::Error {
    use straumr_dial::straumr_tls::tls::{AlertDescription, Error};
    let alert = Error::AlertReceived(AlertDescription::AccessDenied);
    io::Error::new(io::ErrorKind::InvalidData, alert)
}

impl Last {
    pub fn of(byte: u8) -> Self {
        use io::ErrorKind::{ConnectionAborted, ConnectionReset, UnexpectedEof};
        match byte % 6 {
            0 => Self::Silence,
            1 => Self::Eof,
            2 => Self::Fails(ConnectionReset),
            3 => Self::Fails(ConnectionAborted),
            4 => Self::Fails(UnexpectedEof),
            _ => Self::Alert,
        }
    }

    pub fn end(self) -> Option<End> {
        use io::ErrorKind::{ConnectionAborted, ConnectionReset, UnexpectedEof};
        Some(match self {
            Self::Silence => return None,
            Self::Eof => End::Eof,
            Self::Alert => End::Fails(alert),
            Self::Fails(ConnectionReset) => End::Fails(|| ConnectionReset.into()),
            Self::Fails(ConnectionAborted) => End::Fails(|| ConnectionAborted.into()),
            Self::Fails(_) => End::Fails(|| UnexpectedEof.into()),
        })
    }
}

/// The bytes of an input, one after the other, and 0 behind them.
pub struct Input<'a>(pub &'a [u8]);

impl Input<'_> {
    pub fn byte(&mut self) -> u8 {
        self.0.split_off_first().copied().unwrap_or(0)
    }
    /// A time, in steps of 10 ms.
    pub fn time(&mut self) -> u64 {
        u64::from(self.byte()) * 10
    }
    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.0.len());
        self.0.split_off(..n).unwrap_or_default().to_vec()
    }
}

/// How a transport misbehaves, whatever goes over it.
#[derive(Clone, Debug)]
pub struct Faults {
    pub breaks: Option<Break>,
    pub full: Option<Full>,
    pub last: Last,
    /// Behind the last part.
    pub last_after: u64,
    answers: Vec<u8>,
    /// Reads are held off in one long run: from which read on, how often, and how.
    run: Option<(u16, u16, Cue)>,
    cost: u64,
}

/// How many bytes [`Faults::read`] takes before the number of answers.
pub const FAULTS: usize = 10;

impl Faults {
    pub fn read(input: &mut Input<'_>) -> Self {
        use io::ErrorKind::{
            BrokenPipe, ConnectionReset, NotConnected, Other, TimedOut, WouldBlock,
        };
        let kinds = [
            BrokenPipe,
            ConnectionReset,
            TimedOut,
            NotConnected,
            Other,
            WouldBlock,
        ];
        let broken = input.byte();
        let after = usize::from(input.byte());
        let found = [Found::Writing, Found::Flushing, Found::Reading];
        let breaks = usize::from(broken % 4).checked_sub(1).map(|n| Break {
            after,
            found: found[n],
            kind: kinds[usize::from(broken / 4) % kinds.len()],
        });
        let (after, until) = (usize::from(input.byte()), input.time());
        let full = (until > 0).then_some(Full {
            after,
            until: ms(until).into(),
        });
        let (last, last_after) = (Last::of(input.byte()), input.time());
        let (how, from) = (input.byte(), u16::from(input.byte()));
        let (times, cost) = (u16::from(input.byte()) * 8, u64::from(input.byte() % 32));
        let cue = [Cue::Interrupted, Cue::PutOff, Cue::Yielded][usize::from(how % 3)];
        let count = usize::from(input.byte() % 32);
        Self {
            breaks,
            full,
            last,
            last_after,
            answers: input.take(count),
            run: (times > 0).then_some((from, times, cue)),
            cost,
        }
    }

    /// Nothing but cuts and calls that are held off a few times is left, and the input ends. No time
    /// goes by over that.
    pub fn still(&mut self) {
        (self.breaks, self.full, self.run) = (None, None, None);
        self.last_after = 0;
        if self.last == Last::Silence {
            self.last = Last::Eof;
        }
    }

    /// What the calls that were held off have cost since `from`, and the one that was under way.
    pub fn cost(&self, calls: &[Call], from: u64) -> u64 {
        let off = |call: &&Call| call.came == Came::Off && call.at >= from;
        let off = u64::try_from(calls.iter().filter(off).count()).unwrap();
        (off + 1) * u64::try_from(self.step().as_millis()).unwrap()
    }

    /// No time goes by in any call.
    pub fn timed(&self) -> bool {
        self.step().is_zero()
    }

    /// No long run, and no time goes by while anybody is at work. Then everything has its exact time.
    pub fn exact(&self) -> bool {
        self.run.is_none()
    }

    /// `yields`: a stream may end a poll without a word.
    pub fn wire(&mut self, yields: bool) -> Wire {
        if !yields {
            for byte in &mut self.answers {
                if *byte < 20 {
                    *byte += 20;
                }
            }
            if let Some((_, _, cue @ Cue::Yielded)) = &mut self.run {
                *cue = Cue::PutOff;
            }
        }
        let mut wire = Wire::new(&self.answers);
        if let Some((from, times, cue)) = self.run {
            wire.script(Side::Input, [(from, Cue::Take(4096)), (times, cue)]);
        }
        (wire.breaks, wire.full) = (self.breaks, self.full);
        wire
    }

    /// The line that all of `parts` comes over.
    pub fn line(&mut self, yields: bool, parts: &Parts, clock: Arc<dyn Time>) -> Line {
        let mut wire = self.wire(yields);
        parts.push_to(&mut wire, self);
        Line::new(wire, clock, self.step())
    }

    /// What a call takes that is held off.
    pub fn step(&self) -> Duration {
        ms(if self.exact() { 0 } else { self.cost })
    }
}

/// `kind` as a driver tells it, to which a timeout of the stream is its end.
pub fn told(kind: io::ErrorKind) -> io::ErrorKind {
    straumr_host::stream::over(kind.into()).kind()
}

/// This much more in the number of parts says that what is left never comes.
pub const NO_REST: u8 = 0x80;

/// Input in parts, each with its time, and the times of its single bytes.
#[derive(Clone, Debug, Default)]
pub struct Parts(pub Vec<(u64, Vec<u8>)>);

impl Parts {
    /// `cuts` parts with a time and a length each, and one for all that is left, unless that
    /// never comes.
    pub fn read(input: &mut Input<'_>) -> Self {
        Self::made(input, None)
    }

    /// The same of these bytes, which are not in the input.
    pub fn cut(input: &mut Input<'_>, bytes: &[u8]) -> Self {
        Self::made(input, Some(Input(bytes)))
    }

    fn made(input: &mut Input<'_>, bytes: Option<Input<'_>>) -> Self {
        let count = input.byte();
        let cuts: Vec<_> = (0..count % 16)
            .map(|_| (input.time(), usize::from(input.byte())))
            .collect();
        let mut bytes = bytes.unwrap_or(Input(input.0));
        let mut now = 0;
        let mut parts = Vec::new();
        for (after, len) in cuts {
            now += after;
            parts.push((now, bytes.take(len)));
        }
        if count & NO_REST == 0 {
            parts.push((now, bytes.take(usize::MAX)));
        }
        parts.retain(|(_, bytes)| !bytes.is_empty());
        Self(parts)
    }

    pub fn last(&self) -> u64 {
        self.0.last().map_or(0, |(at, _)| *at)
    }

    /// When the first `n` bytes were there.
    pub fn arrival(&self, n: usize) -> u64 {
        let mut left = n;
        for (at, bytes) in &self.0 {
            if left <= bytes.len() {
                return *at;
            }
            left -= bytes.len();
        }
        self.last()
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, part)| part).copied().collect()
    }

    pub fn push_to(&self, wire: &mut Wire, faults: &Faults) {
        for (at, bytes) in &self.0 {
            wire.push(ms(*at), bytes);
        }
        if let Some(end) = faults.last.end() {
            wire.end(ms(self.last() + faults.last_after), end);
        }
    }
}

/// How many bytes the first calls have read, up to the one with this number.
pub fn read_by(calls: &[Call], last: usize) -> usize {
    let reads = calls[..=last].iter().filter(|call| call.way == Way::Read);
    reads
        .map(|call| match call.came {
            Came::Bytes(n) => n,
            _ => 0,
        })
        .sum()
}

/// The number of the read with which the first `n` bytes were all there.
pub fn read_of(calls: &[Call], n: usize) -> Option<usize> {
    let mut got = 0;
    calls.iter().position(|call| {
        if let (Way::Read, Came::Bytes(more)) = (call.way, call.came) {
            got += more;
            return got >= n;
        }
        false
    })
}

/// The first call that told of the loss.
pub fn loss_of(calls: &[Call]) -> Option<usize> {
    calls.iter().position(|call| call.loss)
}
