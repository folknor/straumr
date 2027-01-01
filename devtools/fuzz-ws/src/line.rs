//! Decode fuzzer input into timed scripts for the shared line.
use std::{io, sync::Arc, time::Duration};
use straumr_fuzz_engine::wire::{Break, Cue, End, Found, Full, Side, Way, Wire};
pub use straumr_test_ws::line::*;

pub const fn millis_exact(d: Duration) -> u64 {
    assert!(d.subsec_nanos().is_multiple_of(1_000_000));
    assert!(d.as_millis() <= u64::MAX as u128);
    d.as_secs() * 1000 + d.subsec_millis() as u64
}

pub const ANSWER: u64 = millis_exact(straumr_host::stream::LAST_ANSWER_TIME);
const TICK_MS: u64 = 10;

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
        u64::from(self.byte()) * TICK_MS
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

// Preserve all alias bytes. Reading a partial header pads it with
// zeros just as reading individual fields does.
macro_rules! header {
    ($($field:ident),+) => {
        #[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
        pub struct Header { $(pub $field: u8),+ }
        impl Header {
            fn read(input: &mut Input<'_>) -> Self { Self { $($field: input.byte()),+ } }
            fn write(self, to: &mut Vec<u8>) { to.extend([$(self.$field),+]); }
        }
    };
}

header!(
    broken, after, full_after, until, last, delay, hold, from, repeats, cost
);

impl Header {
    pub fn cuts(
        self,
        mut prefix: Vec<u8>,
        answers: &[u8],
        cuts: &[(u8, u8)],
        rest: bool,
    ) -> Vec<u8> {
        assert!(answers.len() < 32 && cuts.len() < 16);
        self.write(&mut prefix);
        prefix.push(u8::try_from(answers.len()).unwrap());
        prefix.extend(answers);
        prefix.push(u8::try_from(cuts.len()).unwrap() | if rest { 0 } else { NO_REST });
        prefix.extend(cuts.iter().flat_map(|&(after, len)| [after, len]));
        prefix
    }

    pub fn parts(self, prefix: Vec<u8>, answers: &[u8], parts: &[(u8, &[u8])]) -> Vec<u8> {
        let cuts: Vec<_> = parts
            .iter()
            .map(|(after, bytes)| (*after, u8::try_from(bytes.len()).unwrap()))
            .collect();
        let mut seed = self.cuts(prefix, answers, &cuts, true);
        seed.extend(parts.iter().flat_map(|(_, bytes)| *bytes));
        seed
    }
}

#[test]
fn fault_headers_preserve_offsets_and_zero_fill() {
    let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    for n in 0..=bytes.len() {
        let mut input = Input(&bytes[..n]);
        let h = Header::read(&mut input);
        let mut out = Vec::new();
        h.write(&mut out);
        assert_eq!(out.len(), 10);
        assert_eq!(out[..n.min(10)], bytes[..n.min(10)]);
        assert!(out[n.min(10)..].iter().all(|&b| b == 0));
        assert_eq!(input.0, &bytes[n.min(10)..n]);
    }
}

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
        let h = Header::read(input);
        let broken = h.broken;
        let after = usize::from(h.after);
        let found = [Found::Writing, Found::Flushing, Found::Reading];
        let breaks = usize::from(broken % 4).checked_sub(1).map(|n| Break {
            after,
            found: found[n],
            kind: kinds[usize::from(broken / 4) % kinds.len()],
        });
        let (after, until) = (usize::from(h.full_after), u64::from(h.until) * TICK_MS);
        let full = (until > 0).then_some(Full {
            after,
            until: ms(until).into(),
        });
        let (last, last_after) = (Last::of(h.last), u64::from(h.delay) * TICK_MS);
        let (how, from) = (h.hold, u16::from(h.from));
        let (times, cost) = (u16::from(h.repeats) * 8, u64::from(h.cost % 32));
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
        let mut wire = Wire::new(&self.answers);
        if !yields {
            wire = wire.without_yields();
        }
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

/// An instant on the line's millisecond clock. Only offsets may be added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct At(pub u64);
impl std::ops::Add<u64> for At {
    type Output = Self;
    fn add(self, ms: u64) -> Self {
        Self(self.0 + ms)
    }
}
impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}ms", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Written(pub usize);

/// The gap after this many calls, including the gap before the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Boundary(pub usize);
impl Boundary {
    pub fn includes(self, call: CallNo) -> bool {
        call.0 < self.0
    }
    pub fn last(self) -> Option<CallNo> {
        self.0.checked_sub(1).map(CallNo)
    }
    pub fn until(self, end: Self) -> std::ops::Range<usize> {
        self.0..end.0
    }
    pub fn through(self, end: Self) -> impl Iterator<Item = Self> {
        (self.0..=end.0).map(Self)
    }
    pub fn prefix<T>(self, all: &[T]) -> &[T] {
        &all[..self.0]
    }
}
impl CallNo {
    pub fn after(self) -> Boundary {
        Boundary(self.0 + 1)
    }
    pub fn before(self) -> Boundary {
        Boundary(self.0)
    }
}

#[test]
fn empty_and_simultaneous() {
    let start = Boundary(0);
    assert!(start.last().is_none());
    assert!(!start.includes(CallNo(0)));
    assert!(start.until(start).is_empty());
    assert_eq!(start.through(start).collect::<Vec<_>>(), [start]);
    let first = CallNo(0).after();
    assert!(first.includes(CallNo(0)) && !first.includes(CallNo(1)));
    assert_eq!(first.last().unwrap().0, 0);
    let events = [At(7), At(7)];
    assert_eq!(first.prefix(&events), [At(7)]);
    assert_eq!(events[first.until(Boundary(2))], [At(7)]);
}

/// An inclusive index into a call trace or one of its prefixes.
/// A call count (an exclusive boundary) must first lose one.
#[derive(Clone, Copy, Debug)]
pub struct CallNo(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteCount(pub usize);

/// How many bytes the first calls have read, up to the one with this number.
pub fn read_by(calls: &[Call], CallNo(last): CallNo) -> ByteCount {
    let reads = calls[..=last].iter().filter(|call| call.way == Way::Read);
    ByteCount(
        reads
            .map(|call| match call.came {
                Came::Bytes(n) => n,
                _ => 0,
            })
            .sum(),
    )
}

/// The number of the read with which the first `n` bytes were all there.
pub fn read_of(calls: &[Call], ByteCount(n): ByteCount) -> Option<CallNo> {
    let mut got = 0;
    calls
        .iter()
        .position(|call| {
            if let (Way::Read, Came::Bytes(more)) = (call.way, call.came) {
                got += more;
                return got >= n;
            }
            false
        })
        .map(CallNo)
}

/// The first call that told of the loss.
pub fn loss_of(calls: &[Call]) -> Option<CallNo> {
    calls.iter().position(|call| call.loss).map(CallNo)
}
