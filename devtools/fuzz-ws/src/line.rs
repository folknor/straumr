//! A [`Wire`] with the traits of a stream, the time that goes with it, and a numbered record of
//! every call. The oracles of the targets go by that record: what the code under test has seen, in
//! which order and when.

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SleepId(u64);

use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};

use straumr_fuzz_engine::wire::{Answer, Break, Cue, End, Found, Full, Side, Way, Wire};
use straumr_time::{Clock, Sleep};
use tokio::io::ReadBuf;

/// More calls than any input can need. It is what ends a poll that never does.
const MOST_CALLS: usize = 200_000;

pub const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A clock that a [`Line`] can move while somebody is at work.
pub trait Time: Clock {
    /// Time that a call takes.
    fn slip(&self, by: Duration);
    /// A sleep for input or room, whose wake is the only sign of it.
    fn arrival(&self, at: Instant) -> Sleep;
    /// What has come of a call.
    fn heard(&self, _: Came) {}
}

/// Time that stands still while anybody has something to do.
///
/// Polled tasks are run by [`drive`], which moves it. A blocking driver parks its thread, where
/// nobody could. So with `parks` each poll of a sleep asks for another, and one that has seen a whole
/// round of the driver's loop go by without a call that came to anything moves the time. A round that
/// ended with a call that was put off or interrupted is none. Nor is the first one without any call: a
/// driver that has used up its turn lets others have theirs before it makes the next.
#[derive(Clone)]
pub struct Virtual {
    state: Arc<Mutex<State>>,
    parks: bool,
}

struct State {
    now: Instant,
    /// What happens for each call that came to something, and each move.
    moves: u64,
    calls: u64,
    /// The number of the last call, if it was put off or interrupted.
    off: Option<u64>,
    sleeps: BTreeMap<SleepId, (Instant, Option<Waker>)>,
    made: u64,
}

impl Virtual {
    pub fn new(parks: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(State {
                // own clock: only the distance from here counts.
                now: Instant::now(),
                moves: 0,
                calls: 0,
                off: None,
                sleeps: BTreeMap::new(),
                made: 0,
            })),
            parks,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Moves to the first end of all sleeps and wakes whoever waits for it. False if there is none.
    pub fn advance(&self) -> bool {
        let mut state = self.state();
        let now = state.now;
        let ends = state.sleeps.values().map(|&(at, _)| at);
        let Some(next) = ends.filter(|&at| at > now).min() else {
            return false;
        };
        state.now = next;
        Self::fire(state);
        true
    }

    fn fire(mut state: MutexGuard<'_, State>) {
        state.moves += 1;
        let now = state.now;
        let due = state.sleeps.values_mut().filter(|(at, _)| *at <= now);
        let wakers: Vec<_> = due.filter_map(|(_, waker)| waker.take()).collect();
        drop(state);
        wakers.into_iter().for_each(Waker::wake);
    }

    fn sleep(&self, at: Instant, alarm: bool) -> Sleep {
        let mut state = self.state();
        state.made += 1;
        let id = SleepId(state.made);
        state.sleeps.insert(id, (at, None));
        drop(state);
        Box::pin(Nap {
            clock: self.clone(),
            id,
            at,
            alarm: alarm && self.parks,
            seen: None,
            idle: false,
        })
    }
}

// own clock: the target moves it.
impl Clock for Virtual {
    fn base(&self) -> straumr_time::TimeBase {
        static ID: std::sync::LazyLock<straumr_time::Timeline> =
            std::sync::LazyLock::new(straumr_time::Timeline::unique);
        straumr_time::TimeBase::Independent(*ID)
    }
    fn now(&self) -> Instant {
        self.state().now
    }
    fn sleep_until(&self, at: Instant) -> Sleep {
        self.sleep(at, true)
    }
}

impl Time for Virtual {
    fn slip(&self, by: Duration) {
        if !by.is_zero() {
            let mut state = self.state();
            state.now += by;
            Self::fire(state);
        }
    }
    fn arrival(&self, at: Instant) -> Sleep {
        self.sleep(at, false)
    }
    fn heard(&self, came: Came) {
        let mut state = self.state();
        state.calls += 1;
        state.off = (came == Came::Off).then_some(state.calls);
        state.moves += u64::from(!matches!(came, Came::Off | Came::Nothing));
    }
}

struct Nap {
    clock: Virtual,
    id: SleepId,
    at: Instant,
    alarm: bool,
    /// The moves and the calls there were by the last poll.
    seen: Option<(u64, u64)>,
    /// A round without any call has gone by since the last one.
    idle: bool,
}

impl Future for Nap {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.clock.state();
        let (still, idle) = self.seen.map_or((false, false), |(moves, calls)| {
            (moves == state.moves, calls == state.calls)
        });
        // Whoever has looked and found nothing waits. Behind a call that was held off, or without one,
        // it takes another round to know.
        let looked = !idle && state.off.is_none();
        let quiet = still && (looked || idle && self.idle);
        if state.now < self.at && self.alarm && quiet {
            drop(state);
            assert!(self.clock.advance(), "this sleep is one");
            state = self.clock.state();
        }
        if state.now >= self.at {
            return Poll::Ready(());
        }
        let seen = (state.moves, state.calls);
        let waker = cx.waker().clone();
        let known = state.sleeps.insert(self.id, (self.at, Some(waker)));
        drop(state);
        drop(known);
        if self.alarm {
            self.seen = Some(seen);
            self.idle = still && idle;
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for Nap {
    fn drop(&mut self) {
        let gone = self.clock.state().sleeps.remove(&self.id);
        drop(gone);
    }
}

/// Tells whether a task was woken.
#[derive(Default)]
pub struct Woken(AtomicBool);
impl Woken {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Polls each task only when it was woken, and lets time pass only when none is. `look` runs behind
/// each poll with the number of the task and the flags of all. A task that waits for nothing at all
/// has lost its wake.
pub fn drive(
    clock: &Virtual,
    tasks: &mut [Pin<Box<dyn Future<Output = ()> + '_>>],
    mut look: impl FnMut(usize, &[Arc<Woken>]),
) {
    let flags: Vec<Arc<Woken>> = tasks.iter().map(|_| Arc::default()).collect();
    for flag in &flags {
        flag.wake_by_ref();
    }
    let mut done = vec![false; tasks.len()];
    while done.contains(&false) {
        let mut ran = false;
        for (at, task) in tasks.iter_mut().enumerate() {
            if done[at] || !flags[at].0.swap(false, Ordering::SeqCst) {
                continue;
            }
            ran = true;
            let waker = Waker::from(Arc::clone(&flags[at]));
            done[at] = task
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready();
            look(at, &flags);
        }
        assert!(ran || clock.advance(), "nobody is woken any more");
    }
}

/// What came of a call, for the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Came {
    /// So many bytes, of a read or a write.
    Bytes(usize),
    /// A flush or a close.
    Done,
    /// Nothing, and that is so.
    Nothing,
    /// It was put off or interrupted, so nobody knows.
    Off,
    Failed(io::ErrorKind),
}

#[derive(Clone, Copy, Debug)]
pub struct Call {
    pub way: Way,
    pub at: u64,
    pub came: Came,
    /// The caller has heard here that its output is lost: a write or flush failed, or it was said
    /// beside a read to somebody who listens.
    pub loss: bool,
    /// How much of the output a flush has passed on by now, and how much there is.
    pub flushed: usize,
    pub output: usize,
}

struct Inner {
    wire: Wire,
    clock: Arc<dyn Time>,
    start: Instant,
    /// What a call takes that is held off.
    cost: Duration,
    waits: [Option<(Duration, Sleep)>; 2],
    calls: Vec<Call>,
    flushed: usize,
    gate: Option<Gate>,
    gate_opened: Option<Duration>,
}

/// Input that comes only once there is a request for it. Its times count from there.
pub struct Gate {
    /// Asked with the output that a flush has passed on, or with all of it and `true` once that is
    /// lost.
    pub when: fn(&[u8], bool) -> bool,
    pub parts: Vec<(u64, Vec<u8>)>,
    pub end: Option<(u64, End)>,
}

/// Every clone is the same line, so a target keeps one while the driver has another.
#[derive(Clone)]
pub struct Line(Arc<Mutex<Inner>>);

impl Line {
    pub fn new(wire: Wire, clock: Arc<dyn Time>, cost: Duration) -> Self {
        let start = clock.now();
        Self(Arc::new(Mutex::new(Inner {
            wire,
            clock,
            start,
            cost,
            waits: [None, None],
            calls: Vec::new(),
            flushed: 0,
            gate: None,
            gate_opened: None,
        })))
    }

    pub fn gated(self, gate: Gate) -> Self {
        self.inner().gate = Some(gate);
        self
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Milliseconds since the line was made.
    pub fn now(&self) -> u64 {
        let inner = self.inner();
        inner.millis(inner.elapsed())
    }

    /// The number of the next call.
    pub fn count(&self) -> usize {
        self.inner().calls.len()
    }

    pub fn calls(&self) -> Vec<Call> {
        self.inner().calls.clone()
    }

    pub fn output(&self) -> Vec<u8> {
        self.inner().wire.output().to_vec()
    }

    /// How much of the output a flush has passed on.
    pub fn flushed(&self) -> usize {
        self.inner().flushed
    }

    /// When the input of the [`Gate`] began.
    pub fn gate_opened(&self) -> Option<u64> {
        let inner = self.inner();
        inner.gate_opened.map(|at| inner.millis(at))
    }

    fn call<T: Size>(
        &self,
        cx: &mut Context<'_>,
        way: Way,
        run: impl FnOnce(&mut Wire, Duration) -> Answer<T>,
    ) -> Poll<io::Result<T>> {
        self.inner().call(way, run, Some(cx)).poll(cx)
    }
}

/// What the record says of a success.
trait Size {
    fn came(&self) -> Came;
}
impl Size for usize {
    fn came(&self) -> Came {
        Came::Bytes(*self)
    }
}
impl Size for () {
    fn came(&self) -> Came {
        Came::Done
    }
}

impl Inner {
    fn elapsed(&self) -> Duration {
        self.clock.now().saturating_duration_since(self.start)
    }

    fn millis(&self, time: Duration) -> u64 {
        u64::try_from(time.as_millis()).unwrap()
    }

    fn call<T: Size>(
        &mut self,
        way: Way,
        run: impl FnOnce(&mut Wire, Duration) -> Answer<T>,
        cx: Option<&mut Context<'_>>,
    ) -> Answer<T> {
        assert!(self.calls.len() < MOST_CALLS, "this never ends");
        let now = self.elapsed();
        let listens = straumr_time::waits_past_loss();
        let answer = run(&mut self.wire, now);
        let came = match &answer {
            Answer::Ready(done) => done.came(),
            Answer::Nothing => Came::Nothing,
            Answer::PutOff | Answer::Yielded | Answer::Interrupted => Came::Off,
            Answer::Throw => unreachable!("no scripted throws in WebSocket cues"),
            Answer::Failed(error) => Came::Failed(error.kind()),
        };
        let failed = matches!(came, Came::Failed(_));
        let said = self.wire.breaks.is_some_and(|b| b.found == Found::Reading)
            && self.wire.lost().is_some();
        let output = self.wire.output().len();
        if way == Way::Flush && came == Came::Done {
            self.flushed = output;
        }
        self.calls.push(Call {
            way,
            at: self.millis(now),
            came,
            loss: match way {
                Way::Read => listens && said && !failed,
                Way::Write | Way::Flush => failed,
                Way::Close => false,
            },
            flushed: self.flushed,
            output,
        });
        self.open_gate(now);
        self.clock.heard(came);
        match came {
            Came::Nothing => {
                if let Some(cx) = cx {
                    self.wait(way, now, cx);
                }
            }
            Came::Off => self.clock.slip(self.cost),
            _ => {}
        }
        answer
    }

    fn open_gate(&mut self, now: Duration) {
        let passed = |gate: &mut Gate| {
            let lost = self.wire.lost().is_some();
            let output = self.wire.output();
            let there = if lost { output.len() } else { self.flushed };
            (gate.when)(&output[..there], lost)
        };
        if let Some(gate) = self.gate.take_if(passed) {
            self.gate_opened = Some(now);
            for (at, bytes) in &gate.parts {
                self.wire.push(now + ms(*at), bytes);
            }
            if let Some((at, end)) = gate.end {
                self.wire.end(now + ms(at), end);
            }
        }
    }

    /// The time at which a call of this kind can come to something.
    fn next(&mut self, way: Way, now: Duration) -> Option<Duration> {
        if way != Way::Read {
            return self
                .wire
                .full
                .and_then(|full| match full.until {
                    straumr_time::Timeout::After(t) => Some(t),
                    straumr_time::Timeout::Off => None,
                })
                .filter(|&at| at > now);
        }
        let full = self.wire.full.take();
        let next = self.wire.next(now);
        self.wire.full = full;
        next
    }

    /// The two directions can have a task each.
    fn wait(&mut self, way: Way, now: Duration, cx: &mut Context<'_>) {
        let next = self.next(way, now);
        let (clock, start) = (&self.clock, self.start);
        let slot = &mut self.waits[usize::from(way != Way::Read)];
        if slot.as_ref().map(|(at, _)| *at) != next {
            *slot = next.map(|at| (at, clock.arrival(start + at)));
        }
        if let Some((_, sleep)) = slot
            && sleep.as_mut().poll(cx).is_ready()
        {
            *slot = None;
            cx.waker().wake_by_ref();
        }
    }
}

impl futures_lite::AsyncRead for Line {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.call(cx, Way::Read, |wire, now| wire.read(now, buf))
    }
}

impl futures_lite::AsyncWrite for Line {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.call(cx, Way::Write, |wire, now| wire.write(now, bytes))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call(cx, Way::Flush, Wire::flush)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call(cx, Way::Close, Wire::close)
    }
}

impl tokio::io::AsyncRead for Line {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = futures_lite::AsyncRead::poll_read(self, cx, buf.initialize_unfilled());
        read.map_ok(|n| buf.advance(n))
    }
}

impl tokio::io::AsyncWrite for Line {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        futures_lite::AsyncWrite::poll_write(self, cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_lite::AsyncWrite::poll_flush(self, cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_lite::AsyncWrite::poll_close(self, cx)
    }
}

/// A stream that blocks and keeps to no time. It waits by moving the clock, and says that it timed
/// out where it would wait for ever.
pub struct Blocking(pub Line);

impl Blocking {
    fn call<T: Size>(
        &self,
        way: Way,
        mut run: impl FnMut(&mut Wire, Duration) -> Answer<T>,
    ) -> io::Result<T> {
        let mut inner = self.0.inner();
        loop {
            match inner.call(way, &mut run, None) {
                Answer::Nothing => {
                    let now = inner.elapsed();
                    let next = inner.next(way, now).ok_or(io::ErrorKind::TimedOut)?;
                    inner.clock.slip(next - now);
                }
                Answer::PutOff | Answer::Yielded => {}
                answer => return answer.blocking(),
            }
        }
    }
}

impl io::Read for Blocking {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.call(Way::Read, |wire, now| wire.read(now, buf))
    }
}

impl io::Write for Blocking {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.call(Way::Write, |wire, now| wire.write(now, bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.call(Way::Flush, Wire::flush)
    }
}

/// Tells what happened if a check fails, for whoever replays the input.
pub struct Story<'a>(pub &'a Line);
impl Drop for Story<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let calls = self.0.calls();
            for (n, call) in calls.iter().enumerate() {
                // Of a long run the first and the last.
                if n < 40 || n + 30 > calls.len() {
                    eprintln!("{n} {call:?}");
                }
            }
        }
    }
}

/// The same for what a target knows.
pub struct Said<'a, T: std::fmt::Debug>(pub &'a T);
impl<T: std::fmt::Debug> Drop for Said<'_, T> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{:?}", self.0);
        }
    }
}

/// How an input ends the connection. The last one is the word of the peer of a TLS stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Last {
    Silence,
    Eof,
    Fails(io::ErrorKind),
    Alert,
}

pub fn alert() -> io::Error {
    use straumr_http::straumr_tls::tls::{AlertDescription, Error};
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
    straumr_time::over(kind.into()).kind()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use straumr_time::Cutoff;

    /// A wait that parks its thread sees the end of the inner time before that of the outer one,
    /// whatever is put off meanwhile, and input as soon as it is there.
    #[test]
    fn time_goes_on_when_a_whole_round_came_to_nothing() {
        let clock = Virtual::new(true);
        let cutoff = |n| Cutoff::after(Arc::<Virtual>::clone(&clock), ms(n));
        let mut wire = Wire::new(&[0, 25, 45]);
        wire.push(ms(300), b"x");
        let line = Line::new(wire, Arc::<Virtual>::clone(&clock), Duration::ZERO);
        let read = |mut line: Line| async move {
            poll_fn(move |cx| {
                let read = futures_lite::AsyncRead::poll_read(Pin::new(&mut line), cx, &mut [0]);
                straumr_time::poll_again(read, cx)
            })
            .await
        };
        let (outer, inner) = (cutoff(1000), cutoff(200));
        let nested = outer.race(
            inner.race(read(line.clone()), io::ErrorKind::TimedOut.into()),
            { io::ErrorKind::Other.into() },
        );
        let late = futures_lite::future::block_on(nested).unwrap_err();
        assert_eq!((late.kind(), line.now()), (io::ErrorKind::TimedOut, 200));
        let there = outer.race(read(line.clone()), io::ErrorKind::Other.into());
        assert_eq!(futures_lite::future::block_on(there).unwrap(), 1);
        assert_eq!(line.now(), 300);
    }

    /// A round without a call, behind one that was put off, is a turn for others and no silence.
    #[test]
    fn a_turn_for_others_behind_a_call_that_was_put_off_takes_no_time() {
        let clock = Virtual::new(true);
        let mut wire = Wire::new(&[25, 255]);
        wire.push(ms(0), b"x");
        let mut line = Line::new(wire, Arc::<Virtual>::clone(&clock), Duration::ZERO);
        let mut round = 0;
        let read = poll_fn(|cx| {
            round += 1;
            if round == 2 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let read = futures_lite::AsyncRead::poll_read(Pin::new(&mut line), cx, &mut [0]);
            straumr_time::poll_again(read, cx)
        });
        let cutoff = Cutoff::after(Arc::<Virtual>::clone(&clock), ms(1000));
        let read = cutoff.race(read, io::ErrorKind::TimedOut.into());
        assert_eq!(futures_lite::future::block_on(read).unwrap(), 1);
        assert_eq!((round, line.now()), (3, 0));
    }
}
