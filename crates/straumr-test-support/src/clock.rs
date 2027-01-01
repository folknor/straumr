//! A clock for tests of what happens when the time is up.

use std::{
    collections::HashMap,
    io::Write,
    panic::{AssertUnwindSafe, Location, catch_unwind, resume_unwind},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{self, RecvTimeoutError},
    },
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant},
};
use straumr_base::time::{Clock, Sleep, UnixSecond, UnixTime, WallClock};
use straumr_host::SystemClock;
use straumr_test_wait::{PAUSE, until};

/// The time of the system, from a clock that does something each time it is asked: it stops a
/// server, panics, or looks who asks.
pub struct AskedClock<F>(F);

impl<F: Fn() + Send + Sync + 'static> AskedClock<F> {
    pub fn new(asked: F) -> Arc<Self> {
        Arc::new(Self(asked))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }
}

impl<F: Fn() + Send + Sync> Clock for AskedClock<F> {
    fn base(&self) -> straumr_base::time::TimeBase {
        straumr_base::time::TimeBase::System
    }
    fn now(&self) -> Instant {
        (self.0)();
        Instant::now()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        // real-time: it is the time of the system.
        SystemClock.sleep_until(at)
    }
}

/// The time of the system and what a function adds to that, which can grow at any time. Nobody
/// hears of that, so its sleeps look at it every few milliseconds.
pub struct SkewedClock<F>(Arc<straumr_base::time::TimeSource<F>>);

impl<F: Fn() -> Duration + Send + Sync + 'static> SkewedClock<F> {
    pub fn new(skew: F) -> Arc<Self> {
        Arc::new(Self(Arc::new(straumr_base::time::TimeSource::new(skew))))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }
}

impl<F: Fn() -> Duration + Send + Sync + 'static> Clock for SkewedClock<F> {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.0.base()
    }
    fn now(&self) -> Instant {
        Instant::now()
            .checked_add((self.0)())
            .expect("skew exceeds Instant range")
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let clock = Self(Arc::clone(&self.0));
        Box::pin(async move {
            loop {
                let left = at.saturating_duration_since(clock.now());
                if left.is_zero() {
                    return;
                }
                // real-time: the pause between two looks at the skew.
                SystemClock
                    .sleep_until(
                        Instant::now()
                            .checked_add(left.min(PAUSE))
                            .expect("recheck exceeds Instant range"),
                    )
                    .await;
            }
        })
    }
}

/// A position in the sequence of sleeps made on one hand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SleepMark {
    base: straumr_base::time::TimeBase,
    number: usize,
}

/// One operation's sleeps on one time source. A group must be requested
/// explicitly, even when its members happen to have the same deadline.
#[derive(Clone, Copy, Debug)]
pub enum Wait {
    One(Duration),
    Each(Duration),
}

impl Wait {
    fn left(self) -> Duration {
        match self {
            Self::One(left) | Self::Each(left) => left,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Readings(usize);

impl Readings {
    pub fn count(self) -> usize {
        self.0
    }
}

#[derive(Clone, Debug)]
enum Failure {
    Unserved(String),
    Missing(Duration, String),
    Condition(String),
    Ambiguous(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unserved(what) => write!(f, "there never was {what}"),
            Self::Missing(limit, what) => write!(f, "the clock waited {limit:?} for {what}"),
            Self::Condition(what) => write!(f, "the condition panicked of {what}"),
            Self::Ambiguous(what) => write!(f, "ambiguous wait: {what}"),
        }
    }
}

/// A clock that is moved by hand, and its calendar with it. Waker callbacks run outside
/// the lock. One that nobody moves stands still.
pub struct HandClock {
    hand: Arc<straumr_base::time::TimeSource<Mutex<Hand>>>,
    asked: Option<Asked>,
}

type Asked = Box<dyn Fn(&HandClock) + Send + Sync>;

struct Hand {
    now: Instant,
    /// The time by the calendar, if it knows.
    unix: Option<UnixTime>,
    sleeps: HashMap<usize, (Instant, Arc<Waker>)>,
    readings: usize,
    /// What passes before each reading.
    step: Duration,
    leaps: bool,
    /// How far ahead the end of each sleep was as it was made.
    armed: Vec<Duration>,
    made: usize,
    /// Why nobody can go by it any more.
    failed: Option<Failure>,
}

impl HandClock {
    const DATE: UnixSecond = crate::UnixValidity::CHECK_AT;

    fn made_of(now: Instant, unix: Option<UnixTime>, asked: Option<Asked>) -> Self {
        Self {
            hand: Arc::new(straumr_base::time::TimeSource::new(Mutex::new(Hand {
                now,
                unix,
                sleeps: HashMap::new(),
                readings: 0,
                step: Duration::ZERO,
                leaps: false,
                armed: Vec::new(),
                made: 0,
                failed: None,
            }))),
            asked,
        }
    }

    pub fn at(now: Instant) -> Arc<Self> {
        Arc::new(Self::made_of(now, Some(Self::DATE.into()), None))
    }

    pub fn new() -> Arc<Self> {
        Self::at(Instant::now())
    }

    /// Its calendar begins at this time.
    pub fn dated(unix: impl Into<UnixTime>) -> Arc<Self> {
        Arc::new(Self::made_of(Instant::now(), Some(unix.into()), None))
    }

    /// Its calendar does not know the time.
    pub fn undated() -> Arc<Self> {
        Arc::new(Self::made_of(Instant::now(), None, None))
    }

    /// Each reading is a step later than the one before it, whoever makes them.
    pub fn ticking(step: Duration) -> Arc<Self> {
        let clock = Self::new();
        clock.hand.lock().unwrap().step = step;
        clock
    }

    /// Whoever makes a sleep takes the time to its end, so that it is over at the first poll.
    pub fn leaping() -> Arc<Self> {
        let clock = Self::new();
        clock.hand.lock().unwrap().leaps = true;
        clock
    }

    /// `asked` runs before each reading, without the lock, so it may move the clock, panic, or
    /// hold up whoever asks. Another thread can read the time meanwhile. [`time`](Self::time)
    /// does not count as asking.
    pub fn asked(asked: impl Fn(&Self) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self::made_of(
            Instant::now(),
            Some(Self::DATE.into()),
            Some(Box::new(asked)),
        ))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }

    /// Set the calendar, or take it away.
    pub fn date(&self, unix: Option<UnixTime>) {
        self.hand.lock().unwrap().unix = unix;
    }

    /// Set the time, back as well, and wake whoever waits for one that has come.
    pub fn set(&self, now: Instant) {
        let mut hand = self.hand.lock().unwrap();
        if let Some(by) = now.checked_duration_since(hand.now) {
            Hand::advance(hand, by);
        } else {
            let back = hand.now.duration_since(now);
            hand.unix = hand.unix.and_then(|unix| unix.checked_sub(back));
            hand.now = now;
            Hand::advance(hand, Duration::ZERO);
        }
    }

    /// Move the time, and wake whoever waits for one that has come.
    pub fn advance(&self, by: Duration) {
        Hand::advance(self.hand.lock().unwrap(), by);
    }

    /// Advance without waking anybody.
    pub fn slip(&self, by: Duration) {
        self.hand.lock().unwrap().pass(by);
    }

    pub fn time(&self) -> straumr_base::time::Reading {
        self.base().reading(self.hand.lock().unwrap().now)
    }

    /// How often it was asked for the time.
    pub fn readings(&self) -> Readings {
        Readings(self.hand.lock().unwrap().readings)
    }

    /// The ends of the sleeps that are waited for, in their order.
    pub fn pending(&self) -> Vec<straumr_base::time::Reading> {
        let hand = self.hand.lock().unwrap();
        let mut ends: Vec<_> = hand.sleeps.values().map(|(end, _)| *end).collect();
        ends.sort_unstable();
        ends.into_iter()
            .map(|end| self.base().reading(end))
            .collect()
    }

    /// The complete history. Long-running tests may use marks instead.
    pub fn armed(&self) -> Vec<Duration> {
        let hand = self.hand.lock().unwrap();
        let history = hand.armed.clone();
        let total = hand.made;
        drop(hand);
        assert_eq!(history.len(), total, "sleep history truncated");
        history
    }

    /// A single wait must be unambiguous in this snapshot.
    #[track_caller]
    pub fn waiting(&self, wait: Wait) -> bool {
        let state = self.hand.lock().unwrap();
        let count = state
            .now
            .checked_add(wait.left())
            .map(|at| state.matching(at).count());
        drop(state);
        let count = count.expect("wait exceeds clock range");
        assert!(
            count <= 1 || matches!(wait, Wait::Each(_)),
            "ambiguous wait: {wait:?}"
        );
        count != 0
    }

    /// Only sleeps made after this call follow the mark.
    pub fn mark(&self) -> SleepMark {
        SleepMark {
            base: self.base(),
            number: self.hand.lock().unwrap().made,
        }
    }

    /// Wait for one pending sleep after the mark. A mark on a different
    /// hand cannot be followed. With no mark the whole hand must be unambiguous.
    #[track_caller]
    pub fn sleep_after(&self, mark: Option<SleepMark>) -> Option<SleepMark> {
        let base = self.base();
        let than = match mark {
            Some(mark) if mark.base != base => return None,
            Some(mark) => mark.number,
            None => 0,
        };
        let mut found = None;
        crate::eventually(&format!("a pending sleep after #{than}"), || {
            let hand = self.hand.lock().unwrap();
            let mut pending = hand.sleeps.keys().copied().filter(|id| *id > than);
            found = pending.next();
            let ambiguous = pending.next().is_some();
            drop(hand);
            assert!(!ambiguous, "multiple pending sleeps after #{than}");
            found.is_some()
        });
        Some(SleepMark {
            base,
            number: found?,
        })
    }

    /// Advance for the next matching sleep made after registration once
    /// `ready` holds. For `Each`, keep serving subsequent matches too.
    ///
    /// There has to be one such wait at least. If none has come within [`patience`](crate::patience),
    /// the clock fails: it wakes everybody who sleeps by it, and whoever asks it then for the time or
    /// polls a sleep panics. The caller owns the mover and verifies its
    /// result at the end of the operation, even if a driver retains the clock.
    ///
    /// Nobody can interrupt an operation that waits for something else than this clock, so bound it
    /// with [`crate::watched`] or a timeout on its task. That also speaks up for a second wait that
    /// is missing. `ready` must return.
    #[track_caller]
    pub fn run_out(&self, wait: Wait, ready: impl Fn() -> bool + Send + 'static) -> Mover {
        self.run_out_within(crate::patience(), wait, ready)
    }

    #[track_caller]
    fn run_out_within(
        &self,
        limit: Duration,
        wait: Wait,
        ready: impl Fn() -> bool + Send + 'static,
    ) -> Mover {
        let base = self.base();
        let state = self.hand.lock().unwrap();
        let after = state.made;
        let target = state.now.checked_add(wait.left());
        drop(state);
        let target = target.expect("wait exceeds clock range");
        let left = wait.left();
        assert!(!left.is_zero(), "a pending sleep must be in the future");
        let what = format!(
            "a wait with {left:?} left, for run_out at {}",
            Location::caller()
        );
        let (stop, stopped) = mpsc::channel::<()>();
        let hand = Arc::clone(&self.hand);
        let thread = thread::spawn(move || {
            let mut served = None;
            let end = until(limit);
            // real-time: the pause between two looks, which the drop of the mover ends.
            while stopped.recv_timeout(PAUSE) == Err(RecvTimeoutError::Timeout) {
                let late = end.expired();
                match catch_unwind(AssertUnwindSafe(&ready)) {
                    Ok(true) => {
                        let state = hand.lock().unwrap();
                        let target = match wait {
                            Wait::One(_) => target,
                            Wait::Each(_) => state.now + left,
                        };
                        let id = state.matching(target).find(|id| *id > after);
                        if let Some(number) = id {
                            if matches!(wait, Wait::One(_)) && state.matching(target).count() != 1 {
                                drop(state);
                                return Err(fail(&hand, Failure::Ambiguous(what)));
                            }
                            let by = target.saturating_duration_since(state.now);
                            if !by.is_zero() {
                                Hand::advance(state, by);
                                served = Some(SleepMark { base, number });
                                if matches!(wait, Wait::One(_)) {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(payload) => {
                        fail(&hand, Failure::Condition(what));
                        resume_unwind(payload);
                    }
                }
                if late && served.is_none() {
                    return Err(fail(&hand, Failure::Missing(limit, what)));
                }
            }
            served.ok_or(Failure::Unserved(what))
        });
        Mover(Some((stop, thread)))
    }
}

type Service = thread::JoinHandle<Result<SleepMark, Failure>>;

/// Dropping this guard joins the mover and requires an actual sleep.
#[must_use = "keep the mover until the operation has ended"]
pub struct Mover(Option<(mpsc::Sender<()>, Service)>);

impl Drop for Mover {
    fn drop(&mut self) {
        let (stop, thread) = self.0.take().unwrap();
        drop(stop);
        let outcome = crate::end_of(thread, crate::patience());
        if !thread::panicking() {
            match outcome {
                Ok(Ok(Ok(_))) => (),
                Ok(Ok(Err(reason))) => panic!("{reason}"),
                Ok(Err(payload)) => resume_unwind(payload),
                Err(_) => panic!("clock mover did not finish"),
            }
        }
    }
}

/// From here on the clock is of no use, and everybody who waits by it hears why.
fn fail(hand: &Mutex<Hand>, why: Failure) -> Failure {
    // Directly, since whoever is guarded from outside may never hear of it.
    let _written = writeln!(std::io::stderr(), "{why}");
    let mut hand = hand.lock().unwrap();
    hand.failed = Some(why.clone());
    let wakers: Vec<_> = hand
        .sleeps
        .values()
        .map(|(_, waker)| Arc::clone(waker))
        .collect();
    drop(hand);
    for waker in wakers {
        waker.wake_by_ref();
    }
    why
}

/// The lock is free again before the panic, since the sleeps that unwind take it.
#[track_caller]
fn working(hand: MutexGuard<'_, Hand>) -> MutexGuard<'_, Hand> {
    match hand.failed.clone() {
        Some(why) if !thread::panicking() => {
            drop(hand);
            panic!("{why}");
        }
        _ => hand,
    }
}

impl Hand {
    fn matching(&self, target: Instant) -> impl Iterator<Item = usize> {
        self.sleeps
            .iter()
            .filter_map(move |(&id, (end, _))| (*end == target).then_some(id))
    }

    fn pass(&mut self, by: Duration) {
        self.now = self
            .now
            .checked_add(by)
            .expect("hand exceeds Instant range");
        self.unix = self.unix.and_then(|unix| unix.checked_add(by));
    }

    fn advance(mut hand: MutexGuard<'_, Self>, by: Duration) -> Instant {
        hand.pass(by);
        let now = hand.now;
        // Even cloning a raw waker can call back into this clock.
        let due: Vec<_> = hand
            .sleeps
            .values()
            .filter(|(end, _)| *end <= now)
            .map(|(_, waker)| Arc::clone(waker))
            .collect();
        drop(hand);
        for waker in due {
            waker.wake_by_ref();
        }
        now
    }
}

impl Clock for HandClock {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.hand.base()
    }
    fn now(&self) -> Instant {
        if let Some(asked) = &self.asked {
            asked(self);
        }
        let mut hand = working(self.hand.lock().unwrap());
        hand.readings += 1;
        let step = hand.step;
        if !step.is_zero() {
            return Hand::advance(hand, step);
        }
        hand.now
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let mut hand = self.hand.lock().unwrap();
        let ahead = at.saturating_duration_since(hand.now);
        hand.made += 1;
        if hand.armed.len() < 4096 {
            hand.armed.push(ahead);
        }
        let id = hand.made;
        if hand.leaps {
            Hand::advance(hand, ahead);
        }
        Box::pin(HandSleep {
            clock: Arc::clone(&self.hand),
            id,
            at,
        })
    }
}

impl WallClock for HandClock {
    fn unix(&self) -> Option<UnixTime> {
        self.hand.lock().unwrap().unix
    }
}

struct HandSleep {
    clock: Arc<straumr_base::time::TimeSource<Mutex<Hand>>>,
    id: usize,
    at: Instant,
}

impl Future for HandSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let waker = Arc::new(cx.waker().clone());
        let mut hand = working(self.clock.lock().unwrap());
        let (old, result) = if hand.now >= self.at {
            (hand.sleeps.remove(&self.id), Poll::Ready(()))
        } else {
            (hand.sleeps.insert(self.id, (self.at, waker)), Poll::Pending)
        };
        drop(hand);
        drop(old);
        result
    }
}

impl Drop for HandSleep {
    fn drop(&mut self) {
        let _old = self.clock.lock().unwrap().sleeps.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);
    const SHORT: Duration = Duration::from_millis(50);

    #[test]
    fn waker_callbacks_can_read_the_hand() {
        struct Reader(Arc<HandClock>);
        impl std::task::Wake for Reader {
            fn wake(self: Arc<Self>) {
                assert!(self.0.hand.try_lock().is_ok());
            }
        }
        impl Drop for Reader {
            fn drop(&mut self) {
                assert!(self.0.hand.try_lock().is_ok());
            }
        }
        let clock = HandClock::new();
        let mut sleep = clock.sleep_until((clock.time() + SECOND).on(clock.base()).unwrap());
        for _ in 0..2 {
            let waker = Waker::from(Arc::new(Reader(Arc::clone(&clock))));
            assert!(
                sleep
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        clock.advance(SECOND);
        drop(sleep);
        for _ in 0..5000 {
            drop(clock.sleep_until((clock.time()).on(clock.base()).unwrap()));
        }
        assert_eq!(clock.mark().number, 5001);
        assert!(panic_text(|| drop(clock.armed())).contains("truncated"));
    }

    use straumr_test_wait::panic_text;

    /// Blocks until a sleep is over or panics.
    fn wait(sleep: &mut Sleep) {
        struct Unpark(thread::Thread);
        impl std::task::Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        while sleep
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
        {
            thread::park();
        }
    }

    #[test]
    fn equal_deadlines_require_a_group() {
        let clock = HandClock::new();
        let at = clock.now() + SECOND;
        let mut first = clock.sleep_until(at);
        let mut second = clock.sleep_until(at);
        assert!(poll(&mut first).is_pending());
        assert!(poll(&mut second).is_pending());
        assert!(
            panic_text(|| {
                clock.waiting(Wait::One(SECOND));
            })
            .contains("ambiguous")
        );
        assert!(clock.waiting(Wait::Each(SECOND)));
    }

    #[test]
    fn a_mover_rejects_two_new_waits_with_the_same_deadline() {
        crate::watched(crate::patience(), || {
            let clock = HandClock::new();
            let (send, ready) = mpsc::channel();
            let mover = clock.run_out(Wait::One(SECOND), move || ready.try_recv().is_ok());
            let at = clock.now() + SECOND;
            let mut first = clock.sleep_until(at);
            let mut second = clock.sleep_until(at);
            assert!(poll(&mut first).is_pending());
            assert!(poll(&mut second).is_pending());
            send.send(()).unwrap();
            assert!(panic_text(|| wait(&mut first)).contains("ambiguous"));
            assert!(panic_text(|| drop(mover)).contains("ambiguous"));
        });
    }

    #[test]
    fn a_preexisting_wait_cannot_serve_a_new_operation() {
        let clock = HandClock::new();
        let mut old = clock.sleep_until(clock.now() + SECOND);
        assert!(poll(&mut old).is_pending());
        let mover = clock.run_out_within(SHORT, Wait::One(SECOND), || true);
        assert!(panic_text(|| wait(&mut old)).contains("the clock waited"));
        assert!(panic_text(|| drop(mover)).contains("clock waited"));
    }

    #[test]
    fn the_time_runs_out_for_every_wait_of_that_length() {
        crate::watched(crate::patience(), || {
            let clock = HandClock::new();
            let start = clock.time();
            let _mover = clock.run_out(Wait::Each(SECOND), || true);
            for n in 1..=3 {
                wait(&mut clock.sleep_until((start + SECOND * n).on(clock.base()).unwrap()));
            }
            assert_eq!(clock.time(), start + SECOND * 3);
        });
    }

    /// Whoever waits by it is woken and hears why, and so does everybody after him. Nothing is
    /// poisoned by that.
    #[test]
    fn a_wait_that_never_comes_fails_whoever_goes_by_the_clock() {
        let said = crate::watched(crate::patience(), || {
            let clock = HandClock::new();
            let mover = clock.run_out_within(SHORT, Wait::One(SECOND), || true);
            let mut other =
                clock.sleep_until((clock.time() + SECOND * 2).on(clock.base()).unwrap());
            let said = panic_text(|| wait(&mut other));
            assert_eq!(panic_text(|| _ = clock.now()), said);
            drop(other);
            assert_eq!(clock.pending().len(), 0);
            let gone = panic_text(|| drop(mover));
            assert!(gone == said, "{gone}");
            said
        });
        assert!(said.contains("for a wait with 1s left"), "{said}");
    }

    #[test]
    fn an_unserved_mover_fails_while_the_clock_is_still_alive() {
        let clock = HandClock::new();
        let mover = clock.run_out(Wait::One(SECOND), || true);
        let said = panic_text(|| drop(mover));
        assert!(said.contains("there never was a wait"), "{said}");
        // Not over what a test fails with already.
        let said = panic_text(|| {
            let clock = HandClock::new();
            let _mover = clock.run_out(Wait::One(SECOND), || true);
            let what = "itself";
            panic!("the test {what}");
        });
        assert_eq!(said, "the test itself");
    }

    #[test]
    fn a_condition_that_panics_fails_the_clock() {
        crate::watched(crate::patience(), || {
            let clock = HandClock::new();
            let mover = clock.run_out(Wait::One(SECOND), || panic!("the condition"));
            let mut sleep = clock.sleep_until((clock.time() + SECOND).on(clock.base()).unwrap());
            let said = panic_text(|| wait(&mut sleep));
            assert!(said.contains("the condition panicked"), "{said}");
            assert!(panic_text(|| drop(mover)).contains("the condition"));
        });
    }

    fn poll(sleep: &mut Sleep) -> Poll<()> {
        sleep.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    /// A due sleep stays until it has said so, or a dropped operation could leave one behind
    /// and nobody would see it.
    #[test]
    fn sleep_marks_belong_to_the_hand() {
        let at = Instant::now();
        let (a, b) = (HandClock::at(at), HandClock::at(at));
        let before = a.mark();
        assert_eq!(b.sleep_after(Some(before)), None);
        let mut sleep = a.sleep_until(at + SECOND);
        assert!(poll(&mut sleep).is_pending());
        assert_eq!(a.sleep_after(Some(before)), Some(a.mark()));
        assert_eq!(a.time() - b.time(), None);
        assert_eq!(straumr_base::time::now(a.handle().as_ref()), a.time());
    }

    #[test]
    fn a_sleep_is_there_until_it_is_over_or_dropped() {
        let clock = HandClock::new();
        let start = clock.time();
        let mut sleeps =
            [2, 1, 1].map(|n| clock.sleep_until((start + SECOND * n).on(clock.base()).unwrap()));
        assert_eq!((clock.mark().number, clock.pending().len()), (3, 0));
        for sleep in &mut sleeps {
            assert!(poll(sleep).is_pending());
        }
        assert_eq!(
            clock.pending(),
            [1, 1, 2].map(|n| start + SECOND * n),
            "two of one time are two"
        );
        assert_eq!(clock.armed(), [2, 1, 1].map(|n| SECOND * n));
        clock.advance(SECOND);
        assert_eq!(clock.pending().len(), 3);
        assert!(poll(&mut sleeps[1]).is_ready());
        assert_eq!(clock.pending().len(), 2);
        drop(sleeps);
        assert_eq!(clock.pending().len(), 0);
    }

    #[test]
    fn explicit_calendar_and_skew_bounds() {
        assert_eq!(
            HandClock::at(Instant::now()).unix(),
            Some(HandClock::DATE.into())
        );
        assert_eq!(HandClock::undated().unix(), None);
        let clock = HandClock::dated(UnixSecond::MAX);
        clock.advance(SECOND);
        assert_eq!(clock.unix(), None);
        assert!(catch_unwind(|| SkewedClock::new(|| Duration::MAX).now()).is_err());
    }

    #[test]
    fn setting_the_hand_moves_the_calendar_too() {
        let clock = HandClock::dated(UnixSecond::new(1));
        let start = clock.time();
        clock.set((start + SECOND).on(clock.base()).unwrap());
        assert_eq!(clock.unix(), Some(UnixSecond::new(2).into()));
        clock.set(start.on(clock.base()).unwrap());
        assert_eq!(clock.unix(), Some(UnixSecond::new(1).into()));
        clock.date(Some(UnixSecond::MAX.into()));
        clock.advance(SECOND);
        assert_eq!(clock.unix(), None);
    }

    #[test]
    fn ticks_and_leaps_wake_other_due_sleeps() {
        use std::task::Wake;

        struct Bell(std::sync::atomic::AtomicBool);
        impl Wake for Bell {
            fn wake(self: Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        for (clock, leaps) in [
            (HandClock::ticking(SECOND), false),
            (HandClock::leaping(), true),
        ] {
            let start = clock.time().on(clock.base()).unwrap();
            let at = start + SECOND;
            let mut sleep = clock.sleep_until(at);
            if leaps {
                // The first arm jumped to its deadline. Put it back into the future.
                clock.set(start);
            }
            let bell = Arc::new(Bell(false.into()));
            let waker = Waker::from(Arc::clone(&bell));
            let mut cx = Context::from_waker(&waker);
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
            if leaps {
                drop(clock.sleep_until(at));
            } else {
                let _now = clock.now();
            }
            assert!(bell.0.load(std::sync::atomic::Ordering::SeqCst));
            assert!(sleep.as_mut().poll(&mut cx).is_ready());
        }
    }

    #[test]
    fn a_clock_can_move_by_itself() {
        let clock = HandClock::ticking(SECOND);
        let start = clock.time();
        assert_eq!(
            [
                straumr_base::time::now(&*clock),
                straumr_base::time::now(&*clock)
            ],
            [1, 2].map(|n| start + SECOND * n)
        );
        assert_eq!(
            (clock.time(), clock.readings().count()),
            (start + SECOND * 2, 2)
        );

        let clock = HandClock::leaping();
        let end = clock.time() + SECOND;
        let mut sleep = clock.sleep_until((end).on(clock.base()).unwrap());
        assert_eq!(straumr_base::time::now(&*clock), end);
        assert!(poll(&mut sleep).is_ready());

        let clock = HandClock::asked(|clock| clock.slip(SECOND));
        let start = clock.time();
        assert_eq!(straumr_base::time::now(&*clock), start + SECOND);
        assert_eq!(clock.time(), start + SECOND);
    }
}
