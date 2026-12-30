//! A clock for tests of what happens when the time is up.

use std::{
    collections::HashMap,
    io::Write,
    panic::{AssertUnwindSafe, Location, catch_unwind, resume_unwind},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering::SeqCst},
        mpsc::{self, RecvTimeoutError},
    },
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant},
};
use straumr_test_wait::{PAUSE, until};
use straumr_time::{Clock, Sleep, SystemClock, WallClock};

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
    fn base(&self) -> straumr_time::TimeBase {
        straumr_time::TimeBase::System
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
pub struct SkewedClock<F>(Arc<straumr_time::TimeSource<F>>);

impl<F: Fn() -> Duration + Send + Sync + 'static> SkewedClock<F> {
    pub fn new(skew: F) -> Arc<Self> {
        Arc::new(Self(Arc::new(straumr_time::TimeSource::new(skew))))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }
}

impl<F: Fn() -> Duration + Send + Sync + 'static> Clock for SkewedClock<F> {
    fn base(&self) -> straumr_time::TimeBase {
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
    base: straumr_time::TimeBase,
    number: usize,
}

/// A clock that is moved by hand, and its calendar with it. Waker callbacks run outside
/// the lock. One that nobody moves stands still.
pub struct HandClock {
    hand: Arc<straumr_time::TimeSource<Mutex<Hand>>>,
    asked: Option<Asked>,
    movers: Mutex<Vec<Mover>>,
}

type Asked = Box<dyn Fn(&HandClock) + Send + Sync>;

struct Hand {
    now: Instant,
    /// The time since 1970, if it knows.
    unix: Option<Duration>,
    sleeps: HashMap<usize, (Instant, Arc<Waker>)>,
    readings: usize,
    /// What passes before each reading.
    step: Duration,
    leaps: bool,
    /// How far ahead the end of each sleep was as it was made.
    armed: Vec<Duration>,
    made: usize,
    /// Why nobody can go by it any more.
    failed: Option<String>,
}

impl HandClock {
    // Default to the middle of the test certificate validity period.
    const DATE: Option<Duration> = Some(Duration::from_secs(
        (crate::VALID_FROM + crate::VALID_UNTIL) / 2,
    ));

    fn made_of(now: Instant, unix: Option<Duration>, asked: Option<Asked>) -> Self {
        Self {
            hand: Arc::new(straumr_time::TimeSource::new(Mutex::new(Hand {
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
            movers: Mutex::default(),
        }
    }

    pub fn at(now: Instant) -> Arc<Self> {
        Arc::new(Self::made_of(now, Self::DATE, None))
    }

    pub fn new() -> Arc<Self> {
        Self::at(Instant::now())
    }

    /// Its calendar begins at this time since 1970.
    pub fn dated(unix: Duration) -> Arc<Self> {
        Arc::new(Self::made_of(Instant::now(), Some(unix), None))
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
            Self::DATE,
            Some(Box::new(asked)),
        ))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }

    /// Set the calendar, or take it away.
    pub fn date(&self, unix: Option<Duration>) {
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

    pub fn time(&self) -> straumr_time::Reading {
        self.base().reading(self.hand.lock().unwrap().now)
    }

    /// How often it was asked for the time.
    pub fn readings(&self) -> usize {
        self.hand.lock().unwrap().readings
    }

    /// How many sleeps are waited for. One whose time has come is, until it has said so or is
    /// dropped.
    pub fn sleeps(&self) -> usize {
        self.hand.lock().unwrap().sleeps.len()
    }

    /// The ends of the sleeps that are waited for, in their order.
    pub fn pending(&self) -> Vec<straumr_time::Reading> {
        let hand = self.hand.lock().unwrap();
        let mut ends: Vec<_> = hand.sleeps.values().map(|(end, _)| *end).collect();
        ends.sort_unstable();
        ends.into_iter()
            .map(|end| self.base().reading(end))
            .collect()
    }

    /// How far ahead the first 4096 sleeps were armed, waited for or not.
    pub fn armed(&self) -> Vec<Duration> {
        self.hand.lock().unwrap().armed.clone()
    }

    /// How many sleeps were ever made, waited for or not.
    pub fn made(&self) -> usize {
        self.hand.lock().unwrap().made
    }

    /// Whether somebody waits for a time that is `left` away. That tells which
    /// wait it is, if every limit has another length.
    pub fn waits(&self, left: Duration) -> bool {
        self.hand.lock().unwrap().waits(left)
    }

    /// Only sleeps made after this call follow the mark.
    pub fn mark(&self) -> SleepMark {
        SleepMark {
            base: self.base(),
            number: self.made(),
        }
    }

    /// Wait for the newest pending sleep after the mark, or any pending
    /// sleep with None. A mark on a different hand cannot be followed.
    #[track_caller]
    pub fn sleep_after(&self, mark: Option<SleepMark>) -> Option<SleepMark> {
        let base = self.base();
        let than = match mark {
            Some(mark) if mark.base != base => return None,
            Some(mark) => mark.number,
            None => 0,
        };
        let mut newest = None;
        crate::eventually(&format!("a pending sleep after #{than}"), || {
            newest = self.hand.lock().unwrap().sleeps.keys().copied().max();
            newest.is_some_and(|id| id > than)
        });
        Some(SleepMark {
            base,
            number: newest?,
        })
    }

    /// From another thread, let the time run out for every wait that has just
    /// `left` to go, once `ready` says so. One whose wake is lost is not waited
    /// for with that much left any more, so nothing wakes it a second time.
    ///
    /// There has to be one such wait at least. If none has come within [`patience`](crate::patience),
    /// the clock fails: it wakes everybody who sleeps by it, and whoever asks it then for the time or
    /// polls a sleep panics. If the clock is dropped before there was one, that panics. Later waits
    /// have the life of the clock.
    ///
    /// Nobody can interrupt an operation that waits for something else than this clock, so bound it
    /// with [`crate::watched`] or a timeout on its task. That also speaks up for a second wait that
    /// is missing. `ready` must return, and must not own the clock, which would never be dropped.
    #[track_caller]
    pub fn run_out(self: &Arc<Self>, left: Duration, ready: impl Fn() -> bool + Send + 'static) {
        self.run_out_within(crate::patience(), left, ready);
    }

    #[track_caller]
    fn run_out_within(
        &self,
        limit: Duration,
        left: Duration,
        ready: impl Fn() -> bool + Send + 'static,
    ) {
        let what = format!(
            "a wait with {left:?} left, for run_out at {}",
            Location::caller()
        );
        let (stop, stopped) = mpsc::channel::<()>();
        let served = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&served);
        // Not the clock itself: its last owner joins this thread.
        let hand = Arc::clone(&self.hand);
        let missing = what.clone();
        let thread = thread::spawn(move || {
            let end = until(limit);
            // real-time: the pause between two looks, which the drop of the clock ends.
            while stopped.recv_timeout(PAUSE) == Err(RecvTimeoutError::Timeout) {
                let late = end.expired();
                match catch_unwind(AssertUnwindSafe(&ready)) {
                    Ok(true) => {
                        let hand = hand.lock().unwrap();
                        if hand.waits(left) {
                            done.store(true, SeqCst);
                            Hand::advance(hand, left);
                        }
                    }
                    Ok(false) => {}
                    Err(payload) => {
                        fail(&hand, format!("the condition panicked of {missing}"));
                        resume_unwind(payload);
                    }
                }
                if late && !done.load(SeqCst) {
                    fail(&hand, format!("the clock waited {limit:?} for {missing}"));
                    return;
                }
            }
        });
        self.movers.lock().unwrap().push(Mover {
            what,
            served,
            stop,
            thread,
        });
    }
}

/// A thread of [`HandClock::run_out`].
struct Mover {
    what: String,
    served: Arc<AtomicBool>,
    stop: mpsc::Sender<()>,
    thread: thread::JoinHandle<()>,
}

/// From here on the clock is of no use, and everybody who waits by it hears why.
fn fail(hand: &Mutex<Hand>, why: String) {
    // Directly, since whoever is guarded from outside may never hear of it.
    let _written = writeln!(std::io::stderr(), "{why}");
    let mut hand = hand.lock().unwrap();
    hand.failed = Some(why);
    let wakers: Vec<_> = hand
        .sleeps
        .values()
        .map(|(_, waker)| Arc::clone(waker))
        .collect();
    drop(hand);
    for waker in wakers {
        waker.wake_by_ref();
    }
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

impl Drop for HandClock {
    fn drop(&mut self) {
        let movers = self
            .movers
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let mut why = None;
        for mover in movers.drain(..) {
            drop(mover.stop);
            let what = mover.what;
            why = why.or(match crate::end_of(mover.thread, crate::patience()) {
                Ok(Ok(())) if mover.served.load(SeqCst) => None,
                Ok(Ok(())) => Some(format!("the clock is gone, and there never was {what}")),
                Ok(Err(_)) => Some(format!("the condition panicked of {what}")),
                Err(_) => Some(format!("the condition hangs of {what}")),
            });
        }
        if let Some(why) = why
            && !thread::panicking()
        {
            panic!("{why}");
        }
    }
}

impl Hand {
    fn waits(&self, left: Duration) -> bool {
        self.sleeps
            .values()
            .any(|(end, _)| end.checked_duration_since(self.now) == Some(left))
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
    fn base(&self) -> straumr_time::TimeBase {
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
        if hand.leaps {
            hand.pass(ahead);
        }
        Box::pin(HandSleep {
            clock: Arc::clone(&self.hand),
            id: hand.made,
            at,
        })
    }
}

impl WallClock for HandClock {
    fn unix(&self) -> Option<Duration> {
        self.hand.lock().unwrap().unix
    }
}

struct HandSleep {
    clock: Arc<straumr_time::TimeSource<Mutex<Hand>>>,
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
        assert_eq!(clock.made(), 5001);
        assert_eq!(clock.armed().len(), 4096);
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
    fn the_time_runs_out_for_every_wait_of_that_length() {
        crate::watched(crate::patience(), || {
            let clock = HandClock::new();
            let start = clock.time();
            clock.run_out(SECOND, || true);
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
            clock.run_out_within(SHORT, SECOND, || true);
            let mut other =
                clock.sleep_until((clock.time() + SECOND * 2).on(clock.base()).unwrap());
            let said = panic_text(|| wait(&mut other));
            assert_eq!(panic_text(|| _ = clock.now()), said);
            drop(other);
            assert_eq!(clock.sleeps(), 0);
            let gone = panic_text(|| drop(clock));
            assert!(
                gone.contains("there never was a wait with 1s left"),
                "{gone}"
            );
            said
        });
        assert!(said.contains("for a wait with 1s left"), "{said}");
    }

    #[test]
    fn a_clock_that_is_dropped_without_the_wait_fails_the_test() {
        let clock = HandClock::new();
        clock.run_out(SECOND, || true);
        let said = panic_text(|| drop(clock));
        assert!(said.contains("there never was a wait"), "{said}");
        // Not over what a test fails with already.
        let said = panic_text(|| {
            let clock = HandClock::new();
            clock.run_out(SECOND, || true);
            let what = "itself";
            panic!("the test {what}");
        });
        assert_eq!(said, "the test itself");
    }

    #[test]
    fn a_condition_that_panics_fails_the_clock() {
        crate::watched(crate::patience(), || {
            let clock = HandClock::new();
            clock.run_out(SECOND, || panic!("the condition"));
            let mut sleep = clock.sleep_until((clock.time() + SECOND).on(clock.base()).unwrap());
            let said = panic_text(|| wait(&mut sleep));
            assert!(said.contains("the condition panicked"), "{said}");
            assert!(panic_text(|| drop(clock)).contains("the condition panicked"));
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
        assert_eq!(straumr_time::now(a.handle().as_ref()), a.time());
    }

    #[test]
    fn a_sleep_is_there_until_it_is_over_or_dropped() {
        let clock = HandClock::new();
        let start = clock.time();
        let mut sleeps =
            [2, 1, 1].map(|n| clock.sleep_until((start + SECOND * n).on(clock.base()).unwrap()));
        assert_eq!((clock.made(), clock.sleeps()), (3, 0));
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
        assert_eq!(clock.sleeps(), 3);
        assert!(poll(&mut sleeps[1]).is_ready());
        assert_eq!(clock.sleeps(), 2);
        drop(sleeps);
        assert_eq!(clock.sleeps(), 0);
    }

    #[test]
    fn explicit_calendar_and_skew_bounds() {
        assert_eq!(HandClock::at(Instant::now()).unix(), HandClock::DATE);
        assert_eq!(HandClock::undated().unix(), None);
        let clock = HandClock::dated(Duration::MAX);
        clock.advance(SECOND);
        assert_eq!(clock.unix(), None);
        assert!(catch_unwind(|| SkewedClock::new(|| Duration::MAX).now()).is_err());
    }

    #[test]
    fn setting_the_hand_moves_the_calendar_too() {
        let clock = HandClock::dated(SECOND);
        let start = clock.time();
        clock.set((start + SECOND).on(clock.base()).unwrap());
        assert_eq!(clock.unix(), Some(SECOND * 2));
        clock.set(start.on(clock.base()).unwrap());
        assert_eq!(clock.unix(), Some(SECOND));
        clock.date(Some(Duration::MAX));
        clock.advance(SECOND);
        assert_eq!(clock.unix(), None);
    }

    #[test]
    fn a_tick_wakes_a_due_sleep() {
        use std::task::Wake;

        struct Bell(std::sync::atomic::AtomicBool);
        impl Wake for Bell {
            fn wake(self: Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let clock = HandClock::ticking(SECOND);
        let mut sleep = clock.sleep_until((clock.time() + SECOND).on(clock.base()).unwrap());
        let bell = Arc::new(Bell(false.into()));
        let waker = Waker::from(Arc::clone(&bell));
        let mut cx = Context::from_waker(&waker);
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        let _now = clock.now();
        assert!(bell.0.load(std::sync::atomic::Ordering::SeqCst));
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn a_clock_can_move_by_itself() {
        let clock = HandClock::ticking(SECOND);
        let start = clock.time();
        assert_eq!(
            [straumr_time::now(&*clock), straumr_time::now(&*clock)],
            [1, 2].map(|n| start + SECOND * n)
        );
        assert_eq!((clock.time(), clock.readings()), (start + SECOND * 2, 2));

        let clock = HandClock::leaping();
        let end = clock.time() + SECOND;
        let mut sleep = clock.sleep_until((end).on(clock.base()).unwrap());
        assert_eq!(straumr_time::now(&*clock), end);
        assert!(poll(&mut sleep).is_ready());

        let clock = HandClock::asked(|clock| clock.slip(SECOND));
        let start = clock.time();
        assert_eq!(straumr_time::now(&*clock), start + SECOND);
        assert_eq!(clock.time(), start + SECOND);
    }
}
