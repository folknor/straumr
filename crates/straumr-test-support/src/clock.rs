//! A clock for tests of what happens when the time is up.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::{Duration, Instant, SystemTime},
};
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
    fn now(&self) -> Instant {
        (self.0)();
        Instant::now()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        // real-time: it is the time of the system.
        SystemClock.sleep_until(at)
    }

    fn keeps_system_time(&self) -> bool {
        true
    }
}

/// The time of the system and what a function adds to that, which can grow at any time. Nobody
/// hears of that, so its sleeps look at it every few milliseconds.
pub struct SkewedClock<F>(Arc<F>);

impl<F: Fn() -> Duration + Send + Sync + 'static> SkewedClock<F> {
    pub fn new(skew: F) -> Arc<Self> {
        Arc::new(Self(Arc::new(skew)))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }
}

impl<F: Fn() -> Duration + Send + Sync + 'static> Clock for SkewedClock<F> {
    fn now(&self) -> Instant {
        Instant::now() + (self.0)()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        const LOOK: Duration = Duration::from_millis(5);
        let clock = Self(Arc::clone(&self.0));
        Box::pin(async move {
            loop {
                let left = at.saturating_duration_since(clock.now());
                if left.is_zero() {
                    return;
                }
                // real-time: the pause between two looks at the skew.
                SystemClock
                    .sleep_until(Instant::now() + left.min(LOOK))
                    .await;
            }
        })
    }
}

/// A clock that is moved by hand, and its calendar with it. It wakes under its own lock, as a
/// clock may. One that nobody moves stands still.
pub struct HandClock {
    hand: Arc<Mutex<Hand>>,
    asked: Option<Asked>,
}

type Asked = Box<dyn Fn(&HandClock) + Send + Sync>;

struct Hand {
    now: Instant,
    /// The time since 1970, if it knows.
    unix: Option<Duration>,
    sleeps: HashMap<usize, (Instant, Waker)>,
    readings: usize,
    /// What passes before each reading.
    step: Duration,
    leaps: bool,
    /// How far ahead the end of each sleep was as it was made.
    armed: Vec<Duration>,
}

impl HandClock {
    fn made_of(now: Instant, asked: Option<Asked>) -> Self {
        Self {
            hand: Arc::new(Mutex::new(Hand {
                now,
                unix: SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok(),
                sleeps: HashMap::new(),
                readings: 0,
                step: Duration::ZERO,
                leaps: false,
                armed: Vec::new(),
            })),
            asked,
        }
    }

    pub fn at(now: Instant) -> Arc<Self> {
        Arc::new(Self::made_of(now, None))
    }

    pub fn new() -> Arc<Self> {
        Self::at(Instant::now())
    }

    /// Its calendar begins at this time since 1970.
    pub fn dated(unix: Duration) -> Arc<Self> {
        let clock = Self::new();
        clock.date(Some(unix));
        clock
    }

    /// Its calendar does not know the time.
    pub fn undated() -> Arc<Self> {
        let clock = Self::new();
        clock.date(None);
        clock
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
        Arc::new(Self::made_of(Instant::now(), Some(Box::new(asked))))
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
            hand.advance(by);
        } else {
            let back = hand.now.duration_since(now);
            hand.unix = hand.unix.and_then(|unix| unix.checked_sub(back));
            hand.now = now;
            hand.advance(Duration::ZERO);
        }
    }

    /// Move the time, and wake whoever waits for one that has come.
    pub fn advance(&self, by: Duration) {
        self.hand.lock().unwrap().advance(by);
    }

    /// Advance without waking anybody.
    pub fn slip(&self, by: Duration) {
        self.hand.lock().unwrap().pass(by);
    }

    pub fn time(&self) -> Instant {
        self.hand.lock().unwrap().now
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
    pub fn pending(&self) -> Vec<Instant> {
        let hand = self.hand.lock().unwrap();
        let mut ends: Vec<_> = hand.sleeps.values().map(|(end, _)| *end).collect();
        ends.sort_unstable();
        ends
    }

    /// How far ahead the end of every sleep was as it was made, waited for or not.
    pub fn armed(&self) -> Vec<Duration> {
        self.hand.lock().unwrap().armed.clone()
    }

    /// How many sleeps were ever made, waited for or not.
    pub fn made(&self) -> usize {
        self.hand.lock().unwrap().armed.len()
    }

    /// Whether somebody waits for a time that is `left` away. That tells which
    /// wait it is, if every limit has another length.
    pub fn waits(&self, left: Duration) -> bool {
        self.hand.lock().unwrap().waits(left)
    }

    /// Return once somebody waits in a sleep made after `than`. Returns its
    /// number.
    #[track_caller]
    pub fn sleep_after(&self, than: usize) -> usize {
        let mut newest = None;
        crate::eventually(&format!("a pending sleep after #{than}"), || {
            newest = self.hand.lock().unwrap().sleeps.keys().copied().max();
            newest.is_some_and(|id| id > than)
        });
        newest.unwrap()
    }

    /// From another thread, let the time run out for every wait that has just
    /// `left` to go, once `ready` says so. One whose wake is lost is not waited
    /// for with that much left any more, so nothing wakes it a second time.
    ///
    /// Bound the operation that waits with [`crate::watched`] or a timeout on
    /// its task. This thread can diagnose a missing sleep but cannot interrupt
    /// the operation, which can even be blocked on something else.
    pub fn run_out(self: &Arc<Self>, left: Duration, ready: impl Fn() -> bool + Send + 'static) {
        let clock = Arc::downgrade(self);
        let limit = crate::patience();
        std::thread::spawn(move || {
            let mut start = Instant::now();
            loop {
                // real-time: the pause between two looks.
                std::thread::sleep(Duration::from_millis(1));
                let Some(clock) = clock.upgrade() else { return };
                if ready() {
                    let mut hand = clock.hand.lock().unwrap();
                    if hand.waits(left) {
                        hand.advance(left);
                        start = Instant::now();
                    }
                }
                // A detached thread's panic would leave the test blocked.
                // Print directly so the harness can show the last missing wait.
                if start.elapsed() >= limit {
                    use std::io::Write;
                    let _written = writeln!(
                        std::io::stderr(),
                        "clock waited {limit:?} for a ready sleep with {left:?} left"
                    );
                    return;
                }
            }
        });
    }
}

impl Hand {
    fn waits(&self, left: Duration) -> bool {
        self.sleeps
            .values()
            .any(|(end, _)| end.checked_duration_since(self.now) == Some(left))
    }

    fn pass(&mut self, by: Duration) {
        self.now += by;
        self.unix = self.unix.and_then(|unix| unix.checked_add(by));
    }

    fn advance(&mut self, by: Duration) {
        self.pass(by);
        for (end, waker) in self.sleeps.values() {
            if *end <= self.now {
                waker.wake_by_ref();
            }
        }
    }
}

impl Clock for HandClock {
    fn now(&self) -> Instant {
        if let Some(asked) = &self.asked {
            asked(self);
        }
        let mut hand = self.hand.lock().unwrap();
        hand.readings += 1;
        let step = hand.step;
        if !step.is_zero() {
            hand.advance(step);
        }
        hand.now
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let mut hand = self.hand.lock().unwrap();
        let ahead = at.saturating_duration_since(hand.now);
        hand.armed.push(ahead);
        if hand.leaps {
            hand.pass(ahead);
        }
        Box::pin(HandSleep {
            clock: Arc::clone(&self.hand),
            id: hand.armed.len(),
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
    clock: Arc<Mutex<Hand>>,
    id: usize,
    at: Instant,
}

impl Future for HandSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut hand = self.clock.lock().unwrap();
        if hand.now >= self.at {
            hand.sleeps.remove(&self.id);
            return Poll::Ready(());
        }
        hand.sleeps.insert(self.id, (self.at, cx.waker().clone()));
        Poll::Pending
    }
}

impl Drop for HandSleep {
    fn drop(&mut self) {
        self.clock.lock().unwrap().sleeps.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn poll(sleep: &mut Sleep) -> Poll<()> {
        sleep.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    /// A due sleep stays until it has said so, or a dropped operation could leave one behind
    /// and nobody would see it.
    #[test]
    fn a_sleep_is_there_until_it_is_over_or_dropped() {
        let clock = HandClock::new();
        let start = clock.time();
        let mut sleeps = [2, 1, 1].map(|n| clock.sleep_until(start + SECOND * n));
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
    fn setting_the_hand_moves_the_calendar_too() {
        let clock = HandClock::dated(SECOND);
        let start = clock.time();
        clock.set(start + SECOND);
        assert_eq!(clock.unix(), Some(SECOND * 2));
        clock.set(start);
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
        let mut sleep = clock.sleep_until(clock.time() + SECOND);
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
            [clock.now(), clock.now()],
            [1, 2].map(|n| start + SECOND * n)
        );
        assert_eq!((clock.time(), clock.readings()), (start + SECOND * 2, 2));

        let clock = HandClock::leaping();
        let end = clock.time() + SECOND;
        let mut sleep = clock.sleep_until(end);
        assert_eq!(clock.now(), end);
        assert!(poll(&mut sleep).is_ready());

        let clock = HandClock::asked(|clock| clock.slip(SECOND));
        let start = clock.time();
        assert_eq!(clock.now(), start + SECOND);
        assert_eq!(clock.time(), start + SECOND);
    }
}
