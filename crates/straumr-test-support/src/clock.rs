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
                SystemClock
                    .sleep_until(Instant::now() + left.min(LOOK))
                    .await;
            }
        })
    }
}

/// A clock that is moved by hand, and its calendar with it. It wakes under its own lock, as a
/// clock may.
pub struct HandClock(Arc<Mutex<Hand>>);

struct Hand {
    now: Instant,
    /// The time since 1970, if it knows.
    unix: Option<Duration>,
    sleeps: HashMap<u64, (Instant, Waker)>,
    next: u64,
}

impl HandClock {
    pub fn at(now: Instant) -> Arc<Self> {
        Arc::new(Self(Arc::new(Mutex::new(Hand {
            now,
            unix: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok(),
            sleeps: HashMap::new(),
            next: 0,
        }))))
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

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::<Self>::clone(self)
    }

    /// Set the calendar, or take it away.
    pub fn date(&self, unix: Option<Duration>) {
        self.0.lock().unwrap().unix = unix;
    }

    /// Set the time, back as well, and wake whoever waits for one that has come.
    pub fn set(&self, now: Instant) {
        let mut hand = self.0.lock().unwrap();
        hand.now = now;
        hand.advance(Duration::ZERO);
    }

    /// Move the time, and wake whoever waits for one that has come.
    pub fn advance(&self, by: Duration) {
        self.0.lock().unwrap().advance(by);
    }

    /// Advance without waking anybody.
    pub fn slip(&self, by: Duration) {
        self.0.lock().unwrap().pass(by);
    }

    pub fn time(&self) -> Instant {
        self.0.lock().unwrap().now
    }

    /// How many sleeps are waited for.
    pub fn sleeps(&self) -> usize {
        self.0.lock().unwrap().sleeps.len()
    }

    /// How many sleeps were ever made, waited for or not.
    pub fn made(&self) -> u64 {
        self.0.lock().unwrap().next
    }

    /// Whether somebody waits for a time that is `left` away. That tells which
    /// wait it is, if every limit has another length.
    pub fn waits(&self, left: Duration) -> bool {
        self.0.lock().unwrap().waits(left)
    }

    /// Return once somebody waits in a sleep made after `than`. Returns its
    /// number.
    #[track_caller]
    pub fn sleep_after(&self, than: u64) -> u64 {
        let mut newest = None;
        crate::eventually(&format!("a pending sleep after #{than}"), || {
            newest = self.0.lock().unwrap().sleeps.keys().copied().max();
            newest.is_some_and(|id| id > than)
        });
        newest.unwrap()
    }

    /// From another thread, let the time run out for every wait that has just
    /// `left` to go, once `ready` says so. One whose wake is lost is not waited
    /// for with that much left any more, so nothing wakes it a second time.
    pub fn run_out(self: &Arc<Self>, left: Duration, ready: impl Fn() -> bool + Send + 'static) {
        let clock = Arc::downgrade(self);
        let limit = crate::patience();
        std::thread::spawn(move || {
            let mut start = Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(1));
                let Some(clock) = clock.upgrade() else { return };
                if ready() {
                    let mut hand = clock.0.lock().unwrap();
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
        self.unix = self.unix.map(|unix| unix + by);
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
        self.time()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let mut hand = self.0.lock().unwrap();
        hand.next += 1;
        Box::pin(HandSleep {
            clock: Arc::clone(&self.0),
            id: hand.next,
            at,
        })
    }
}

impl WallClock for HandClock {
    fn unix(&self) -> Option<Duration> {
        self.0.lock().unwrap().unix
    }
}

struct HandSleep {
    clock: Arc<Mutex<Hand>>,
    id: u64,
    at: Instant,
}

impl Future for HandSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut hand = self.clock.lock().unwrap();
        if hand.now >= self.at {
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
