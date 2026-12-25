//! A clock for tests of what happens when the time is up.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use straumr_time::{Clock, Sleep};

/// A clock that is moved by hand. It wakes under its own lock, as a clock may.
pub struct HandClock(Mutex<Hand>);

struct Hand {
    now: Instant,
    sleeps: HashMap<u64, (Instant, Waker)>,
    next: u64,
}

impl HandClock {
    pub fn at(now: Instant) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Hand {
            now,
            sleeps: HashMap::new(),
            next: 0,
        })))
    }

    pub fn new() -> Arc<Self> {
        Self::at(Instant::now())
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::new(Handed(Arc::clone(self)))
    }

    /// Move the time, and wake whoever waits for one that has come.
    pub fn advance(&self, by: Duration) {
        self.0.lock().unwrap().advance(by);
    }

    /// Advance without waking anybody.
    pub fn slip(&self, by: Duration) {
        self.0.lock().unwrap().now += by;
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

    fn advance(&mut self, by: Duration) {
        self.now += by;
        for (end, waker) in self.sleeps.values() {
            if *end <= self.now {
                waker.wake_by_ref();
            }
        }
    }
}

/// A sleep has to find its clock again.
struct Handed(Arc<HandClock>);

impl Clock for Handed {
    fn now(&self) -> Instant {
        self.0.0.lock().unwrap().now
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let mut hand = self.0.0.lock().unwrap();
        hand.next += 1;
        Box::pin(HandSleep {
            clock: Arc::clone(&self.0),
            id: hand.next,
            at,
        })
    }
}

struct HandSleep {
    clock: Arc<HandClock>,
    id: u64,
    at: Instant,
}

impl Future for HandSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut hand = self.clock.0.lock().unwrap();
        if hand.now >= self.at {
            return Poll::Ready(());
        }
        hand.sleeps.insert(self.id, (self.at, cx.waker().clone()));
        Poll::Pending
    }
}

impl Drop for HandSleep {
    fn drop(&mut self) {
        self.clock.0.lock().unwrap().sleeps.remove(&self.id);
    }
}
