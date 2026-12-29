//! The clock of the operating system, and the one thread that keeps its timers.
use crate::{Clock, Sleep, WallClock, locks::TimersLock, wait_step};
use std::{
    cell::Cell,
    collections::BTreeMap,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant, SystemTime},
};
use straumr_base::{
    Signal,
    panics::{discard, let_go},
    wakers::{wake_all, waker_of},
};

/// The time of the operating system, monotonic and by the calendar.
///
/// One thread of the process keeps the time for all sleeps, started with the first of them,
/// so they end for every thread and executor. If the system has no thread to give, whoever
/// polls a sleep waits for it a millisecond at a time until there is one.
///
/// A waker that a sleep is polled with runs on that thread, so it must return promptly.
/// A blocking callback delays all other timers.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl SystemClock {
    /// One handle for everybody.
    #[must_use]
    pub fn shared() -> &'static Arc<dyn Clock> {
        static SHARED: LazyLock<Arc<dyn Clock>> = LazyLock::new(|| Arc::new(SystemClock));
        &SHARED
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        // real-time: this is the clock.
        Instant::now()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        // real-time: this is the clock.
        Box::pin(SystemSleep::on(&TIMERS, at))
    }

    fn keeps_system_time(&self) -> bool {
        true
    }
}

impl WallClock for SystemClock {
    fn unix(&self) -> Option<Duration> {
        // real-time: this is the clock.
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
    }
}

static TIMERS: Timers = Timers::new(|run| {
    straumr_diagnostics::NamedThread::new(straumr_diagnostics::ThreadRole::Timer)
        .spawn(run)
        .map(drop)
});

/// How long to wait after the system has refused the thread.
const RETRY: Duration = crate::tuning::THREAD_RETRY;
/// How long a poll waits by itself while there is no thread to do it.
const STEP: Duration = crate::tuning::FALLBACK_POLL;

thread_local! {
    /// This thread is the one that keeps the time, and cannot wait for itself.
    static KEEPER: Cell<bool> = const { Cell::new(false) };
}

/// The sleeps that are waited for. No waker is cloned, woken or dropped under the lock: it is
/// the code of an executor.
struct Timers {
    state: TimersLock<State>,
    changed: Signal,
    spawn: Spawn,
}

fn transition(event: straumr_diagnostics::Event) {
    // Exit and refusal can be reported from Drop during unwind.
    straumr_base::panics::contain(|| straumr_diagnostics::report!(event));
}

type Spawn = fn(Box<dyn FnOnce() + Send>) -> io::Result<()>;

struct State {
    due: BTreeMap<(Instant, u64), Waker>,
    ids: u64,
    keeper: Keeper,
    fallback: Option<Instant>,
}

/// Only with a running thread may a sleep leave its wake to that alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keeper {
    None,
    /// Somebody is at it. A refusal is reported meanwhile, to a logger that may want to
    /// sleep as well.
    Starting,
    // The thread ended before its parent published the result of spawn.
    Exited,
    Running,
    /// It was refused, and nobody tries again before that.
    Refused(Instant),
}

impl Timers {
    const fn new(spawn: Spawn) -> Self {
        Self {
            state: TimersLock::new(State {
                due: BTreeMap::new(),
                ids: 0,
                keeper: Keeper::None,
                fallback: None,
            }),
            changed: Signal::new(),
            spawn,
        }
    }

    /// Whether the thread sees to it.
    fn enter(&self, sleep: &mut Option<(Instant, u64)>, at: Instant, waker: Waker) -> bool {
        let mut state = self.state.lock();
        if state.keeper != Keeper::Running {
            drop(state);
            discard(waker);
            return false;
        }
        let key = *sleep.get_or_insert_with(|| {
            state.ids += 1;
            (at, state.ids)
        });
        let old = state.due.insert(key, waker);
        let first = state.due.first_key_value().is_some_and(|(k, _)| *k == key);
        drop(state);
        if first && old.is_none() {
            self.changed.notify_one();
        }
        let_go(old);
        true
    }

    fn leave(&self, key: (Instant, u64)) {
        let waker = self.state.lock().due.remove(&key);
        discard(waker);
    }

    /// Start the thread, unless somebody else is at it or it was refused just now. Whether it
    /// runs.
    fn start(&'static self, now: Instant) -> bool {
        /// Also if the start panics, in whoever is told of a refusal.
        struct Claim(&'static Timers);
        impl Drop for Claim {
            fn drop(&mut self) {
                // real-time: cooldown starts after the refusal and its report.
                let until = Instant::now() + RETRY;
                let mut state = self.0.state.lock();
                state.keeper = Keeper::Refused(until);
                if state.fallback.is_none() {
                    state.fallback = Some(until - RETRY);
                    drop(state);
                    transition(straumr_diagnostics::Event::TimerFallback);
                }
            }
        }
        {
            let mut state = self.state.lock();
            match state.keeper {
                Keeper::Running => return true,
                Keeper::Starting | Keeper::Exited => return false,
                Keeper::Refused(until) if now < until => return false,
                Keeper::None | Keeper::Refused(_) => state.keeper = Keeper::Starting,
            }
        }
        let claim = Claim(self);
        if (self.spawn)(Box::new(|| self.keep())).is_err() {
            return false;
        }
        let mut state = self.state.lock();
        if state.keeper == Keeper::Exited {
            drop(state);
            return false;
        }
        state.keeper = Keeper::Running;
        let fallback = state.fallback.take();
        drop(state);
        std::mem::forget(claim);
        if let Some(since) = fallback {
            transition(straumr_diagnostics::Event::TimerRecovered {
                after: since.elapsed(),
            });
        }
        true
    }

    /// No successor can start until this thread relinquishes its claim.
    fn exited(&self) {
        let mut state = self.state.lock();
        state.keeper = if state.keeper == Keeper::Starting {
            Keeper::Exited
        } else {
            Keeper::None
        };
        let due = std::mem::take(&mut state.due);
        drop(state);
        wake_all(due.into_values());
        transition(straumr_diagnostics::Event::TimerKeeperExited);
    }

    /// The thread wakes whoever is due, then sleeps until the next one or a new one.
    fn keep(&self) {
        struct Running<'a>(&'a Timers);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.0.exited();
            }
        }
        let _running = Running(self);
        KEEPER.set(true);
        let mut state = self.state.lock();
        loop {
            // real-time: this keeps the system's.
            let now = Instant::now();
            let mut wakers = Vec::new();
            while wakers.len() < 64
                && let Some(first) = state.due.first_entry()
                && first.key().0 <= now
            {
                wakers.push(first.remove());
            }
            if !wakers.is_empty() {
                drop(state);
                wake_all(wakers);
                state = self.state.lock();
                continue;
            }
            state = match state.due.first_key_value() {
                Some(((at, _), _)) => {
                    let left = wait_step(at.saturating_duration_since(now));
                    // real-time: as above.
                    self.changed.wait_timeout(state, left).0
                }
                None => self.changed.wait(state),
            };
        }
    }
}

pub(crate) struct SystemSleep {
    timers: &'static Timers,
    at: Instant,
    /// Its entry, once it has been waited for.
    key: Option<(Instant, u64)>,
}

impl SystemSleep {
    fn on(timers: &'static Timers, at: Instant) -> Self {
        Self {
            timers,
            at,
            key: None,
        }
    }
    /// What [`SystemClock`] gives, but by its own type, which is `Sync`.
    #[cfg(feature = "socket")]
    pub(crate) fn until(at: Instant) -> Self {
        Self::on(&TIMERS, at)
    }
}

impl Future for SystemSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Self { timers, at, key } = &mut *self;
        // real-time: this sleeps by the system's.
        let now = Instant::now();
        let left = at.saturating_duration_since(now);
        if left.is_zero() {
            if let Some(key) = key.take() {
                timers.leave(key);
            }
            return Poll::Ready(());
        }
        if !KEEPER.get() && timers.start(now) && timers.enter(key, *at, waker_of(cx)) {
            return Poll::Pending;
        }
        if let Some(key) = key.take() {
            timers.leave(key);
        }
        // real-time: as above.
        thread::sleep(left.min(STEP));
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Drop for SystemSleep {
    fn drop(&mut self) {
        if let Some(key) = self.key {
            self.timers.leave(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cutoff, MAX_WAIT};
    use futures_lite::future::{block_on, poll_once};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        pin::pin,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        task::Wake,
    };
    use straumr_test_wait::{patience, watched};

    const SHORT: Duration = Duration::from_millis(5);
    /// For a sleep that is not to end in a test, however patient that is.
    const BEYOND: Duration = Duration::from_secs(3600);

    fn threads(run: Box<dyn FnOnce() + Send>) -> io::Result<()> {
        thread::Builder::new().spawn(run).map(drop)
    }

    fn timers(spawn: Spawn) -> &'static Timers {
        Box::leak(Box::new(Timers::new(spawn)))
    }

    #[test]
    fn sleeps_end_each_at_its_time_and_not_too_early() {
        let timers = timers(threads);
        let start = Instant::now();
        let (tx, rx) = mpsc::channel();
        for n in [3, 1, 2] {
            let tx = tx.clone();
            thread::spawn(move || {
                let at = start + SHORT * 10 * n;
                block_on(SystemSleep::on(timers, at));
                assert!(Instant::now() >= at);
                tx.send(n).unwrap();
            });
        }
        let mut ended: Vec<_> = (0..3)
            .map(|_| rx.recv_timeout(patience()).unwrap())
            .collect();
        ended.sort_unstable();
        assert_eq!(ended, [1, 2, 3]);
        assert!(timers.state.lock().due.is_empty());
    }

    #[test]
    fn a_sleep_that_is_dropped_leaves_nothing() {
        let timers = timers(threads);
        let mut sleep = Box::pin(SystemSleep::on(timers, Instant::now() + BEYOND));
        for _ in 0..3 {
            assert!(block_on(poll_once(&mut sleep)).is_none());
            assert_eq!(timers.state.lock().due.len(), 1);
        }
        drop(sleep);
        assert!(timers.state.lock().due.is_empty());
    }

    #[test]
    fn a_waker_that_panics_does_not_stop_the_time() {
        struct Panics(mpsc::Sender<()>);
        impl Wake for Panics {
            fn wake(self: Arc<Self>) {
                self.0.send(()).unwrap();
                panic!("a waker of a test");
            }
        }
        let timers = timers(threads);
        let (tx, rx) = mpsc::channel();
        let waker = Waker::from(Arc::new(Panics(tx)));
        let mut sleep = pin!(SystemSleep::on(timers, Instant::now() + SHORT));
        assert!(
            sleep
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        rx.recv_timeout(patience()).unwrap();
        watched(patience(), move || {
            block_on(SystemSleep::on(timers, Instant::now() + SHORT));
        });
    }

    #[test]
    fn fallback_and_completion_release_registrations() {
        let timers = timers(|_| Err(io::ErrorKind::WouldBlock.into()));
        let mut sleep = Box::pin(SystemSleep::on(timers, Instant::now() + BEYOND));
        assert!(block_on(poll_once(&mut sleep)).is_none());
        assert!(timers.state.lock().due.is_empty());
        timers.state.lock().keeper = Keeper::Running;
        assert!(block_on(poll_once(&mut sleep)).is_none());
        assert_eq!(timers.state.lock().due.len(), 1);
        sleep.at = Instant::now();
        assert!(block_on(poll_once(&mut sleep)).is_some());
        assert!(timers.state.lock().due.is_empty());
    }

    #[test]
    fn early_exit_and_slow_refusal_get_a_full_pause() {
        static TIMERS: Timers = Timers::new(|_| {
            TIMERS.exited();
            Ok(())
        });
        let before = Instant::now();
        assert!(!TIMERS.start(before - RETRY));
        assert!(matches!(TIMERS.state.lock().keeper, Keeper::Refused(at) if at >= before + RETRY));
    }

    #[test]
    fn an_exit_releases_waiters_to_try_again() {
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let timers = timers(threads);
        timers.state.lock().keeper = Keeper::Running;
        let count = Arc::new(Count(AtomicUsize::new(0)));
        assert!(timers.enter(&mut None, Instant::now() + BEYOND, count.clone().into()));
        timers.exited();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(timers.state.lock().due.is_empty());
        assert!(timers.start(Instant::now()));
    }

    /// Without a thread, and with one that comes later.
    #[test]
    fn whoever_waits_keeps_the_time_if_nobody_else_can() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn late(run: Box<dyn FnOnce() + Send>) -> io::Result<()> {
            if ASKED.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            threads(run)
        }
        let timers = timers(late);
        let at = Instant::now() + RETRY / 2;
        block_on(SystemSleep::on(timers, at));
        assert!(Instant::now() >= at);
        assert_eq!(ASKED.load(Ordering::Relaxed), 1, "not again at once");
        assert!(timers.state.lock().fallback.is_some());
        assert!(matches!(timers.state.lock().keeper, Keeper::Refused(_)));
        block_on(SystemSleep::on(timers, Instant::now() + RETRY * 2));
        assert_eq!(timers.state.lock().keeper, Keeper::Running);
        assert_eq!(ASKED.load(Ordering::Relaxed), 2);
        assert!(timers.state.lock().fallback.is_none());
    }

    /// It is told of the refusal before anybody else is, and may panic over it.
    #[test]
    fn a_logger_can_sleep_while_the_thread_is_refused() {
        static TIMERS: Timers = Timers::new(|_| {
            block_on(SystemSleep::on(&TIMERS, Instant::now() + SHORT));
            panic!("a logger of a test");
        });
        let sleep = || block_on(SystemSleep::on(&TIMERS, Instant::now() + RETRY / 2));
        assert!(catch_unwind(AssertUnwindSafe(sleep)).is_err());
        assert!(matches!(TIMERS.state.lock().keeper, Keeper::Refused(_)));
        assert!(TIMERS.state.lock().due.is_empty());
    }

    /// The thread already waits for a later one, and whoever started it has not said so yet.
    #[test]
    fn a_sleep_that_comes_while_the_thread_starts_is_not_forgotten() {
        static TIMERS: Timers = Timers::new(|run| {
            threads(run)?;
            // real-time: nothing tells that it waits. It hears of the next one the same if not.
            thread::sleep(SHORT * 4);
            let (told, asked) = mpsc::channel();
            thread::spawn(move || {
                let mut sleep = Box::pin(SystemSleep::on(&TIMERS, Instant::now() + SHORT * 10));
                let ended = block_on(poll_once(&mut sleep));
                told.send(()).unwrap();
                if ended.is_none() {
                    // Until then it would keep the time by itself.
                    while TIMERS.state.lock().keeper != Keeper::Running {
                        thread::yield_now();
                    }
                    block_on(sleep);
                }
                ENDED.0.send(()).unwrap();
            });
            asked.recv_timeout(patience()).unwrap();
            Ok(())
        });
        type Word = (mpsc::SyncSender<()>, std::sync::Mutex<mpsc::Receiver<()>>);
        static ENDED: LazyLock<Word> = LazyLock::new(|| {
            let (told, ended) = mpsc::sync_channel(1);
            (told, std::sync::Mutex::new(ended))
        });
        let mut late = Box::pin(SystemSleep::on(&TIMERS, Instant::now() + BEYOND));
        assert!(block_on(poll_once(&mut late)).is_none());
        let ended = ENDED.1.lock().unwrap().recv_timeout(patience());
        ended.expect("nobody wakes it");
    }

    /// A task may run inside its wake.
    #[test]
    fn the_thread_does_not_wait_for_itself() {
        struct Sleeps(&'static Timers, mpsc::Sender<()>);
        impl Wake for Sleeps {
            fn wake(self: Arc<Self>) {
                block_on(SystemSleep::on(self.0, Instant::now() + SHORT));
                self.1.send(()).unwrap();
            }
        }
        let timers = timers(threads);
        let (tx, rx) = mpsc::channel();
        let waker = Waker::from(Arc::new(Sleeps(timers, tx)));
        let mut sleep = pin!(SystemSleep::on(timers, Instant::now() + SHORT));
        assert!(
            sleep
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        rx.recv_timeout(patience()).unwrap();
    }

    /// The timer neither panics nor fires on the largest finite timeout.
    #[test]
    fn the_system_clock_takes_a_huge_timeout() {
        let huge = Duration::MAX - Duration::from_nanos(1);
        let end = Cutoff::after(Arc::new(SystemClock), huge);
        assert!(block_on(poll_once(end.wait())).is_none());
        assert!(end.left() > MAX_WAIT);
    }

    #[test]
    fn the_system_clock_knows_the_date() {
        // 2020.
        assert!(SystemClock.unix().unwrap() > Duration::from_secs(1_577_836_800));
    }
}
