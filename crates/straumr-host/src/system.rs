//! The clock of the operating system, and the one thread that keeps its timers.
use crate::locks::TimersLock;
use crate::tuning::{FALLBACK_POLL as STEP, THREAD_RETRY as RETRY};
use std::{
    cell::Cell,
    collections::BTreeMap,
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll, Waker},
    thread,
    time::{Instant, SystemTime},
};
use straumr_base::time::{Clock, Sleep, TimeBase, UnixTime, WallClock, wait_step};
use straumr_base::{
    Signal,
    wakers::{wake_all, waker_of},
};

/// The time of the operating system, monotonic and by the calendar.
///
/// One thread of the process keeps the time for all sleeps, started with the first of them,
/// so they end for every thread and executor. If the system has no thread to give, whoever
/// polls a sleep may wait up to a millisecond and requests another poll.
/// Sleeps already pending share that pause until the thread is available.
///
/// A waker that a sleep is polled with runs on that thread, so it must return promptly.
/// A blocking callback delays all other timers.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl SystemClock {
    fn sample() -> Instant {
        // real-time: this is the system clock itself, with no application callbacks.
        Instant::now()
    }

    /// A cancellable, one-shot callback for a queue with no polling task.
    /// Also wakes on keeper failure. The caller checks the time again.
    #[doc(hidden)]
    pub fn register(at: Instant, waker: Waker) -> Result<Box<dyn Send>, TimerUnavailable> {
        // real-time: Register directly with the system timer service.
        let mut sleep = SystemSleep::until(at);
        // real-time: system timer admission and refusal cooldown.
        let _started = sleep.timers.start(Instant::now());
        if !sleep.timers.enter(&mut sleep.key, at, waker) {
            return Err(TimerUnavailable);
        }
        Ok(Box::new(sleep))
    }

    /// One handle for everybody.
    #[must_use]
    pub fn shared() -> &'static straumr_base::Shared<dyn Clock> {
        static SHARED: LazyLock<straumr_base::Shared<dyn Clock>> =
            LazyLock::new(|| Arc::new(SystemClock).into());
        &SHARED
    }
}

/// The timer thread of the process took no registration. That is so for this one: the system may
/// have a thread to give a little later, and the next one is taken then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimerUnavailable;

impl fmt::Display for TimerUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system timer takes no registration now")
    }
}

impl std::error::Error for TimerUnavailable
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for TimerUnavailable {}

impl From<TimerUnavailable> for io::Error {
    fn from(error: TimerUnavailable) -> Self {
        Self::other(error)
    }
}

impl Clock for SystemClock {
    fn base(&self) -> TimeBase {
        TimeBase::System
    }
    fn now(&self) -> Instant {
        Self::sample()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        // real-time: this is the clock.
        Box::pin(SystemSleep::until(at))
    }
}

impl WallClock for SystemClock {
    fn unix(&self) -> Option<UnixTime> {
        // real-time: this is the clock.
        Some(SystemTime::now().into())
    }
}

/// That of the process, which ends with it: a static is never dropped.
static SERVICE: LazyLock<Service> = LazyLock::new(|| {
    Service::new(|_, run| {
        crate::NamedThread::new(crate::ThreadRole::Timer)
            .spawn(run)
            .map(drop)
    })
});

/// Whoever has the timers running. Its end is theirs: the thread stops, everybody who waits by
/// them is woken, and a sleep that is polled later steps by itself. The thread itself and the
/// sleeps have the timers and not this, so none of them keeps it.
struct Service(Arc<Timers>);

impl Service {
    fn new(
        spawn: impl Fn(&Arc<Timers>, Box<dyn FnOnce() + Send>) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Timers {
            state: TimersLock::new(State {
                due: BTreeMap::new(),
                keeper: Keeper::None,
                fallback: None,
            }),
            ids: straumr_base::ids::Numbers::new(),
            steps: AtomicU64::new(0),
            changed: Signal::new(),
            spawn: Box::new(spawn),
        }))
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.0.stop();
    }
}

thread_local! {
    /// This thread is the one that keeps the time, and cannot wait for itself.
    static KEEPER: Cell<bool> = const { Cell::new(false) };
}

/// The sleeps that are waited for. No waker is cloned, woken or dropped under the lock: it is
/// the code of an executor.
struct Timers {
    state: TimersLock<State>,
    ids: straumr_base::ids::Numbers,
    steps: AtomicU64,
    changed: Signal,
    spawn: Spawn,
}

fn transition(event: crate::telemetry::Event) {
    // Exit and refusal can be reported from Drop during unwind.
    straumr_base::panics::contain(|| straumr_diagnostics::report!(event));
}

/// Given the timers, which it must not hold itself: they hold it.
type Spawn = Box<dyn Fn(&Arc<Timers>, Box<dyn FnOnce() + Send>) -> io::Result<()> + Send + Sync>;

struct State {
    due: BTreeMap<(Instant, u64), Waker>,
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
    /// The service is over, and nothing takes this back.
    Stopped,
}

impl Timers {
    /// A callback can register even during startup. A refusal wakes it.
    fn enter(
        self: &Arc<Self>,
        sleep: &mut Option<(Instant, u64)>,
        at: Instant,
        waker: Waker,
    ) -> bool {
        self.insert(sleep, at, waker, None)
    }

    fn registered(&self, key: (Instant, u64), waker: &Waker) -> bool {
        let state = self.state.lock();
        state.keeper == Keeper::Running
            && state.due.get(&key).is_some_and(|old| old.will_wake(waker))
    }

    fn insert(
        self: &Arc<Self>,
        sleep: &mut Option<(Instant, u64)>,
        at: Instant,
        waker: Waker,
        poll: Option<Instant>,
    ) -> bool {
        // Startup can unwind. Even then the executor's drop runs
        // outside the lock and its panic stays there.
        let mut waker = straumr_base::panics::Contained::new(Some(waker));
        let mut state = self.state.lock();
        // The first poll normally takes just this lock. Never wait for
        // startup from a poll, which can itself be part of reporting a refusal.
        if state.keeper != Keeper::Running
            && let Some(now) = poll
        {
            drop(state);
            if !self.start(now) {
                return false;
            }
            state = self.state.lock();
        }
        if !(state.keeper == Keeper::Running || poll.is_none() && state.keeper == Keeper::Starting)
        {
            return false;
        }
        let key = *sleep.get_or_insert_with(|| {
            // A panic hook could itself need the timer lock.
            let id = self
                .ids
                .try_issue()
                .unwrap_or_else(|| std::process::abort());
            (at, id.get())
        });
        let old = state.due.insert(key, waker.take().unwrap());
        let first = state.due.first_key_value().is_some_and(|(k, _)| *k == key);
        drop(state);
        if first && old.is_none() {
            self.changed.notify_one();
        }
        straumr_base::panics::discard(old);
        true
    }

    fn leave(&self, key: (Instant, u64)) {
        let waker = self.state.lock().due.remove(&key);
        straumr_base::panics::discard(waker);
    }

    /// From here on there is no thread, and there will be none.
    fn stop(&self) {
        let mut state = self.state.lock();
        state.keeper = Keeper::Stopped;
        let due = std::mem::take(&mut state.due);
        drop(state);
        self.changed.notify_one();
        wake_all(due.into_values());
    }

    /// Start the thread, unless somebody else is at it or it was refused just now. Whether it
    /// runs.
    fn start(self: &Arc<Self>, now: Instant) -> bool {
        /// Also if the start panics, in whoever is told of a refusal.
        struct Claim<'a>(&'a Timers);
        impl Drop for Claim<'_> {
            fn drop(&mut self) {
                // real-time: cooldown starts after the refusal and its report.
                let until = Instant::now() + RETRY;
                let mut state = self.0.state.lock();
                if state.keeper == Keeper::Stopped {
                    // Whoever stopped them woke everybody, and nobody came after that.
                    return;
                }
                state.keeper = Keeper::Refused(until);
                // Queue callbacks may have registered while startup was in flight.
                let due = std::mem::take(&mut state.due);
                let first = state.fallback.is_none();
                state.fallback.get_or_insert(until - RETRY);
                drop(state);
                wake_all(due.into_values());
                if first {
                    transition(crate::telemetry::Event::TimerFallback);
                }
            }
        }
        {
            let mut state = self.state.lock();
            match state.keeper {
                Keeper::Running => return true,
                Keeper::Starting | Keeper::Exited | Keeper::Stopped => return false,
                Keeper::Refused(until) if now < until => return false,
                Keeper::None | Keeper::Refused(_) => state.keeper = Keeper::Starting,
            }
        }
        let claim = Claim(self);
        let timers = Arc::clone(self);
        if (self.spawn)(self, Box::new(move || timers.keep())).is_err() {
            return false;
        }
        let mut state = self.state.lock();
        if matches!(state.keeper, Keeper::Exited | Keeper::Stopped) {
            drop(state);
            return false;
        }
        state.keeper = Keeper::Running;
        let fallback = state.fallback.take();
        drop(state);
        std::mem::forget(claim);
        if let Some(since) = fallback {
            transition(crate::telemetry::Event::TimerRecovered {
                // real-time: Measure the outage of the system timer service.
                after: since.elapsed(),
            });
        }
        true
    }

    /// No successor can start until this thread relinquishes its claim.
    fn exited(&self) {
        let mut state = self.state.lock();
        state.keeper = match state.keeper {
            // It was told to, and there is nothing to report.
            Keeper::Stopped => return,
            Keeper::Starting => Keeper::Exited,
            _ => Keeper::None,
        };
        let due = std::mem::take(&mut state.due);
        drop(state);
        wake_all(due.into_values());
        transition(crate::telemetry::Event::TimerKeeperExited);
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
            if state.keeper == Keeper::Stopped {
                return;
            }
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
    timers: Arc<Timers>,
    at: Instant,
    /// Its entry, once it has been waited for.
    key: Option<(Instant, u64)>,
    step: u64,
}

impl SystemSleep {
    fn on(timers: &Arc<Timers>, at: Instant) -> Self {
        Self {
            timers: Arc::clone(timers),
            at,
            key: None,
            step: timers.steps.load(Relaxed),
        }
    }
    /// What [`SystemClock`] gives, but by its own type, which is `Sync`.
    pub(crate) fn until(at: Instant) -> Self {
        Self::on(&SERVICE.0, at)
    }
}

impl Future for SystemSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Self {
            timers,
            at,
            key,
            step,
        } = &mut *self;
        // real-time: this sleeps by the system's.
        let now = Instant::now();
        let left = at.saturating_duration_since(now);
        if left.is_zero() {
            if let Some(key) = key.take() {
                timers.leave(key);
            }
            return Poll::Ready(());
        }
        if !KEEPER.get()
            && (key.is_some_and(|k| timers.registered(k, cx.waker()))
                || timers.insert(key, *at, waker_of(cx), Some(now)))
        {
            return Poll::Pending;
        }
        if let Some(key) = key.take() {
            timers.leave(key);
        }
        // Only a completed pause counts. A stalled executor cannot
        // delay another. Wrap can cost at most one redundant pause.
        let paid = timers.steps.load(Relaxed);
        *step = if paid == *step {
            // real-time: pace the next poll until a keeper is available.
            thread::sleep(left.min(STEP));
            timers.steps.fetch_add(1, Relaxed).wrapping_add(1)
        } else {
            paid
        };
        straumr_base::time::repoll(cx.waker());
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
    use futures_lite::future::{block_on, poll_once};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        task::Wake,
        time::Duration,
    };
    use straumr_base::time::{Cutoff, MAX_WAIT};
    use straumr_test_wait::{patience, watched};

    const SHORT: Duration = Duration::from_millis(5);
    /// For a sleep that is not to end in a test, however patient that is.
    const BEYOND: Duration = Duration::from_secs(3600);

    type Thread = Arc<Mutex<Option<thread::JoinHandle<()>>>>;

    /// Timers of one test, whose thread has ended when this is gone.
    struct Private {
        service: Service,
        thread: Thread,
    }
    impl std::ops::Deref for Private {
        type Target = Arc<Timers>;
        fn deref(&self) -> &Arc<Timers> {
            &self.service.0
        }
    }
    impl Private {
        fn new() -> Self {
            Self::started(|_, spawn| spawn())
        }
        /// `start` gets the timers and what makes the thread.
        fn started(
            start: impl Fn(&Arc<Timers>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<()>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            let thread = Thread::default();
            let keeper = Arc::clone(&thread);
            let service = Service::new(move |timers, run| {
                let mut run = Some(run);
                start(timers, &mut || {
                    let handle = thread::Builder::new().spawn(run.take().expect("one thread"))?;
                    *keeper.lock().unwrap() = Some(handle);
                    Ok(())
                })
            });
            Self { service, thread }
        }
    }
    impl Drop for Private {
        fn drop(&mut self) {
            self.stop();
            let keeper = self.thread.lock().unwrap().take();
            if let Some(keeper) = keeper {
                straumr_test_wait::joined("private timer keeper", patience(), keeper);
            }
        }
    }

    /// Counts how often it was woken, and says so at each time.
    struct Bell(AtomicUsize, mpsc::Sender<()>);
    impl Wake for Bell {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
            let _sent = self.1.send(());
        }
    }
    impl Bell {
        fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
            let (send, heard) = mpsc::channel();
            (Arc::new(Self(AtomicUsize::new(0), send)), heard)
        }
    }

    fn register(timers: &Arc<Timers>, waker: &Waker) {
        let mut sleep = std::pin::pin!(SystemSleep::on(timers, Instant::now() + BEYOND));
        trigger(timers, sleep.as_mut(), waker);
    }

    fn trigger(timers: &Arc<Timers>, mut sleep: Pin<&mut SystemSleep>, waker: &Waker) {
        // Register far ahead, then advance just this registration to due.
        assert!(
            sleep
                .as_mut()
                .poll(&mut Context::from_waker(waker))
                .is_pending()
        );
        let mut state = timers.state.lock();
        let key = sleep.key.unwrap();
        let waker = state.due.remove(&key).unwrap();
        state.due.insert((Instant::now(), key.1), waker);
        drop(state);
        timers.changed.notify_one();
    }

    #[test]
    fn a_stopped_service_wakes_who_waits_and_takes_nobody() {
        let timers = Private::new();
        let (bell, heard) = Bell::new();
        let waker = Waker::from(Arc::clone(&bell));
        let mut cx = Context::from_waker(&waker);
        let mut sleep = Box::pin(SystemSleep::on(&timers, Instant::now() + BEYOND));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        assert!(timers.enter(&mut None, Instant::now() + BEYOND, waker.clone()));
        assert_eq!(timers.state.lock().due.len(), 2);
        let after = Arc::clone(&timers);
        // The thread has ended behind this.
        drop(timers);
        assert_eq!(bell.0.load(Ordering::Relaxed), 2);
        assert_eq!(heard.try_iter().count(), 2);

        assert!(!after.start(Instant::now() + RETRY * 2));
        assert!(!after.enter(&mut None, Instant::now() + BEYOND, waker.clone()));
        // It steps by itself now, and wakes whoever polls it each time.
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        assert_eq!(bell.0.load(Ordering::Relaxed), 3);
        assert!(sleep.key.is_none());
        sleep.at = Instant::now();
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
        let state = after.state.lock();
        assert!(state.due.is_empty() && state.fallback.is_none());
        assert_eq!(state.keeper, Keeper::Stopped);
    }

    /// While the thread is there and not known to be, and while there is none yet or never.
    #[test]
    fn a_stop_during_the_start_is_the_last_word() {
        for (spawns, refuses) in [(true, false), (false, false), (false, true)] {
            let timers = Private::started(move |timers, spawn| {
                if spawns {
                    spawn()?;
                }
                timers.stop();
                if refuses {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(())
            });
            assert!(!timers.start(Instant::now()));
            let state = timers.state.lock();
            assert_eq!(state.keeper, Keeper::Stopped);
            assert!(state.fallback.is_none());
        }
    }

    #[test]
    fn sleeps_end_each_at_its_time_and_not_too_early() {
        let timers = &Private::new();
        let start = Instant::now();
        let (tx, rx) = mpsc::channel();
        for n in [3, 1, 2] {
            let (tx, timers) = (tx.clone(), Arc::clone(timers));
            thread::spawn(move || {
                let at = start + SHORT * 10 * n;
                block_on(SystemSleep::on(&timers, at));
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
        let timers = &Private::new();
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
        let timers = &Private::new();
        let (tx, rx) = mpsc::channel();
        let waker = Waker::from(Arc::new(Panics(tx)));
        register(timers, &waker);
        rx.recv_timeout(patience()).unwrap();
        let timers = Arc::clone(timers);
        watched(patience(), move || {
            block_on(SystemSleep::on(&timers, Instant::now() + SHORT));
        });
    }

    #[cfg(feature = "stream")]
    #[test]
    fn replacing_a_timer_waker_keeps_its_drop_out_of_the_poll() {
        struct Old;
        impl Wake for Old {
            fn wake(self: Arc<Self>) {
                unreachable!("the replaced waker is only dropped")
            }
        }
        impl Drop for Old {
            fn drop(&mut self) {
                crate::stream::put_off();
                crate::stream::say_loss(|| io::ErrorKind::BrokenPipe.into());
                panic!("old registration");
            }
        }
        let timers = Private::started(|_, _| unreachable!());
        timers.state.lock().keeper = Keeper::Running;
        let mut key = None;
        let at = Instant::now() + BEYOND;
        assert!(timers.enter(&mut key, at, Waker::from(Arc::new(Old))));
        let mut cx = Context::from_waker(Waker::noop());
        let (asked, loss) = crate::stream::ask_past_loss::<()>(&mut cx, |_| {
            assert!(timers.enter(&mut key, at, Waker::noop().clone()));
            Poll::Pending
        });
        assert!(matches!(asked, crate::stream::Asked::Nothing));
        assert!(loss.is_none());
        timers.leave(key.unwrap());
    }

    #[test]
    fn pending_sleeps_share_each_fallback_pause() {
        let timers = Private::started(|_, _| Err(io::ErrorKind::WouldBlock.into()));
        let mut sleeps = [(); 32].map(|()| SystemSleep::on(&timers, Instant::now() + BEYOND));
        let mut cx = Context::from_waker(Waker::noop());
        for round in 1..=3 {
            for sleep in &mut sleeps {
                assert!(Pin::new(sleep).poll(&mut cx).is_pending());
            }
            assert_eq!(timers.steps.load(Relaxed), round);
        }
    }

    #[test]
    fn only_the_registered_task_can_reuse_a_timer() {
        let timers = Private::started(|_, _| unreachable!());
        timers.state.lock().keeper = Keeper::Running;
        let mut sleep = Box::pin(SystemSleep::on(&timers, Instant::now() + BEYOND));
        let (bell, _heard) = Bell::new();
        let waker = Waker::from(bell);
        let (other, _receiver) = Bell::new();
        let replacement = Waker::from(other);
        for task in [&waker, &waker, &replacement] {
            assert!(
                sleep
                    .as_mut()
                    .poll(&mut Context::from_waker(task))
                    .is_pending()
            );
            assert!(timers.registered(sleep.key.unwrap(), task));
        }
        let key = sleep.key.unwrap();
        assert!(!timers.registered(key, &waker));
        timers.leave(key);
        assert!(!timers.registered(key, &replacement));
    }

    #[test]
    fn fallback_and_completion_release_registrations() {
        let timers = &Private::started(|_, _| Err(io::ErrorKind::WouldBlock.into()));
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
        let timers = Private::started(|timers, _| {
            timers.exited();
            Ok(())
        });
        let before = Instant::now();
        assert!(!timers.start(before - RETRY));
        assert!(matches!(timers.state.lock().keeper, Keeper::Refused(at) if at >= before + RETRY));
    }

    #[test]
    fn an_exit_releases_waiters_to_try_again() {
        let timers = &Private::new();
        timers.state.lock().keeper = Keeper::Running;
        let (count, _heard) = Bell::new();
        assert!(timers.enter(
            &mut None,
            Instant::now() + BEYOND,
            Arc::clone(&count).into()
        ));
        timers.exited();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(timers.state.lock().due.is_empty());
        assert!(timers.start(Instant::now()));
    }

    /// Without a thread, and with one that comes later.
    #[test]
    fn whoever_waits_keeps_the_time_if_nobody_else_can() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let timers = &Private::started(move |_, spawn| {
            if count.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            spawn()
        });
        let mut sleep = Box::pin(SystemSleep::on(timers, Instant::now() + BEYOND));
        assert!(block_on(poll_once(&mut sleep)).is_none());
        let Keeper::Refused(retry) = timers.state.lock().keeper else {
            panic!("missing refusal")
        };
        assert!(!timers.start(retry - Duration::from_nanos(1)));
        assert_eq!(asked.load(Ordering::Relaxed), 1, "not again at once");
        assert!(timers.state.lock().fallback.is_some());
        assert!(matches!(timers.state.lock().keeper, Keeper::Refused(_)));
        assert!(timers.start(retry));
        assert!(block_on(poll_once(&mut sleep)).is_none());
        assert_eq!(timers.state.lock().keeper, Keeper::Running);
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        assert!(timers.state.lock().fallback.is_none());
    }

    #[test]
    fn startup_unwind_contains_the_waker_drop() {
        let timers = Private::started(|_, _| panic!("startup"));
        let (waker, counts) = straumr_test_wait::hostile::waker();
        let now = Instant::now();
        let failed = catch_unwind(AssertUnwindSafe(|| {
            timers.insert(&mut None, now + BEYOND, waker, Some(now))
        }));
        assert!(failed.is_err());
        assert_eq!(counts.counts(), (0, 1));
    }

    /// It is told of the refusal before anybody else is, and may panic over it.
    #[test]
    fn a_logger_can_sleep_while_the_thread_is_refused() {
        let timers = Private::started(|timers, _| {
            block_on(SystemSleep::on(timers, Instant::now() + SHORT));
            panic!("a logger of a test");
        });
        let sleep = || timers.start(Instant::now());
        assert!(catch_unwind(AssertUnwindSafe(sleep)).is_err());
        assert!(matches!(timers.state.lock().keeper, Keeper::Refused(_)));
        assert!(timers.state.lock().due.is_empty());
    }

    /// A second poll during spawn must arrange its own wake. Once the
    /// keeper is published the next poll must actually register with it.
    #[test]
    fn a_sleep_that_comes_while_the_thread_starts_is_not_forgotten() {
        let early = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&early);
        let timers = Private::started(move |timers, spawn| {
            spawn()?;
            assert_eq!(timers.state.lock().keeper, Keeper::Starting);
            let mut sleep = Box::pin(SystemSleep::on(timers, Instant::now() + BEYOND));
            let (bell, heard) = Bell::new();
            let waker = Waker::from(bell);
            assert!(
                sleep
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            heard.recv_timeout(patience()).unwrap();
            assert!(sleep.key.is_none());
            *kept.lock().unwrap() = Some(sleep);
            Ok(())
        });
        let mut late = Box::pin(SystemSleep::on(&timers, Instant::now() + BEYOND));
        assert!(block_on(poll_once(&mut late)).is_none());
        let mut early = early.lock().unwrap().take().unwrap();
        let (bell, heard) = Bell::new();
        trigger(&timers, early.as_mut(), &Waker::from(bell));
        heard.recv_timeout(patience()).unwrap();
        early.at = Instant::now();
        assert!(block_on(poll_once(&mut early)).is_some());
    }

    /// A task may run inside its wake.
    #[test]
    fn the_thread_does_not_wait_for_itself() {
        struct Sleeps(Arc<Timers>, mpsc::Sender<()>);
        impl Wake for Sleeps {
            fn wake(self: Arc<Self>) {
                block_on(SystemSleep::on(&self.0, Instant::now() + SHORT));
                self.1.send(()).unwrap();
            }
        }
        let timers = &Private::new();
        let (tx, rx) = mpsc::channel();
        let waker = Waker::from(Arc::new(Sleeps(Arc::clone(timers), tx)));
        register(timers, &waker);
        rx.recv_timeout(patience()).unwrap();
    }

    /// The timer neither panics nor fires on the largest finite timeout.
    #[test]
    fn the_system_clock_takes_a_huge_timeout() {
        let huge = Duration::MAX - Duration::from_nanos(1);
        let end = Cutoff::after(Arc::new(SystemClock), huge);
        assert!(block_on(poll_once(end.wait())).is_none());
        assert!(end.left() > straumr_base::time::Remaining::For(MAX_WAIT));
    }

    #[test]
    fn the_system_clock_knows_the_date() {
        // real-time: compare with the host at the time of the observation.
        let before = SystemTime::now();
        let observed = SystemClock.unix().unwrap();
        let after = SystemTime::now();
        if before <= after {
            assert!((before.into()..=after.into()).contains(&observed));
        }
    }
}
