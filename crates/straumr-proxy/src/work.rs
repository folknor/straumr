//! The parts of a route lookup that block: where they run, what time they
//! have, and how callers share one result.
use crate::tuning::{LOOKUP_CAPACITY, LOOKUP_PLACES};
use async_lock::{
    Mutex as Gate, MutexGuardArc, OnceCell, Semaphore, SemaphoreGuard, SemaphoreGuardArc,
};
use futures_lite::future;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_http::{Clock, Cutoff};

/// One read or load collects its own reports. Sources can share this through
/// a lazy iterator or a choice of readers. Only the owner, once the result
/// is available, can hand them to a logger that might ask for it again.
#[derive(Default)]
pub(crate) struct Reports(std::cell::RefCell<Vec<straumr_diagnostics::Event>>);

impl Reports {
    #[cfg(any(test, all(unix, not(target_os = "macos")), feature = "pac"))]
    pub(crate) fn push(&self, event: straumr_diagnostics::Event) {
        self.0.borrow_mut().push(event);
    }

    pub(crate) fn into_events(self) -> Vec<straumr_diagnostics::Event> {
        self.0.into_inner()
    }

    /// Runs a reader of the application, which can call what tells its own events. On this
    /// thread those come here instead: the result of the reader is not there for others
    /// yet, and a logger that asks for it would wait for itself.
    pub(crate) fn gather<T>(&self, read: impl FnOnce() -> T) -> T {
        /// Put back also if the reader panics.
        struct Outer(Option<Vec<straumr_diagnostics::Event>>);
        impl Drop for Outer {
            fn drop(&mut self) {
                GATHERED.set(self.0.take());
            }
        }
        let _outer = Outer(GATHERED.replace(Some(Vec::new())));
        let result = read();
        let events = GATHERED.take().unwrap_or_default();
        self.0.borrow_mut().extend(events);
        result
    }

    /// To the logger, or to whoever gathers on this thread.
    #[cfg(any(all(unix, not(target_os = "macos")), feature = "pac"))]
    pub(crate) fn tell(self) {
        let events = self.into_events();
        let events = GATHERED.with_borrow_mut(|gathered| match gathered {
            Some(all) => {
                all.extend(events);
                Vec::new()
            }
            None => events,
        });
        for event in events {
            straumr_diagnostics::report!(event);
        }
    }
}

thread_local! {
    /// Set while a reader of the application runs here.
    static GATHERED: std::cell::RefCell<Option<Vec<straumr_diagnostics::Event>>> =
        const { std::cell::RefCell::new(None) };
}

// The blocking pool is shared with the rest of the application, which also
// chooses its size. A place is held until the work returns, also when nobody
// waits for it any more.
static LOOKUPS: Semaphore = Semaphore::new(LOOKUP_CAPACITY);

/// What is left of the time for one lookup, `Duration::MAX` without a limit.
/// Only blocking work counts, one's own or shared. Waiting for a place or for
/// a script's turn does not, so a busy process is not taken for a slow source.
#[derive(Clone)]
pub(crate) struct Allowance {
    clock: Arc<dyn Clock>,
    all: Duration,
    left: Duration,
}

impl Allowance {
    pub(crate) fn new(clock: Arc<dyn Clock>, all: Duration) -> Self {
        Self {
            clock,
            all,
            left: all,
        }
    }
    /// Whether nothing was spent yet.
    pub(crate) fn is_whole(&self) -> bool {
        self.left == self.all
    }
    #[cfg(any(windows, target_os = "macos", feature = "pac"))]
    pub(crate) fn is_spent(&self) -> bool {
        self.left.is_zero()
    }
    fn budget(&self) -> Cutoff {
        Cutoff::after(Arc::clone(&self.clock), self.left)
    }
    fn charge(&mut self, spent: Duration) {
        if let Some(left) = straumr_time::limit(self.left) {
            self.left = left.saturating_sub(spent);
        }
    }
}

/// Where blocking work runs.
pub(crate) enum Runner {
    /// On the thread that asked, for the synchronous interface.
    Caller,
    /// On the blocking pool, with one of this resolver's own places and one
    /// of the process. A resolver whose work hangs keeps its own places only.
    Pool(Arc<Semaphore>),
}

/// What work that is done one at a time is claimed by. It has what that work needs
/// to have for itself, and there is no way to it without the turn.
#[derive(Default)]
pub(crate) struct Turn<W = ()> {
    /// Held by the one caller for the pool that is getting its claim together.
    admission: Gate<()>,
    /// Held while the work runs, on the pool or on a caller's thread.
    running: Arc<Gate<W>>,
}

impl<W> Turn<W> {
    #[cfg(feature = "pac")]
    pub(crate) fn new(own: W) -> Self {
        Self {
            admission: Gate::default(),
            running: Arc::new(Gate::new(own)),
        }
    }

    /// For work on the thread that asked, which needs no place.
    pub(crate) async fn enter(&self) -> MutexGuardArc<W> {
        self.running.lock_arc().await
    }
}

/// The right to run a piece of blocking work, given back when it ends. `T` is
/// the turn, or nothing for work that needs none.
pub(crate) struct Claim<T> {
    places: Option<(SemaphoreGuardArc, SemaphoreGuard<'static>)>,
    turn: T,
}

impl Runner {
    pub(crate) fn pool() -> Self {
        Self::Pool(Arc::new(Semaphore::new(LOOKUP_PLACES)))
    }

    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) async fn claim(&self) -> Claim<()> {
        let places = match self {
            Self::Caller => None,
            Self::Pool(own) => Some((own.acquire_arc().await, LOOKUPS.acquire().await)),
        };
        Claim { places, turn: () }
    }

    /// The same for work that is done one at a time. Neither the turn nor a
    /// place is kept while waiting for the other: a caller on its own thread
    /// needs no place, so it must not wait for one that does.
    pub(crate) async fn claim_turn<W>(&self, turn: &Turn<W>) -> Claim<MutexGuardArc<W>> {
        let Self::Pool(own) = self else {
            return Claim {
                places: None,
                turn: turn.enter().await,
            };
        };
        // With two here, each could keep taking what the other one lacks. One
        // alone only fails to get the turn when a caller's thread has it.
        let _first = turn.admission.lock().await;
        loop {
            let running = turn.enter().await;
            if let Some(place) = own.try_acquire_arc()
                && let Some(lookup) = LOOKUPS.try_acquire()
            {
                return Claim {
                    places: Some((place, lookup)),
                    turn: running,
                };
            }
            drop(running);
            let places = (own.acquire_arc().await, LOOKUPS.acquire().await);
            if let Some(running) = turn.running.try_lock_arc() {
                return Claim {
                    places: Some(places),
                    turn: running,
                };
            }
        }
    }
}

impl<T: Send + 'static> Claim<T> {
    /// Once this has been polled the work runs to its end, and the claim is
    /// held till then, also when this is dropped. Work still queued on the
    /// pool by then is dropped instead, when a thread gets to it.
    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) async fn run<R: Send + 'static>(
        self,
        time: &mut Allowance,
        work: impl FnOnce(&mut T, &Cutoff) -> R + Send + 'static,
    ) -> R {
        self.run_then(time, work, |result| result).await
    }

    /// As `run`, with `after` for what follows on the work and has to be done as
    /// surely, such as to report it to the application. By then neither a place nor
    /// the turn is held any more, so whoever is told can start a lookup of its own.
    /// It is not charged for.
    pub(crate) async fn run_then<R: Send + 'static, A: Send + 'static>(
        self,
        time: &mut Allowance,
        work: impl FnOnce(&mut T, &Cutoff) -> R + Send + 'static,
        after: impl FnOnce(R) -> A + Send + 'static,
    ) -> A {
        let own = time.clone();
        let pooled = self.places.is_some();
        let timed = move || {
            let mut claim = self;
            let start = own.clock.now();
            let result = work(&mut claim.turn, &own.budget());
            let spent = own.clock.now().saturating_duration_since(start);
            drop(claim);
            (after(result), spent)
        };
        let (result, spent) = if pooled {
            blocking::unblock(timed).await
        } else {
            timed()
        };
        time.charge(spent);
        result
    }
}

struct Done<T> {
    started: Instant,
    at: Instant,
    value: T,
}

/// Work with one result for every caller that joins, such as reading the
/// settings. One caller has it run and the others wait without a thread or a
/// place.
///
/// Work that has begun is finished and its result kept, also when every caller
/// has given up. Ending it with the last caller would mean that callers with
/// less time than the work takes never get a result, however often they ask.
pub(crate) struct Flight<T> {
    done: OnceCell<Done<T>>,
    /// If the work ends without a result, because it was dropped or panicked,
    /// the next caller has it run.
    turn: Turn,
}

impl<T> Default for Flight<T> {
    fn default() -> Self {
        Self {
            done: OnceCell::new(),
            turn: Turn::default(),
        }
    }
}

impl<T: Send + Sync + 'static> Flight<T> {
    /// The result and when it was there.
    pub(crate) fn done(&self) -> Option<(Instant, &T)> {
        self.done.get().map(|done| (done.at, &done.value))
    }

    #[cfg(test)]
    pub(crate) async fn join(
        self: &Arc<Self>,
        runner: &Runner,
        time: &mut Allowance,
        work: impl FnOnce(&Cutoff) -> T + Send + 'static,
    ) -> &T {
        let work = |budget: &Cutoff| (work(budget), ());
        self.join_then(runner, time, work, |()| ()).await
    }

    /// As `join`, with `after` for what follows on the work once its result is there for
    /// everybody, as in [`Claim::run_then`]. It gets what came with that.
    pub(crate) async fn join_then<A: Send + 'static>(
        self: &Arc<Self>,
        runner: &Runner,
        time: &mut Allowance,
        work: impl FnOnce(&Cutoff) -> (T, A) + Send + 'static,
        after: impl FnOnce(A) + Send + 'static,
    ) -> &T {
        if let Some(done) = self.done.get() {
            return &done.value;
        }
        let joined = time.clock.now();
        // The result ends every wait, also the one for a place.
        let published = async {
            self.done.wait().await;
            None
        };
        let claim = async { Some(runner.claim_turn(&self.turn).await) };
        if let Some(claim) = future::or(published, claim).await
            && self.done.get().is_none()
        {
            let (this, clock) = (Arc::clone(self), Arc::clone(&time.clock));
            let fill = move |_: &mut MutexGuardArc<()>, budget: &Cutoff| {
                let started = clock.now();
                let (value, more) = work(budget);
                let at = clock.now();
                // Only the holder of the claim gets here, and only once.
                drop(this.done.set_blocking(Done { started, at, value }));
                more
            };
            // Charged below, as for everyone.
            claim.run_then(&mut time.clone(), fill, after).await;
        }
        let done = self.done.wait().await;
        time.charge(done.at.saturating_duration_since(done.started.max(joined)));
        &done.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(all(unix, not(target_os = "macos")), feature = "pac"))]
    #[test]
    fn the_innermost_reader_gathers_and_a_panic_ends_that() {
        use straumr_diagnostics::Event::{
            ProxyPacFallback as Late, ProxyWpadCandidateFailed as One,
        };
        let tell = |event| {
            let reports = Reports::default();
            reports.push(event);
            reports.tell();
        };
        let (outer, inner) = (Reports::default(), Reports::default());
        outer.gather(|| {
            tell(One);
            inner.gather(|| tell(Late));
            let broken = std::panic::AssertUnwindSafe(|| {
                Reports::default().gather(|| {
                    tell(Late);
                    panic!("a reader")
                })
            });
            assert!(std::panic::catch_unwind(broken).is_err());
            tell(One);
        });
        assert_eq!(outer.into_events(), [One, One]);
        assert_eq!(inner.into_events(), [Late]);
        assert!(GATHERED.with_borrow(Option::is_none));
    }

    use futures_lite::future::{block_on, poll_once};
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc,
    };

    struct Manual(Mutex<Instant>);
    impl Manual {
        fn new() -> Arc<Self> {
            Arc::new(Self(Mutex::new(crate::testing::monotonic_now())))
        }
        fn pass(&self, seconds: u64) {
            *self.0.lock().unwrap() += Duration::from_secs(seconds);
        }
    }
    impl Clock for Manual {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    fn places(runner: &Runner) -> Arc<Semaphore> {
        let Runner::Pool(places) = runner else {
            panic!("no pool");
        };
        Arc::clone(places)
    }

    /// Any number of callers takes one place, and the result of work that all
    /// of them gave up on is there for the next.
    #[test]
    fn callers_share_one_run_that_outlives_them() {
        let runner = Runner::pool();
        let free = places(&runner);
        let flight = Arc::new(Flight::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let (started_tx, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        let hold = Arc::new(Mutex::new(hold));
        let clock: Arc<dyn Clock> = Arc::new(straumr_http::SystemClock);
        let time = Allowance::new(clock, Duration::MAX);
        let work = || {
            let (runs, started, hold) = (Arc::clone(&runs), started_tx.clone(), Arc::clone(&hold));
            move |_: &Cutoff| {
                runs.fetch_add(1, SeqCst);
                started.send(()).unwrap();
                hold.lock().unwrap().recv().unwrap();
                7
            }
        };
        block_on(async {
            let mut times = vec![time.clone(); 40];
            let mut callers: Vec<_> = times
                .iter_mut()
                .map(|time| Box::pin(flight.join(&runner, time, work())))
                .collect();
            for caller in &mut callers {
                assert!(poll_once(caller).await.is_none());
            }
            started.recv().unwrap();
            let left: Vec<_> = std::iter::from_fn(|| free.try_acquire_arc()).collect();
            assert_eq!(left.len(), LOOKUP_PLACES - 1);
            drop((left, callers));
            release.send(()).unwrap();
            assert_eq!(*flight.join(&runner, &mut time.clone(), work()).await, 7);
        });
        assert_eq!(runs.load(SeqCst), 1);
    }

    /// A caller that goes away before its work began, or whose work panics,
    /// leaves it to the next.
    #[test]
    fn work_without_a_result_is_run_for_the_next() {
        let runner = Runner::pool();
        let free = places(&runner);
        let clock: Arc<dyn Clock> = Arc::new(straumr_http::SystemClock);
        let time = Allowance::new(clock, Duration::MAX);
        let flight = Arc::new(Flight::default());
        block_on(async {
            let held: Vec<_> = std::iter::from_fn(|| free.try_acquire_arc()).collect();
            let (mut a, mut b) = (time.clone(), time.clone());
            let mut first = Box::pin(flight.join(&runner, &mut a, |_| 1));
            let mut second = Box::pin(flight.join(&runner, &mut b, |_| 2));
            assert!(poll_once(&mut first).await.is_none());
            assert!(poll_once(&mut second).await.is_none());
            drop(first);
            // The synchronous interface needs no place, so it is not held up.
            let other = Arc::new(Flight::default());
            let mut c = time.clone();
            let mut waiting = Box::pin(other.join(&runner, &mut c, |_| 3));
            assert!(poll_once(&mut waiting).await.is_none());
            let caller = &Runner::Caller;
            assert_eq!(*other.join(caller, &mut time.clone(), |_| 4).await, 4);
            // And its result is enough for one that still waits for a place.
            assert_eq!(poll_once(waiting).await, Some(&4));
            assert!(poll_once(&mut second).await.is_none());
            drop(held);
            assert_eq!(*second.await, 2);
        });
        let flight = Arc::new(Flight::default());
        let broken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(flight.join(&runner, &mut time.clone(), |_| -> u8 { panic!("a reader") }));
        }));
        assert!(broken.is_err());
        let next = async { *flight.join(&runner, &mut time.clone(), |_| 5).await };
        assert_eq!(block_on(next), 5);
    }

    /// While one caller for the pool waits for a place the others wait for it,
    /// not for places of their own.
    #[test]
    fn one_caller_at_a_time_gets_its_claim_together() {
        let runner = Runner::pool();
        let free = places(&runner);
        let turn: Turn = Turn::default();
        block_on(async {
            let mut held: Vec<_> = std::iter::from_fn(|| free.try_acquire_arc()).collect();
            let mut first = Box::pin(runner.claim_turn(&turn));
            let mut second = Box::pin(runner.claim_turn(&turn));
            assert!(poll_once(&mut first).await.is_none());
            assert!(poll_once(&mut second).await.is_none());
            // The turn itself is free meanwhile.
            drop(Runner::Caller.claim_turn(&turn).await);
            drop(held.pop());
            assert!(poll_once(&mut second).await.is_none());
            let claim = first.await;
            drop(held);
            assert!(poll_once(&mut second).await.is_none());
            drop(claim);
            drop(second.await);
        });
        let left: Vec<_> = std::iter::from_fn(|| free.try_acquire_arc()).collect();
        assert_eq!(left.len(), LOOKUP_PLACES);
    }

    /// Work that a caller runs on its own thread takes no place meanwhile, and
    /// wakes those that wait for it.
    #[test]
    fn work_on_a_callers_thread_takes_no_place() {
        let runner = Runner::pool();
        let free = places(&runner);
        let clock: Arc<dyn Clock> = Arc::new(straumr_http::SystemClock);
        let time = Allowance::new(clock, Duration::MAX);
        let flight = Arc::new(Flight::default());
        let (started_tx, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                block_on(flight.join(&Runner::Caller, &mut time.clone(), move |_| {
                    started_tx.send(()).unwrap();
                    hold.recv().unwrap();
                    1
                }));
            });
            started.recv().unwrap();
            let mut own = time.clone();
            let mut waiting = Box::pin(flight.join(&runner, &mut own, |_| 2));
            assert!(block_on(poll_once(&mut waiting)).is_none());
            let left: Vec<_> = std::iter::from_fn(|| free.try_acquire_arc()).collect();
            assert_eq!(left.len(), LOOKUP_PLACES);
            release.send(()).unwrap();
            assert_eq!(*block_on(waiting), 1);
        });
    }

    /// Waiting for a place is free for everyone who joined.
    /// The work itself is charged, from when the caller joined it.
    #[test]
    fn only_work_is_charged() {
        let clock = Manual::new();
        let runner = Runner::pool();
        let free = places(&runner);
        let time = Allowance::new(Arc::<Manual>::clone(&clock), Duration::from_secs(10));
        let mut times = [time.clone(), time.clone()];
        let mut late = time;
        let (started_tx, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        let flight = Arc::new(Flight::default());
        let asked = Arc::new(Mutex::new(None));
        block_on(async {
            let held: Vec<_> = std::iter::from_fn(|| free.try_acquire_arc()).collect();
            let [first, second] = &mut times;
            let seen = Arc::clone(&asked);
            let mut first = Box::pin(flight.join(&runner, first, move |budget| {
                *seen.lock().unwrap() = Some(budget.left());
                started_tx.send(()).unwrap();
                hold.recv().unwrap();
            }));
            let mut second = Box::pin(flight.join(&runner, second, |_| ()));
            assert!(poll_once(&mut first).await.is_none());
            assert!(poll_once(&mut second).await.is_none());
            clock.pass(60);
            drop(held);
            assert!(poll_once(&mut first).await.is_none());
            started.recv().unwrap();
            clock.pass(3);
            let mut third = Box::pin(flight.join(&runner, &mut late, |_| ()));
            assert!(poll_once(&mut third).await.is_none());
            clock.pass(1);
            release.send(()).unwrap();
            first.await;
            second.await;
            third.await;
        });
        let seconds = Duration::from_secs;
        assert_eq!(*asked.lock().unwrap(), Some(seconds(10)));
        assert_eq!(times.map(|t| t.left), [seconds(6), seconds(6)]);
        assert_eq!(late.left, seconds(9));
    }
}
