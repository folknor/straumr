//! The parts of a route lookup that block: where they run, what time they
//! have, and how callers share one result.
use crate::{
    board::Board,
    locks::{Admission, OwnedLock},
    tuning::{LOOKUP_CAPACITY, LOOKUP_PLACES},
};
use std::{
    ops::{
        ControlFlow::{Break, Continue},
        Deref, DerefMut,
    },
    sync::{Arc, OnceLock},
    task::Poll,
    time::{Duration, Instant},
};
use straumr_base::RankedGuard;
use straumr_diagnostics::Event;
use straumr_http::{Clock, Cutoff};

/// Runs `work` and lets go of all that it has, and only then reports what happened. A logger
/// can ask for the very thing that `work` holds, and would wait for itself.
pub(crate) fn told_after<T>(work: impl FnOnce() -> T) -> T {
    let (result, events) = straumr_diagnostics::gather(work);
    tell(events);
    result
}

/// Reports what was gathered. If somebody gathers on this thread too, it goes there.
pub(crate) fn tell(events: Vec<Event>) {
    for event in events {
        straumr_diagnostics::report!(event);
    }
}

/// What all blocking work of this process is admitted by. A caller gets all that its work
/// needs or nothing: whoever had a part of it and is not polled any more would keep that from
/// the others.
static ADMISSION: Board<Free, Admission> = Board::new(Free(LOOKUP_CAPACITY));

/// Places on the blocking pool, which is shared with the rest of the application. That also
/// chooses its size. A place is held until the work returns, also when nobody waits for it any
/// more.
struct Free(usize);

/// What belongs to one resolver or one script, and is given out by [`ADMISSION`] alone.
struct Owned<T>(OwnedLock<T>);
impl<T> Owned<T> {
    fn new(own: T) -> Arc<Self> {
        Arc::new(Self(OwnedLock::new(own)))
    }
    /// Whoever has the [`Free`] has locked the board, so this waits for nobody.
    fn get(&self, _: &Free) -> RankedGuard<'_, T> {
        self.0.lock()
    }
}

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
    Pool(Places),
}

/// Those of one resolver.
#[derive(Clone)]
pub(crate) struct Places(Arc<Owned<usize>>);
impl Places {
    fn new(count: usize) -> Self {
        Self(Owned::new(count))
    }
    /// One of these and one of the process.
    fn take(&self, free: &mut Free) -> Option<Place> {
        let mut own = self.0.get(free);
        let left = (own.checked_sub(1)?, free.0.checked_sub(1)?);
        (*own, free.0) = left;
        Some(Place(self.clone()))
    }
    #[cfg(test)]
    pub(crate) fn try_take(&self) -> Option<Place> {
        ADMISSION.with(|free| self.take(free))
    }
}
/// Given back when it is dropped.
pub(crate) struct Place(Places);
impl Drop for Place {
    fn drop(&mut self) {
        ADMISSION.change(|free| {
            *self.0.0.get(free) += 1;
            free.0 += 1;
        });
    }
}

/// What work that is done one at a time is claimed by. It has what that work needs
/// to have for itself, and there is no way to it without the turn.
pub(crate) struct Turn<W = ()>(Arc<Owned<Option<W>>>);
impl Default for Turn {
    fn default() -> Self {
        Self::new(())
    }
}

/// The turn, and what is there for one at a time. Given back when it is dropped.
pub(crate) struct Held<W> {
    of: Arc<Owned<Option<W>>>,
    own: Option<W>,
}
impl<W> Deref for Held<W> {
    type Target = W;
    fn deref(&self) -> &W {
        self.own.as_ref().expect("taken only by the drop")
    }
}
impl<W> DerefMut for Held<W> {
    fn deref_mut(&mut self) -> &mut W {
        self.own.as_mut().expect("taken only by the drop")
    }
}
impl<W> Drop for Held<W> {
    fn drop(&mut self) {
        ADMISSION.change(|free| *self.of.get(free) = self.own.take());
    }
}

impl<W> Turn<W> {
    pub(crate) fn new(own: W) -> Self {
        Self(Owned::new(Some(own)))
    }

    fn take(&self, free: &Free) -> Option<Held<W>> {
        let own = self.0.get(free).take()?;
        Some(Held {
            of: Arc::clone(&self.0),
            own: Some(own),
        })
    }

    /// For work on the thread that asked, which needs no place.
    #[cfg(feature = "pac")]
    pub(crate) async fn enter(&self) -> Held<W> {
        admitted(|free| self.take(free)).await
    }
}

/// Waits until `take` gets something. It is asked again after everything that is given back,
/// for each caller by itself, and takes all it needs in one step or leaves all of it there.
async fn admitted<T>(mut take: impl FnMut(&mut Free) -> Option<T>) -> T {
    let mut watch = ADMISSION.watch();
    std::future::poll_fn(|cx| {
        let look = watch.look(cx, |free| match take(free) {
            Some(taken) => Break(taken),
            None => Continue(()),
        });
        match look {
            Break(taken) => Poll::Ready(taken),
            Continue(()) => Poll::Pending,
        }
    })
    .await
}

/// The right to run a piece of blocking work, given back when it ends. `T` is
/// the turn, or nothing for work that needs none.
pub(crate) struct Claim<T> {
    place: Option<Place>,
    turn: T,
}

impl Runner {
    pub(crate) fn pool() -> Self {
        Self::Pool(Places::new(LOOKUP_PLACES))
    }
    #[cfg(test)]
    pub(crate) fn with_places(count: usize) -> Self {
        Self::Pool(Places::new(count))
    }

    /// A place if one is needed, or `None` if that is not free.
    fn place(&self, free: &mut Free) -> Option<Option<Place>> {
        match self {
            Self::Caller => Some(None),
            Self::Pool(own) => own.take(free).map(Some),
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) async fn claim(&self) -> Claim<()> {
        let place = admitted(|free| self.place(free)).await;
        Claim { place, turn: () }
    }

    fn take_turn<W>(&self, free: &mut Free, turn: &Turn<W>) -> Option<Claim<Held<W>>> {
        // Neither is dropped here, which would lock the board again: the turn is looked
        // at before the place is taken, and taken after that.
        if turn.0.get(free).is_none() {
            return None;
        }
        let place = self.place(free)?;
        let turn = turn.take(free)?;
        Some(Claim { place, turn })
    }

    /// For work that is done one at a time.
    #[cfg(any(test, all(feature = "pac", not(target_os = "macos"))))]
    pub(crate) async fn claim_turn<W>(&self, turn: &Turn<W>) -> Claim<Held<W>> {
        admitted(|free| self.take_turn(free, turn)).await
    }
}

impl<T: Send + 'static> Claim<T> {
    /// Once this has been polled the work runs to its end, and the claim is
    /// held till then, also when this is dropped. Work still queued on the
    /// pool by then is dropped instead, when a thread gets to it.
    #[cfg(any(windows, target_os = "macos", feature = "pac"))]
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
    /// The same holds for the events of the work itself, which come right before that.
    /// None of it is charged for.
    pub(crate) async fn run_then<R: Send + 'static, A: Send + 'static>(
        self,
        time: &mut Allowance,
        work: impl FnOnce(&mut T, &Cutoff) -> R + Send + 'static,
        after: impl FnOnce(R) -> A + Send + 'static,
    ) -> A {
        let own = time.clone();
        let pooled = self.place.is_some();
        let timed = move || {
            // The claim is of this closure, so that it is gone by the end of it also if
            // the work panics.
            let (result, spent) = told_after(move || {
                let mut claim = self;
                let start = straumr_time::now(own.clock.as_ref());
                let result = work(&mut claim.turn, &own.budget());
                let spent = straumr_time::now(own.clock.as_ref()).saturating_duration_since(start);
                (result, spent)
            });
            (after(result), spent)
        };
        let (result, spent) = if pooled {
            // A reader of the application can wait for this with a lookup of its own.
            blocking::unblock(straumr_diagnostics::carry(timed)).await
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
    done: OnceLock<Done<T>>,
    /// If the work ends without a result, because it was dropped or panicked,
    /// the next caller has it run.
    turn: Turn,
}

impl<T> Default for Flight<T> {
    fn default() -> Self {
        Self {
            done: OnceLock::new(),
            turn: Turn::default(),
        }
    }
}

impl<T: Send + Sync + 'static> Flight<T> {
    /// The result and when it was there.
    pub(crate) fn done(&self) -> Option<(Instant, &T)> {
        self.done.get().map(|done| (done.at, &done.value))
    }

    #[cfg(any(test, all(feature = "pac", not(target_os = "macos"))))]
    pub(crate) async fn join(
        self: &Arc<Self>,
        runner: &Runner,
        time: &mut Allowance,
        work: impl FnOnce(&Cutoff) -> T + Send + 'static,
    ) -> &T {
        let work = |budget: &Cutoff| (work(budget), ());
        self.join_then(runner, time, work, |_, ()| (), |()| ())
            .await
    }

    /// As `join`, with `after` for what follows on the work once its result is there for
    /// everybody, as in [`Claim::run_then`].
    ///
    /// `keep` is for what has to be known of the result before anybody can do the work again.
    /// It gets what came with that, and `after` gets what it returns. Nothing of the
    /// application runs between it and the result, so it hears of no result that is lost.
    pub(crate) async fn join_then<M: 'static, A: Send + 'static>(
        self: &Arc<Self>,
        runner: &Runner,
        time: &mut Allowance,
        work: impl FnOnce(&Cutoff) -> (T, M) + Send + 'static,
        keep: impl FnOnce(&T, M) -> A + Send + 'static,
        after: impl FnOnce(A) + Send + 'static,
    ) -> &T {
        if let Some(done) = self.done.get() {
            return &done.value;
        }
        let joined = straumr_time::now(time.clock.as_ref());
        // One watch for both the result and the claim. Publishing while holding the
        // turn cannot race another claim, and the board isolates each waiter's wake.
        let claim = admitted(|free| {
            if self.done.get().is_some() {
                Some(None)
            } else {
                runner.take_turn(free, &self.turn).map(Some)
            }
        })
        .await;
        if let Some(claim) = claim {
            let (this, clock) = (Arc::clone(self), Arc::clone(&time.clock));
            let fill = move |_: &mut Held<()>, budget: &Cutoff| {
                let started = straumr_time::now(clock.as_ref());
                let (value, more) = work(budget);
                let at = straumr_time::now(clock.as_ref());
                let more = keep(&value, more);
                // Only the holder of the claim gets here, and only once.
                drop(this.done.set(Done { started, at, value }));
                // Also for callers still waiting for a place, before the next clock call.
                ADMISSION.call();
                more
            };
            // Charged below, as for everyone.
            claim.run_then(&mut time.clone(), fill, after).await;
        }
        let done = self
            .done
            .get()
            .expect("published before giving up the turn");
        time.charge(done.at.saturating_duration_since(done.started.max(joined)));
        &done.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use futures_lite::future::{block_on, poll_once};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    };
    use straumr_test_support::HandClock;

    fn places(runner: &Runner) -> Places {
        let Runner::Pool(places) = runner else {
            panic!("no pool");
        };
        places.clone()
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
            let left: Vec<_> = std::iter::from_fn(|| free.try_take()).collect();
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
            let held: Vec<_> = std::iter::from_fn(|| free.try_take()).collect();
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

    #[test]
    fn a_panicking_waiter_cannot_interrupt_publication() {
        struct Broken;
        impl std::task::Wake for Broken {
            fn wake(self: Arc<Self>) {
                panic!("a waiting task");
            }
        }

        let flight = Arc::new(Flight::default());
        let pool = Runner::with_places(0);
        let mut time = Allowance::new(HandClock::new().handle(), Duration::MAX);
        let mut other = time.clone();
        let mut waiting = std::pin::pin!(flight.join(&pool, &mut other, |_| 1));
        let waker = std::task::Waker::from(Arc::new(Broken));
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());

        // A synchronous caller needs no pool place. Its result ends both waits.
        let told = Arc::new(AtomicBool::new(false));
        let after = Arc::clone(&told);
        let result = block_on(flight.join_then(
            &Runner::Caller,
            &mut time,
            |_| (2, ()),
            |_, ()| (),
            move |()| after.store(true, SeqCst),
        ));
        assert_eq!(*result, 2);
        assert!(told.load(SeqCst));
        assert_eq!(waiting.as_mut().poll(&mut cx), Poll::Ready(&2));
    }

    /// The clock is the application's.
    #[test]
    fn nothing_is_kept_of_a_result_that_is_lost() {
        let broken = Arc::new(AtomicBool::new(false));
        let breaks = Arc::clone(&broken);
        let clock = HandClock::asked(move |_| {
            assert!(!breaks.load(SeqCst), "a clock of a test");
        });
        let time = Allowance::new(clock.handle(), Duration::MAX);
        let flight = Arc::new(Flight::default());
        let kept = Arc::new(Mutex::new(Vec::new()));
        let read = |value: u8, breaks: bool| {
            let (broken, kept) = (Arc::clone(&broken), Arc::clone(&kept));
            let work = move |_: &Cutoff| {
                broken.store(breaks, SeqCst);
                (value, ())
            };
            let keep = move |value: &u8, ()| kept.lock().unwrap().push(*value);
            let mut time = time.clone();
            *block_on(flight.join_then(&Runner::Caller, &mut time, work, keep, |()| ()))
        };
        let lost = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(1, true)));
        assert!(lost.is_err());
        broken.store(false, SeqCst);
        assert_eq!(read(2, false), 2);
        assert_eq!(*kept.lock().unwrap(), [2]);
    }

    #[derive(Default)]
    struct Woken(AtomicUsize);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, SeqCst);
        }
    }

    /// Whoever waits has nothing that others could use, and is not the only one to hear of
    /// what is free. So a caller that is not polled any more holds up nobody.
    #[test]
    fn a_parked_caller_leaves_places_and_turns_to_the_others() {
        #[derive(Clone, Copy, Debug)]
        enum For {
            /// Both wait for the one turn.
            Turn,
            /// Both wait for a place, each with a turn of its own.
            Place,
            /// The parked one waits for a place, and the other one needs none.
            TurnBehindAPlace,
        }
        for case in [For::Turn, For::Place, For::TurnBehindAPlace] {
            let runner = Runner::with_places(1);
            let free = places(&runner);
            let turns = [(); 2].map(|()| Turn::<()>::default());
            let other = &turns[usize::from(matches!(case, For::Place))];
            let live = match case {
                For::TurnBehindAPlace => &Runner::Caller,
                _ => &runner,
            };
            let mut place = (!matches!(case, For::Turn)).then(|| free.try_take().unwrap());
            let mut turn =
                matches!(case, For::Turn).then(|| block_on(Runner::Caller.claim_turn(&turns[0])));

            let mut parked = Box::pin(runner.claim_turn(&turns[0]));
            let mut waiting = std::pin::pin!(live.claim_turn(other));
            let woken = Arc::new(Woken::default());
            let waker = std::task::Waker::from(Arc::clone(&woken));
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(block_on(poll_once(&mut parked)).is_none());
            if matches!(case, For::TurnBehindAPlace) {
                assert!(waiting.as_mut().poll(&mut cx).is_ready(), "{case:?}");
                continue;
            }
            assert!(waiting.as_mut().poll(&mut cx).is_pending(), "{case:?}");
            drop((place.take(), turn.take()));
            assert!(woken.0.load(SeqCst) > 0, "{case:?}: asleep");
            let Poll::Ready(claim) = waiting.as_mut().poll(&mut cx) else {
                panic!("{case:?}: it still waits");
            };
            drop(claim);
            // It is back, and there for the one that was parked.
            assert!(block_on(poll_once(&mut parked)).is_some(), "{case:?}");
        }
    }

    /// A process that is out of places leaves a resolver its own, and the other way round.
    #[test]
    fn a_place_is_both_or_none() {
        let [one, other] = [LOOKUP_CAPACITY, 1].map(Places::new);
        let all: Vec<_> = std::iter::from_fn(|| one.try_take()).collect();
        assert!(!all.is_empty() && other.try_take().is_none());
        drop(all);
        let own = other.try_take().unwrap();
        assert!(other.try_take().is_none() && one.try_take().is_some());
        drop(own);
        assert!(other.try_take().is_some());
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
            let left: Vec<_> = std::iter::from_fn(|| free.try_take()).collect();
            assert_eq!(left.len(), LOOKUP_PLACES);
            release.send(()).unwrap();
            assert_eq!(*block_on(waiting), 1);
        });
    }

    /// Waiting for a place is free for everyone who joined.
    /// The work itself is charged, from when the caller joined it.
    #[test]
    fn only_work_is_charged() {
        let clock = HandClock::new();
        let seconds = Duration::from_secs;
        let runner = Runner::pool();
        let free = places(&runner);
        let time = Allowance::new(clock.handle(), seconds(10));
        let mut times = [time.clone(), time.clone()];
        let mut late = time;
        let (started_tx, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        let flight = Arc::new(Flight::default());
        let asked = Arc::new(Mutex::new(None));
        block_on(async {
            let held: Vec<_> = std::iter::from_fn(|| free.try_take()).collect();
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
            clock.advance(seconds(60));
            drop(held);
            assert!(poll_once(&mut first).await.is_none());
            started.recv().unwrap();
            clock.advance(seconds(3));
            let mut third = Box::pin(flight.join(&runner, &mut late, |_| ()));
            assert!(poll_once(&mut third).await.is_none());
            clock.advance(seconds(1));
            release.send(()).unwrap();
            first.await;
            second.await;
            third.await;
        });
        assert_eq!(*asked.lock().unwrap(), Some(seconds(10)));
        assert_eq!(times.map(|t| t.left), [seconds(6), seconds(6)]);
        assert_eq!(late.left, seconds(9));
    }
}
