//! The parts of a route lookup that block: where they run, what time they
//! have, and how callers share one result.
use crate::locks::{Admission, Outcome, OwnedLock};
use crate::network_change::NetworkCount;
use crate::tuning::{LOOKUP_CAPACITY, LOOKUP_PLACES};
use crate::work::board::Board;
#[cfg(any(unix, windows, feature = "pac"))]
pub(crate) mod answer;

use std::{
    cell::RefCell,
    io,
    ops::{
        ControlFlow::{Break, Continue},
        Deref, DerefMut,
    },
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, OnceLock},
    task::Poll,
    thread,
    time::Duration,
};
use straumr_base::time::{Clock, Cutoff};
use straumr_base::time::{Remaining, Timeout};
use straumr_base::{Capacity, Permit};
use straumr_base::{RankedGuard, panics::Contained};
use straumr_host::NamedThread;

use straumr_diagnostics::told_after;
/// What all blocking work of this process is admitted by. A caller gets all that its work
/// needs or nothing: whoever had a part of it and is not polled any more would keep that from
/// the others.
static ADMISSION: Board<Free, Admission> = Board::new(Free(LOOKUP_CAPACITY));

/// How many more pieces of work can have a thread of their own. A place is held until the work
/// returns, also when nobody waits for it any more. The thread can last longer, for as long as a
/// logger takes to hear of the work.
pub(crate) struct Free(usize);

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

/// Asked before work that can block a thread by `clock`. One that needs its runtime cannot
/// wake such a thread.
pub(crate) fn check_blocking(clock: &dyn Clock) -> crate::error::LookupResult<()> {
    if straumr_host::BlockingClock::supports(clock) {
        Ok(())
    } else {
        Err(crate::error::LookupError::Unsupported(
            crate::error::UnsupportedFeature::BlockingClock,
        ))
    }
}

/// What is left of the time for one lookup, [`Remaining::Unlimited`] without a limit.
/// Only blocking work counts, one's own or shared. Waiting for a place or for
/// a script's turn does not, so a busy process is not taken for a slow source.
#[derive(Clone)]
pub(crate) struct Allowance {
    clock: straumr_base::Shared<dyn Clock>,
    all: Remaining,
    left: Remaining,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Budget {
    Whole,
    Shortened,
}
impl Budget {
    /// How long a failure is kept that came with so much time, where one that says something is
    /// kept for `ttl`. One that says nothing is for those who shared the work, and the next one
    /// tries again.
    pub(crate) fn keeps(self, says: crate::error::Says, ttl: Timeout) -> Timeout {
        use crate::error::Says;
        match (says, self) {
            (Says::Source, _) | (Says::Time, Self::Whole) => ttl,
            (Says::Here | Says::Host | Says::Full, _) | (Says::Time, Self::Shortened) => {
                Timeout::After(Duration::ZERO)
            }
        }
    }
}

/// Whether what was there `at` that time can still be used. Without a lifetime it is not used
/// again, not even at once. A time that cannot be compared says nothing of the age.
pub(crate) fn is_fresh(
    at: straumr_base::time::Reading,
    now: straumr_base::time::Reading,
    lasts: Timeout,
) -> bool {
    now.saturating_duration_since(at)
        .is_some_and(|age| Timeout::After(age) < lasts)
}

impl Allowance {
    pub(crate) fn new(clock: straumr_base::Shared<dyn Clock>, all: impl Into<Timeout>) -> Self {
        let all = all.into().budget();
        Self {
            clock,
            all,
            left: all,
        }
    }
    /// Whether nothing was spent yet.
    pub(crate) fn available(&self) -> Budget {
        if self.left == self.all {
            Budget::Whole
        } else {
            Budget::Shortened
        }
    }
    #[cfg(any(windows, target_os = "macos", feature = "pac"))]
    pub(crate) fn is_spent(&self) -> bool {
        self.left.is_zero()
    }
    fn budget(&self) -> Cutoff {
        Cutoff::after(self.clock.clone(), self.left.timeout())
    }
    fn charge(&mut self, spent: Duration) {
        self.left = self.left.spend(spent);
    }
}

/// A caller owns both counts across every wake until cancellation or completion.
pub(crate) struct Callers(Capacity);
impl Default for Callers {
    fn default() -> Self {
        Self(Capacity::new(crate::tuning::RESOLVER_CALLERS))
    }
}
impl Callers {
    pub(crate) fn enter(
        &self,
    ) -> crate::error::LookupResult<(Permit<&Capacity>, Permit<&'static Capacity>)> {
        static TOTAL: Capacity = Capacity::new(crate::tuning::TOTAL_CALLERS);
        let local = self
            .0
            .take()
            .map_err(|_| crate::error::LookupError::LookupCapacity)?;
        let global = TOTAL
            .take()
            .map_err(|_| crate::error::LookupError::LookupCapacity)?;
        Ok((local, global))
    }
}

#[derive(Debug)]
pub(crate) enum NotRun {
    NoPlace,
    Thread(io::Error),
}

impl NotRun {
    pub(crate) fn into_error(
        self,
        thread: impl FnOnce(io::Error) -> crate::error::LookupError,
    ) -> crate::error::LookupError {
        match self {
            Self::NoPlace => crate::error::LookupError::LookupCapacity,
            Self::Thread(error) => thread(error),
        }
    }
}

impl Allowance {
    // A reader can itself make an HTTP request through a proxy. At process
    // saturation there may be no independent worker that could release a place.
    pub(crate) async fn admit<T>(
        &self,
        runner: &Runner,
        work: impl Future<Output = T>,
    ) -> Result<T, NotRun> {
        let mut work = std::pin::pin!(work);
        let mut alarm: Option<straumr_base::time::Alarm> = None;
        std::future::poll_fn(|cx| {
            if alarm.as_mut().is_some_and(|a| a.poll(cx).is_ready()) {
                return Poll::Ready(Err(NotRun::NoPlace));
            }
            if let Poll::Ready(value) = work.as_mut().poll(cx) {
                return Poll::Ready(Ok(value));
            }
            if ADMISSION.with(|free| runner.saturated(free)) {
                return Poll::Ready(Err(NotRun::NoPlace));
            }
            if alarm.is_some() {
                return Poll::Pending;
            }
            let timer = alarm.get_or_insert_with(|| {
                Cutoff::after(self.clock.clone(), crate::tuning::ADMISSION_WAIT).alarm()
            });
            timer.poll(cx).map(|_| Err(NotRun::NoPlace))
        })
        .await
    }
}

/// Where blocking work runs.
pub(crate) enum Runner {
    /// On the thread that asked, for the synchronous interface.
    Caller,
    /// On a thread of its own, with one of this resolver's own places and one
    /// of the process. A resolver whose work hangs keeps its own places only.
    Apart(Places),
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
        Some(Place {
            of: self.clone(),
            taken: true,
        })
    }
    #[cfg(test)]
    pub(crate) fn try_take(&self) -> Option<Place> {
        ADMISSION.with(|free| self.take(free))
    }
}
/// What [`ADMISSION`] gave out.
pub(crate) trait Taken {
    /// Gives it back, once. What it belongs to is not dropped here, where the board is locked.
    fn give_back(&mut self, free: &mut Free);
}
impl Taken for () {
    fn give_back(&mut self, _: &mut Free) {}
}

/// Given back when it is dropped.
pub(crate) struct Place {
    of: Places,
    taken: bool,
}
impl Taken for Place {
    fn give_back(&mut self, free: &mut Free) {
        if std::mem::take(&mut self.taken) {
            *self.of.0.get(free) += 1;
            free.0 += 1;
        }
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        if self.taken {
            ADMISSION.change(|free| self.give_back(free));
        }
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
impl<W> Taken for Held<W> {
    fn give_back(&mut self, free: &mut Free) {
        if let Some(own) = self.own.take() {
            *self.of.get(free) = Some(own);
        }
    }
}
impl<W> Drop for Held<W> {
    fn drop(&mut self) {
        if self.own.is_some() {
            ADMISSION.change(|free| self.give_back(free));
        }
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
pub(crate) struct Claim<T: Taken> {
    place: Option<Place>,
    turn: T,
}
/// All of it before anybody is woken. A task that is polled inside of the wake can want the
/// rest, and would wait for the thread that it runs on.
impl<T: Taken> Drop for Claim<T> {
    fn drop(&mut self) {
        ADMISSION.change(|free| {
            if let Some(place) = &mut self.place {
                place.give_back(free);
            }
            self.turn.give_back(free);
        });
    }
}

impl Runner {
    fn saturated(&self, free: &Free) -> bool {
        matches!(self, Self::Apart(_)) && free.0 == 0
    }

    pub(crate) fn apart() -> Self {
        Self::Apart(Places::new(LOOKUP_PLACES))
    }
    #[cfg(test)]
    pub(crate) fn with_places(count: usize) -> Self {
        Self::Apart(Places::new(count))
    }

    /// A place if one is needed, or `None` if that is not free.
    fn place(&self, free: &mut Free) -> Option<Option<Place>> {
        match self {
            Self::Caller => Some(None),
            Self::Apart(own) => own.take(free).map(Some),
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

impl<T: Taken + Send + 'static> Claim<T> {
    /// Once this has been polled the work runs to its end, and the claim is
    /// held till then, also when this is dropped. The error is that of the thread for it, which
    /// did not start: then nothing was done, and the claim is back.
    #[cfg(any(windows, target_os = "macos", feature = "pac"))]
    pub(crate) async fn run<R: Send + 'static>(
        self,
        time: &mut Allowance,
        work: impl FnOnce(&mut T, &Cutoff) -> R + Send + 'static,
    ) -> io::Result<R> {
        let own = time.clone();
        let timed = move |turn: &mut T| {
            let start = straumr_base::time::now(own.clock.as_ref());
            let result = work(turn, &own.budget());
            let spent = straumr_base::time::now(own.clock.as_ref())
                .saturating_duration_since(start)
                .expect("one worker clock");
            (result, spent)
        };
        let (result, spent) = self.run_then(timed, |done| done).await?;
        time.charge(spent);
        Ok(result)
    }

    /// As `run`, without a look at the time, and with `after` for what follows on the work and has
    /// to be done as surely, such as to report it to the application. By then neither a place nor
    /// the turn is held any more, so whoever is told can start a lookup of its own.
    /// The same holds for the events of the work itself, which come right before that.
    ///
    /// Nothing is queued between the claim and the thread. Others wait for whoever has the
    /// claim, and a queue of the application's can be stuck behind just those others: a logger
    /// that looks up a proxy, or a blocking client, on every thread that would get to it.
    pub(crate) async fn run_then<R: 'static, A: Send + 'static>(
        self,
        work: impl FnOnce(&mut T) -> R + Send + 'static,
        after: impl FnOnce(R) -> A + Send + 'static,
    ) -> io::Result<A> {
        let apart = self.place.is_some();
        let all = move || {
            // The claim is of this closure, so that it is gone by the end of it also if
            // the work panics.
            let result = told_after(move || {
                let mut claim = self;
                work(&mut claim.turn)
            });
            after(result)
        };
        if apart {
            on_a_thread(all).await
        } else {
            Ok(all())
        }
    }
}

/// Runs `work` on a thread of its own, and a panic of it goes on here. If this is dropped the
/// work goes on, and what came of it is dropped there.
///
/// If there is no thread, `work` is dropped before that is reported.
async fn on_a_thread<A: Send + 'static>(
    work: impl FnOnce() -> A + Send + 'static,
) -> io::Result<A> {
    type Slot<A> = Contained<Option<thread::Result<A>>>;
    // An executor can poll the task inside of the wake, for which a board holds no lock.
    let done = Arc::new(Board::<Slot<A>, Outcome>::new(Contained::new(None)));
    let promise = Arc::clone(&done);
    // Somebody waits for it, so its events go where that one's go.
    let body = straumr_diagnostics::carry(move || {
        // panic: goes to whoever waits. If nobody does, `Contained` drops it.
        let outcome = catch_unwind(AssertUnwindSafe(work));
        promise.change(|slot| **slot = Some(outcome));
    });
    NamedThread::new(straumr_host::ThreadRole::Lookup).spawn(body)?;
    let mut watch = done.watch();
    let outcome = std::future::poll_fn(|cx| {
        match watch.look(cx, |slot| slot.take().map_or(Continue(()), Break)) {
            Break(outcome) => Poll::Ready(outcome),
            Continue(()) => Poll::Pending,
        }
    })
    .await;
    // panic: goes on in the task that asked.
    Ok(outcome.unwrap_or_else(|panic| resume_unwind(panic)))
}

struct Done<T> {
    started: straumr_base::time::Reading,
    at: straumr_base::time::Reading,
    /// How long the value is of use to those who come later.
    lasts: Timeout,
    value: T,
}

/// What a flight is there for. That which takes the place of another one has the same, since
/// whoever does the work of the first can do nothing but the same for the second.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Errand {
    owner: u64,
    script: Option<crate::pac_source::PortableSource>,
}
impl Errand {
    /// Of an owner that is like no other.
    pub(crate) fn new() -> Self {
        static OWNERS: straumr_base::ids::Numbers = straumr_base::ids::Numbers::new();
        Self {
            owner: OWNERS.issue_or_abort().get(),
            script: None,
        }
    }
    /// To get this script for the same owner.
    #[cfg(all(feature = "pac", any(test, not(target_os = "macos"))))]
    pub(crate) fn script(&self, source: &crate::pac_source::PortableSource) -> Self {
        Self {
            owner: self.owner,
            script: Some(source.clone()),
        }
    }
}

/// What a flight is to somebody who comes now.
pub(crate) enum Standing {
    /// There is no result yet.
    Pending,
    Fresh,
    /// The result is too old, or it was begun on another network, whether there is one or not.
    Over,
}

/// Work with one result for every caller that joins, such as reading the
/// settings. One caller has it run and the others wait without a thread or a
/// place.
///
/// Work that has begun is finished and its result kept, also when every caller
/// has given up. Ending it with the last caller would mean that callers with
/// less time than the work takes never get a result, however often they ask.
///
/// How long the result is of use is kept with it, so that nobody who holds a flight has a rule of
/// its own for that. Neither has a flight that is over a way back: its holder puts another one in
/// its place, and those who had joined it go on with it.
pub(crate) struct Flight<T> {
    errand: Errand,
    /// Of when this was made, which is before its work begins.
    network: NetworkCount,
    done: OnceLock<Done<T>>,
    /// If the work ends without a result, because it was dropped or panicked,
    /// the next caller has it run.
    turn: Turn,
}

thread_local! {
    /// What this thread is in the middle of doing for flights.
    static AT_WORK: RefCell<Vec<Errand>> = const { RefCell::new(Vec::new()) };
}

/// This thread does the work of a flight for as long as this is there.
struct AtWork;
impl AtWork {
    fn on<T>(flight: &Flight<T>) -> Self {
        AT_WORK.with_borrow_mut(|flights| flights.push(flight.errand.clone()));
        Self
    }
}
impl Drop for AtWork {
    fn drop(&mut self) {
        drop(AT_WORK.with_borrow_mut(Vec::pop));
    }
}

impl<T> Flight<T> {
    pub(crate) fn new(errand: Errand, network: NetworkCount) -> Self {
        Self {
            errand,
            network,
            done: OnceLock::new(),
            turn: Turn::default(),
        }
    }

    /// The one that takes the place of this.
    pub(crate) fn successor(&self, network: NetworkCount) -> Self {
        Self::new(self.errand.clone(), network)
    }

    pub(crate) fn network(&self) -> NetworkCount {
        self.network
    }

    pub(crate) fn standing(
        &self,
        now: straumr_base::time::Reading,
        network: NetworkCount,
    ) -> Standing {
        if self.network != network {
            return Standing::Over;
        }
        match self.done.get() {
            None => Standing::Pending,
            Some(done) if is_fresh(done.at, now, done.lasts) => Standing::Fresh,
            Some(_) => Standing::Over,
        }
    }

    /// Whether whoever polls does so from within this very work, for this flight or for one that
    /// it has replaced. It would wait for itself, or begin the same again in itself. A reader of
    /// settings whose own request asks for them is one. One that
    /// waits for another thread which asks is not seen, and has the alarm of [`Allowance::admit`].
    fn asks_itself(&self) -> bool {
        AT_WORK
            .try_with(|flights| flights.borrow().contains(&self.errand))
            .unwrap_or(false)
    }

    /// A held turn means another caller already obtained everything needed.
    /// If it gives up without publishing, the next poll needs a fresh claim.
    fn try_join(
        &self,
        runner: &Runner,
        free: &mut Free,
    ) -> Option<Result<Option<Claim<Held<()>>>, NotRun>> {
        if self.done.get().is_some() {
            return Some(Ok(None));
        }
        if self.asks_itself() {
            return Some(Err(NotRun::NoPlace));
        }
        if self.turn.0.get(free).is_none() {
            return None;
        }
        if runner.saturated(free) {
            return Some(Err(NotRun::NoPlace));
        }
        runner
            .take_turn(free, &self.turn)
            .map(|claim| Ok(Some(claim)))
    }
}

#[cfg(test)]
impl<T> Default for Flight<T> {
    fn default() -> Self {
        Self::new(Errand::new(), NetworkCount::default())
    }
}

impl<T: Send + Sync + 'static> Flight<T> {
    /// The result and when it was there.
    #[cfg(any(test, all(feature = "pac", not(target_os = "macos"))))]
    pub(crate) fn done(&self) -> Option<(straumr_base::time::Reading, &T)> {
        self.done.get().map(|done| (done.at, &done.value))
    }

    /// For a result that is kept for good.
    #[cfg(test)]
    pub(crate) async fn join(
        self: &Arc<Self>,
        runner: &Runner,
        time: &mut Allowance,
        work: impl FnOnce(&Cutoff) -> T + Send + 'static,
    ) -> Result<&T, NotRun> {
        let work = |budget: &Cutoff| (work(budget), ());
        let lasts = |_: &T, _| Timeout::Off;
        self.join_then(runner, time, work, lasts, |_, ()| (), |()| ())
            .await
    }

    /// As `join`, with `after` for what follows on the work once its result is there for
    /// everybody, as in [`Claim::run_then`].
    ///
    /// `lasts` says how long the result is kept, by what it is and by the time that whoever has
    /// the work run had for it.
    ///
    /// `keep` is for what has to be known of the result before anybody can do the work again.
    /// It gets what came with that, and `after` gets what it returns. Nothing of the
    /// application runs between it and the result, so it hears of no result that is lost.
    ///
    /// Admission or thread creation failed for the one caller that would have had it
    /// run. It says nothing about the others, of whom the next one tries.
    pub(crate) async fn join_then<M: 'static, A: Send + 'static>(
        self: &Arc<Self>,
        runner: &Runner,
        time: &mut Allowance,
        work: impl FnOnce(&Cutoff) -> (T, M) + Send + 'static,
        lasts: impl FnOnce(&T, Budget) -> Timeout + Send + 'static,
        keep: impl FnOnce(&T, M) -> A + Send + 'static,
        after: impl FnOnce(A) + Send + 'static,
    ) -> Result<&T, NotRun> {
        if let Some(done) = self.done.get() {
            return Ok(&done.value);
        }
        let joined = straumr_base::time::now(time.clock.as_ref());
        // One watch for both the result and the claim. Publishing while holding the
        // turn cannot race another claim, and the board isolates each waiter's wake.
        // The flight checks saturation under the board lock. A second check
        // after polling would reject a joiner when the last place is taken.
        let claim = time
            .admit(
                &Runner::Caller,
                admitted(|free| self.try_join(runner, free)),
            )
            .await??;
        if let Some(claim) = claim {
            let (this, own) = (Arc::clone(self), time.clone());
            let fill = move |_: &mut Held<()>| {
                // The clock is the application's too, and could ask for what is begun here.
                let _working = AtWork::on(&this);
                let started = straumr_base::time::now(own.clock.as_ref());
                let (value, more) = work(&own.budget());
                let lasts = lasts(&value, own.available());
                let at = straumr_base::time::now(own.clock.as_ref());
                // From here to `after` no clock is asked, which can panic: what is kept would
                // not be told.
                let more = keep(&value, more);
                // Only the holder of the claim gets here, and only once. The end of the claim
                // wakes everybody.
                drop(this.done.set(Done {
                    started,
                    at,
                    lasts,
                    value,
                }));
                more
            };
            claim.run_then(fill, after).await.map_err(NotRun::Thread)?;
        }
        let done = self
            .done
            .get()
            .expect("published before giving up the turn");
        // A caller on a different timeline cannot date its join relative to
        // the worker. Charge at most the full duration of the work.
        let worked = done
            .at
            .saturating_duration_since(done.started)
            .expect("one worker clock");
        time.charge(
            done.at
                .saturating_duration_since(joined)
                .map_or(worked, |since| since.min(worked)),
        );
        Ok(&done.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_and_thread_refusal_have_distinct_causes() {
        use crate::LookupError as Error;
        assert!(matches!(
            NotRun::NoPlace.into_error(|e| Error::SettingsThread(e.into())),
            Error::LookupCapacity
        ));
        let refused = NotRun::Thread(io::ErrorKind::QuotaExceeded.into());
        assert!(matches!(
            refused.into_error(|e| Error::SettingsThread(e.into())),
            Error::SettingsThread(_)
        ));
    }

    use futures_lite::future::{block_on, poll_once};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    };
    use straumr_test_support::HandClock;
    use straumr_test_wait::patience;

    fn places(runner: &Runner) -> Places {
        let Runner::Apart(places) = runner else {
            panic!("no places");
        };
        places.clone()
    }

    /// Any number of callers takes one place, and the result of work that all
    /// of them gave up on is there for the next.
    #[test]
    fn callers_share_one_run_that_outlives_them() {
        let runner = Runner::apart();
        let free = places(&runner);
        let flight = Arc::new(Flight::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let (started_tx, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        let hold = Arc::new(Mutex::new(hold));
        let clock: straumr_base::Shared<dyn Clock> = Arc::new(straumr_host::SystemClock).into();
        let time = Allowance::new(clock, Timeout::Off);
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
            assert_eq!(
                *flight
                    .join(&runner, &mut time.clone(), work())
                    .await
                    .unwrap(),
                7
            );
        });
        assert_eq!(runs.load(SeqCst), 1);
    }

    /// A caller that goes away before its work began, or whose work panics,
    /// leaves it to the next.
    #[test]
    fn work_without_a_result_is_run_for_the_next() {
        let runner = Runner::apart();
        let free = places(&runner);
        let clock: straumr_base::Shared<dyn Clock> = Arc::new(straumr_host::SystemClock).into();
        let time = Allowance::new(clock, Timeout::Off);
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
            assert_eq!(
                *other.join(caller, &mut time.clone(), |_| 4).await.unwrap(),
                4
            );
            // And its result is enough for one that still waits for a place.
            assert_eq!(poll_once(waiting).await.unwrap().unwrap(), &4);
            assert!(poll_once(&mut second).await.is_none());
            drop(held);
            assert_eq!(*second.await.unwrap(), 2);
        });
        let flight = Arc::new(Flight::default());
        let broken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(flight.join(&runner, &mut time.clone(), |_| -> u8 { panic!("a reader") }))
                .unwrap();
        }));
        assert!(broken.is_err());
        let next = async {
            *flight
                .join(&runner, &mut time.clone(), |_| 5)
                .await
                .unwrap()
        };
        assert_eq!(block_on(next), 5);
    }

    #[test]
    fn a_panicking_waiter_cannot_interrupt_publication() {
        let flight = Arc::new(Flight::default());
        let pool = Runner::with_places(0);
        let mut time = Allowance::new(HandClock::new().handle(), Timeout::Off);
        let mut other = time.clone();
        let mut waiting = std::pin::pin!(flight.join(&pool, &mut other, |_| 1));
        let (waker, seen) = straumr_test_wait::hostile::waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());

        // A synchronous caller needs no pool place. Its result ends both waits.
        let told = Arc::new(AtomicBool::new(false));
        let after = Arc::clone(&told);
        let result = block_on(flight.join_then(
            &Runner::Caller,
            &mut time,
            |_| (2, ()),
            |_, _| Timeout::Off,
            |_, ()| (),
            move |()| after.store(true, SeqCst),
        ));
        assert_eq!(*result.unwrap(), 2);
        assert!(told.load(SeqCst));
        assert!(seen.counts().0 > 0);
        assert!(matches!(waiting.as_mut().poll(&mut cx), Poll::Ready(Ok(2))));
        straumr_base::panics::discard(waker);
    }

    /// No pool of others has a part in it, whose threads can all wait for this very work.
    #[test]
    fn work_that_was_admitted_has_a_thread_of_its_own() {
        let runner = Runner::apart();
        let turn = Turn::<()>::default();
        let name = || std::thread::current().name().map(str::to_owned);
        let (of_after, after) = mpsc::channel();
        let told = move |of_work| of_after.send((of_work, name())).unwrap();
        block_on(async {
            let claim = runner.claim_turn(&turn).await;
            claim.run_then(move |_| name(), told).await.unwrap();
        });
        let own = Some(
            straumr_host::ThreadRole::Lookup
                .thread_name()
                .as_ref()
                .to_owned(),
        );
        assert_eq!(after.try_recv(), Ok((own.clone(), own)));
    }

    /// Whoever is woken for a place finds the turn as well. It is polled inside of the wake, on
    /// the thread that gives both back.
    #[test]
    fn a_claim_is_given_back_in_one_step() {
        struct Looks(Arc<Turn>, Places, Mutex<Vec<[bool; 2]>>);
        impl std::task::Wake for Looks {
            fn wake(self: Arc<Self>) {
                // One after the other: both are of one class of locks.
                let free = ADMISSION.with(|free| {
                    let turn = self.0.0.get(free).is_some();
                    [turn, *self.1.0.get(free) == 1]
                });
                self.2.lock().unwrap().push(free);
            }
        }
        for panics in [false, true] {
            let runner = Runner::with_places(1);
            let turn = Arc::new(Turn::default());
            let looks = Looks(Arc::clone(&turn), places(&runner), Mutex::default());
            let looks = Arc::new(looks);
            let waker = std::task::Waker::from(Arc::clone(&looks));
            let mut cx = std::task::Context::from_waker(&waker);
            let claim = block_on(runner.claim_turn(&turn));
            let mut waiting = std::pin::pin!(runner.claim_turn(&turn));
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            let work = move |_: &mut Held<()>| assert!(!panics, "the work");
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                block_on(claim.run_then(work, |()| ())).unwrap();
            }));
            assert_eq!(done.is_err(), panics);
            assert!(waiting.as_mut().poll(&mut cx).is_ready());
            // Others of this process share the board, and can have woken it before the end.
            let seen = looks.2.lock().unwrap();
            assert!(!seen.is_empty());
            assert!(seen.iter().all(|[turn, place]| turn == place), "{seen:?}");
        }
    }

    /// Whoever has gone does not get the panic, and neither does the process.
    #[test]
    fn work_goes_on_without_its_caller() {
        struct Bomb(mpsc::Sender<()>);
        impl Drop for Bomb {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                panic!("dropped");
            }
        }
        for panics in [false, true] {
            let runner = Runner::with_places(1);
            let turn = Turn::<()>::default();
            let (release, hold) = mpsc::channel::<()>();
            let (dropped, drops) = mpsc::channel();
            let bomb = Bomb(dropped);
            block_on(async {
                let claim = runner.claim_turn(&turn).await;
                let work = move |_: &mut Held<()>| {
                    hold.recv().unwrap();
                    if panics {
                        std::panic::panic_any(bomb);
                    }
                    bomb
                };
                let mut wait = Box::pin(claim.run_then(work, |bomb| bomb));
                assert!(poll_once(&mut wait).await.is_none());
                drop(wait);
                release.send(()).unwrap();
                // Everything is given back.
                drop(runner.claim_turn(&turn).await);
            });
            assert_eq!(drops.recv_timeout(patience()), Ok(()));
        }
    }

    const CHILD: straumr_test_wait::child::Case<'static> =
        straumr_test_wait::child::Case::new("work::tests::the_child_gets_no_thread", "");

    /// The system refuses every thread that has no size of its own, so this has a process to
    /// itself.
    // The standard library may not take such a size elsewhere for the system to refuse.
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn a_refused_thread_is_the_error_of_one_caller() {
        let mut command = CHILD.command();
        command.ignored();
        command.env("RUST_MIN_STACK", (1_u64 << 62).to_string());
        command.run();
    }

    #[test]
    #[ignore = "run in a process of its own by the test that wants it to have no thread"]
    fn the_child_gets_no_thread() {
        let Some(entered) = CHILD.enter() else {
            return;
        };
        let runner = Runner::with_places(1);
        let free = places(&runner);
        let clock = HandClock::new();
        let time = Allowance::new(clock.handle(), Duration::from_secs(10));
        let flight = Arc::new(Flight::default());
        let refuse = |_: &Cutoff| -> u8 { panic!("there is a thread") };
        block_on(async {
            let held = free.try_take().unwrap();
            let (mut a, mut b) = (time.clone(), time.clone());
            let mut first = Box::pin(flight.join(&runner, &mut a, refuse));
            let mut second = Box::pin(flight.join(&runner, &mut b, refuse));
            assert!(poll_once(&mut first).await.is_none());
            assert!(poll_once(&mut second).await.is_none());
            drop(held);
            let (refused, events) = straumr_diagnostics::gather(|| block_on(first));
            let NotRun::Thread(error) = refused.unwrap_err() else {
                panic!("expected a refused thread")
            };
            assert!(error.raw_os_error().is_some(), "{error:?}");
            let refusal = straumr_host::telemetry::Event::ThreadStartFailed {
                role: straumr_host::ThreadRole::Lookup,
                kind: (&error).into(),
            };
            assert_eq!(events, [refusal]);
            // The place and the turn are there for the next one, who tries for itself.
            drop(free.try_take().unwrap());
            assert!(flight.done().is_none());
            let mut c = time.clone();
            let own = flight.join(&Runner::Caller, &mut c, |_| 2);
            assert_eq!(*own.await.unwrap(), 2);
            assert_eq!(*second.await.unwrap(), 2);
            assert_eq!(
                (a.available(), b.available()),
                (Budget::Whole, Budget::Whole)
            );
        });
        entered.complete();
    }

    /// The clock is the application's.
    #[test]
    fn nothing_is_kept_of_a_result_that_is_lost() {
        let broken = Arc::new(AtomicBool::new(false));
        let breaks = Arc::clone(&broken);
        let clock = HandClock::asked(move |_| {
            assert!(!breaks.load(SeqCst), "a clock of a test");
        });
        let time = Allowance::new(clock.handle(), Timeout::Off);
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
            *block_on(flight.join_then(
                &Runner::Caller,
                &mut time,
                work,
                |_, _| Timeout::Off,
                keep,
                |()| (),
            ))
            .unwrap()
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

    #[test]
    fn saturation_refuses_only_a_new_claim() {
        let flight = Flight::<()>::default();
        let runner = Runner::apart();
        let running = block_on(Runner::Caller.claim_turn(&flight.turn));
        // Model a full process without occupying other tests' places.
        let check = || ADMISSION.with(|_| flight.try_join(&runner, &mut Free(0)));
        assert!(check().is_none());
        drop(running);
        assert!(matches!(check(), Some(Err(NotRun::NoPlace))));
    }

    /// It could only wait for its own end. The clock stands still, so the alarm does not help.
    #[test]
    fn work_that_asks_for_its_own_result_is_refused_at_once() {
        for apart in [false, true] {
            straumr_test_wait::watched(patience(), move || {
                let runner = || {
                    if apart {
                        Runner::apart()
                    } else {
                        Runner::Caller
                    }
                };
                let time = Allowance::new(HandClock::new().handle(), Timeout::Off);
                let flight = Arc::new(Flight::default());
                let (own, mut nested) = (Arc::clone(&flight), time.clone());
                let inner = runner();
                let work = move |_: &Cutoff| {
                    let refused = block_on(own.join(&inner, &mut nested, |_| false));
                    assert!(matches!(refused, Err(NotRun::NoPlace)));
                    // Nothing keeps it from the result of another flight.
                    let other = Arc::new(Flight::default());
                    *block_on(other.join(&inner, &mut nested, |_| true)).unwrap()
                };
                let outer = runner();
                let mut first = time.clone();
                assert!(*block_on(flight.join(&outer, &mut first, work)).unwrap());
                let mut later = time.clone();
                assert!(*block_on(flight.join(&outer, &mut later, |_| false)).unwrap());
            });
        }
    }

    /// The one that took the place of the flight has a free turn, and would run the same work
    /// inside of itself.
    #[test]
    fn work_does_not_begin_again_in_itself_for_a_successor() {
        let time = Allowance::new(HandClock::new().handle(), Timeout::Off);
        let network = crate::network_change::NetworkChanges::default();
        let flight = Arc::new(Flight::new(Errand::new(), network.count()));
        let (own, mut nested) = (Arc::clone(&flight), time.clone());
        let now = straumr_base::time::now(time.clock.as_ref());
        let work = move |_: &Cutoff| {
            network.advance();
            assert!(matches!(own.standing(now, network.count()), Standing::Over));
            let next = Arc::new(own.successor(network.count()));
            assert!(matches!(
                next.standing(now, network.count()),
                Standing::Pending
            ));
            let refused = block_on(next.join(&Runner::Caller, &mut nested, |_| false));
            matches!(refused, Err(NotRun::NoPlace))
        };
        assert!(*block_on(flight.join(&Runner::Caller, &mut time.clone(), work)).unwrap());
    }

    /// It is read right after the work, while others wait for the result.
    #[test]
    fn a_clock_that_asks_for_the_result_is_refused() {
        type Own = (Arc<Flight<bool>>, Allowance);
        let own = Arc::new(std::sync::OnceLock::<Own>::new());
        let (place, begun) = (Arc::clone(&own), Arc::new(AtomicBool::new(false)));
        let refusals = Arc::new(AtomicUsize::new(0));
        let (working, count) = (Arc::clone(&begun), Arc::clone(&refusals));
        let clock = HandClock::asked(move |_| {
            // Not the readings before the claim is taken, nor those of the nested question.
            let Some((flight, time)) = place.get() else {
                return;
            };
            if working.swap(false, SeqCst) {
                let mut time = time.clone();
                let asked = block_on(flight.join(&Runner::Caller, &mut time, |_| false));
                assert!(matches!(asked, Err(NotRun::NoPlace)));
                count.fetch_add(1, SeqCst);
            }
        });
        let still = HandClock::new();
        let nested = Allowance::new(still.handle(), Timeout::Off);
        let flight = Arc::new(Flight::default());
        assert!(own.set((Arc::clone(&flight), nested)).is_ok());
        let mut time = Allowance::new(clock.handle(), Timeout::Off);
        let work = move |_: &Cutoff| {
            begun.store(true, SeqCst);
            true
        };
        assert!(*block_on(flight.join(&Runner::Caller, &mut time, work)).unwrap());
        assert_eq!(refusals.load(SeqCst), 1);
    }

    #[test]
    fn a_result_is_fresh_for_less_than_its_lifetime() {
        let clock = HandClock::new();
        let at = clock.time();
        let second = Duration::from_secs(1);
        assert!(!is_fresh(at, at, Duration::ZERO.into()));
        assert!(is_fresh(at, at, second.into()) && is_fresh(at, at + second, Timeout::Off));
        assert!(!is_fresh(at, at + second, second.into()));
        // Nobody knows how old it is.
        let other = HandClock::new().time();
        assert!(!is_fresh(other, at, Timeout::Off));
    }

    /// Work that a caller runs on its own thread takes no place meanwhile, and
    /// wakes those that wait for it.
    #[test]
    fn work_on_a_callers_thread_takes_no_place() {
        let runner = Runner::apart();
        let free = places(&runner);
        let clock: straumr_base::Shared<dyn Clock> = Arc::new(straumr_host::SystemClock).into();
        let time = Allowance::new(clock, Timeout::Off);
        let flight = Arc::new(Flight::default());
        let (started_tx, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                block_on(flight.join(&Runner::Caller, &mut time.clone(), move |_| {
                    started_tx.send(()).unwrap();
                    hold.recv().unwrap();
                    1
                }))
                .unwrap();
            });
            started.recv().unwrap();
            let mut own = time.clone();
            let mut waiting = Box::pin(flight.join(&runner, &mut own, |_| 2));
            assert!(block_on(poll_once(&mut waiting)).is_none());
            let left: Vec<_> = std::iter::from_fn(|| free.try_take()).collect();
            assert_eq!(left.len(), LOOKUP_PLACES);
            release.send(()).unwrap();
            assert_eq!(*block_on(waiting).unwrap(), 1);
        });
    }

    /// Waiting for a place is free for everyone who joined.
    /// The work itself is charged, from when the caller joined it.
    #[test]
    fn waiting_for_admission_has_its_own_end() {
        let clock = HandClock::new();
        let time = Allowance::new(clock.handle(), Timeout::Off);
        let mut waiting = Box::pin(time.admit(&Runner::Caller, std::future::pending::<()>()));
        assert!(block_on(poll_once(&mut waiting)).is_none());
        clock.advance(crate::tuning::ADMISSION_WAIT);
        assert!(matches!(block_on(waiting), Err(NotRun::NoPlace)));
        assert_eq!(time.available(), Budget::Whole);
    }

    #[test]
    fn only_work_is_charged() {
        let clock = HandClock::new();
        let seconds = Duration::from_secs;
        let runner = Runner::apart();
        let free = places(&runner);
        let time = Allowance::new(clock.handle(), seconds(10));
        let mut times = [time.clone(), time.clone()];
        let mut late = time;
        let mut foreign = Allowance::new(HandClock::new().handle(), seconds(10));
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
            let mut other = Box::pin(flight.join(&runner, &mut foreign, |_| ()));
            assert!(poll_once(&mut other).await.is_none());
            clock.advance(seconds(1));
            release.send(()).unwrap();
            first.await.unwrap();
            second.await.unwrap();
            third.await.unwrap();
            other.await.unwrap();
        });
        assert_eq!(*asked.lock().unwrap(), Some(Remaining::For(seconds(10))));
        assert_eq!(times.map(|t| t.left), [Remaining::For(seconds(6)); 2]);
        assert_eq!(late.left, Remaining::For(seconds(9)));
        // The worker's duration is known even when the join cannot be dated.
        assert_eq!(foreign.left, Remaining::For(seconds(6)));
    }

    #[test]
    fn unpolled_callers_hold_their_ticket_until_drop() {
        let owner = Callers::default();
        let mut held: Vec<_> = (0..crate::tuning::RESOLVER_CALLERS)
            .map(|_| owner.enter().unwrap())
            .collect();
        assert!(matches!(
            owner.enter(),
            Err(crate::error::LookupError::LookupCapacity)
        ));
        drop(held.pop());
        let _last = owner.enter().unwrap();
        assert!(owner.enter().is_err());
    }
}

#[cfg(any(unix, windows, feature = "pac"))]
pub(crate) mod aside;
pub(crate) mod board;
