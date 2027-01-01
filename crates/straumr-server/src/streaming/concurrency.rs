//! A limit on how much of an application runs at once, whose callers can wait
//! their turn.
//!
//! Admission and expiry must see time in lock order. A reading taken before
//! locking could admit an expired waiter or put it behind a later deadline.
//! Only the two internal clocks can run under this lock. The queue also
//! needs to cancel timers and expire tasks that nobody polls, operations
//! that the base clock alone does not provide.
mod timers;
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct WaiterId(u64);

use super::{NoPlace, Reply};
use crate::{locks::TurnsLock, time::Deadline};
use futures_lite::future::block_on;
use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use straumr_base::time::Timeout;
use straumr_base::{
    RankedGuard,
    wakers::{CallerWaker, handoff},
};
pub use timers::ManualQueueClock;

/// So many at once, and the others wait or are turned away. A clone is the same
/// limit, so it can be shared: by several routes, see
/// [`Handler::limited`](crate::web::Handler::limited) and
/// [`Handler::collected_bytes`](crate::web::Handler::collected_bytes), by layers and handlers
/// with [`acquire`](Self::acquire), and by apps and servers.
///
/// Returning a place wakes all callers waiting for one, in the order they
/// arrived. The first to poll takes it. Even a newcomer can win, so a busy
/// limit can leave a caller waiting indefinitely without a timeout. Each
/// release can cost a poll per waiter. The timeout runs until the poll that
/// takes the place, including time after a wake. It goes by the system clock
/// independently of the
/// [`Clocks`](crate::Clocks) of a server, since several may share the limit. All limits share the process timer queue by default.
/// [`Self::queue_clock`] allows explicit control over time.
///
/// An upload that is received before its call waits, see
/// [`Handler::collected_bytes`](crate::web::Handler::collected_bytes), counts as one that
/// waits from its beginning, and keeps others out that would have to wait. It has
/// no place yet, and takes a free one from nobody. So one that finds none left at
/// its end waits in any case, also if as many do as may. Only without a queue
/// nobody ever waits.
///
/// Every place counts, whoever has it. A caller that has one and asks for
/// another of the same limit, such as a layer around a route with that limit,
/// can wait for itself, until the timeout.
#[derive(Clone)]
pub struct Concurrency(Arc<Shared>);
struct Shared {
    parallel: usize,
    /// How many may wait. None do if there is no time or no place to wait for.
    queue: usize,
    timeout: Timeout,
    clock: Option<ManualQueueClock>,
    line: TurnsLock<Line>,
}
/// Whoever has a place and whoever waits. Each place that is taken belongs to
/// one [`Place`]. A wake leaves the ticket and deadline in the line.
/// Only a poll that found the limit full leaves a waker.
#[derive(Default)]
struct Line {
    taken: usize,
    /// Uploads under way whose calls have yet to ask for a place. There is room
    /// for them, as for those who wait.
    arriving: usize,
    /// The [`Seat`]s there are. Those outlive a wait whose time is up, for as long
    /// as nobody has let go of the upload.
    bodies: usize,
    /// How many have ever waited, which numbers them.
    joined: u64,
    /// In the order they came. All have the same time, so the first is also
    /// the next to run out of it.
    waiting: BTreeMap<WaiterId, Waiter>,
    wakers: BTreeMap<WaiterId, CallerWaker>,
    // Timer cancellation takes other locks. Drain after unlocking.
    retired: Vec<timers::Registration>,
}
struct Waiter {
    // Once removed from the line, only the waiting future retains the outcome.
    outcome: Arc<OnceLock<Outcome>>,
    end: Deadline,
    timer: Option<timers::Registration>,
}
enum Outcome {
    Late,
    Stopped,
}
impl Line {
    /// Settle ties in FIFO order using the clock sampled with the line locked.
    /// A sample from before the lock can precede a deadline already passed
    /// when a place is taken, or put deadlines out of order in this line.
    /// Only our own clocks may run here. A caller clock could reenter the queue.
    fn expire(&mut self, now: straumr_base::time::Reading, wakes: &mut Vec<CallerWaker>) {
        #[expect(
            clippy::expect_used,
            reason = "all waits in a line use the same queue clock"
        )]
        while let Some(first) = self.waiting.first_entry()
            && first.get().end.passed(now).expect("foreign queue deadline")
        {
            let (id, waiter) = first.remove_entry();
            assert!(waiter.outcome.set(Outcome::Late).is_ok());
            self.retired.extend(waiter.timer);
            wakes.extend(self.wakers.remove(&id));
        }
    }
    fn release(&mut self, now: straumr_base::time::Reading, wakes: &mut Vec<CallerWaker>) {
        self.expire(now, wakes);
        self.taken -= 1;
        wakes.extend(std::mem::take(&mut self.wakers).into_values());
    }
}
impl Shared {
    /// Those who have a place, wait for one or are to wait for one.
    fn capacity(&self) -> usize {
        self.parallel.saturating_add(self.queue)
    }
    /// Whether another one could wait.
    fn has_room(&self, line: &Line) -> bool {
        line.taken + line.waiting.len() + line.arriving < self.capacity()
    }
    fn line(&self) -> RankedGuard<'_, Line> {
        self.line.lock()
    }
    /// Unlock the line and wake whom that concerns.
    fn tell(&self, mut line: RankedGuard<'_, Line>, wakes: Vec<CallerWaker>) {
        let timers = std::mem::take(&mut line.retired);
        drop(line);
        drop(timers);
        handoff(wakes);
    }
}

impl Concurrency {
    /// At most `parallel` at once, and nobody waits: the next one is refused.
    /// With zero that is everybody.
    #[must_use]
    pub fn new(parallel: usize) -> Self {
        Self(Arc::new(Shared {
            parallel,
            queue: 0,
            timeout: Timeout::After(Duration::ZERO),
            clock: None,
            line: TurnsLock::default(),
        }))
    }
    /// Make a fresh limit with the same parallelism. Up to `waiting` callers
    /// may wait for a place for at most `timeout`. [`straumr_base::time::Timeout::Off`] is unlimited.
    /// A zero timeout or zero parallelism disables waiting.
    #[must_use]
    pub fn queue(self, waiting: usize, timeout: Timeout) -> Self {
        self.queue_on(None, waiting, timeout)
    }
    /// Like [`Self::queue`] with a manually advanced scheduler.
    #[must_use]
    pub fn queue_clock(self, clock: ManualQueueClock, waiting: usize, timeout: Timeout) -> Self {
        self.queue_on(Some(clock), waiting, timeout)
    }
    fn queue_on(self, clock: Option<ManualQueueClock>, waiting: usize, timeout: Timeout) -> Self {
        let parallel = self.0.parallel;
        let none = parallel == 0 || timeout.is_zero();
        Self(Arc::new(Shared {
            parallel,
            queue: if none { 0 } else { waiting },
            timeout,
            clock,
            line: TurnsLock::default(),
        }))
    }
    /// Take a place, or wait for one. It needs no particular executor. Dropped
    /// while it waits, it leaves the queue.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Concurrency, NoPlace}};
    ///
    /// let limit = Concurrency::new(2);
    /// let mut app = App::default();
    /// app.routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::future(move |_| {
    ///     let limit = limit.clone();
    ///     async move {
    ///         let _place = limit.acquire().await?;
    ///         Ok::<_, NoPlace>(Response::new(FinalStatus::NO_CONTENT))
    ///     }
    /// }));
    /// ```
    ///
    /// # Errors
    ///
    /// There is no place, or none in time. A handler that returns the error
    /// answers 503.
    pub async fn acquire(&self) -> Result<Place, NoPlace> {
        Ok(self.turn(Stake::None).await?.place)
    }
    /// A non-queuing place for an encoder. Any free place is available.
    #[cfg(feature = "compression")]
    pub(crate) fn try_acquire(&self) -> Result<Place, NoPlace> {
        let mut line = self.0.line();
        if line.taken == self.0.parallel {
            return Err(NoPlace::Full);
        }
        line.taken += 1;
        Ok(Place(self.clone()))
    }
    /// Wait for a place with whatever there is in memory for the caller.
    pub(crate) fn unread(&self) -> Turn<'_> {
        self.turn(Stake::Unread)
    }
    fn turn(&self, stake: Stake) -> Turn<'_> {
        Turn {
            limit: self,
            ticket: None,
            stake,
        }
    }
    /// [`acquire`](Self::acquire) for synchronous code, which waits on its
    /// thread. That may not be the one that whoever has a place needs to go on.
    /// A request body that is kept meanwhile holds up the others of its HTTP/2
    /// connection, see `Http2`.
    ///
    /// # Errors
    ///
    /// Those of [`acquire`](Self::acquire).
    pub fn acquire_blocking(&self) -> Result<Place, NoPlace> {
        block_on(self.acquire())
    }
    /// Room for an upload that is about to be received, whose call then asks
    /// for a [`turn`](Self::turn). None if whoever comes now cannot even wait.
    pub(crate) fn seat(&self) -> Option<Seat<'_>> {
        let shared = &self.0;
        let mut wakes = Vec::new();
        let mut line = shared.line();
        line.expire(shared.queue_time(), &mut wakes);
        let free = shared.has_room(&line) && line.bodies < shared.capacity();
        if free {
            line.arriving += 1;
            line.bodies += 1;
        }
        shared.tell(line, wakes);
        free.then(|| Seat(self.turn(Stake::Collecting)))
    }
}
impl fmt::Debug for Concurrency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Concurrency")
            .field("parallel", &self.0.parallel)
            .field("waiting", &self.0.queue)
            .field("timeout", &self.0.timeout)
            .finish_non_exhaustive()
    }
}

/// A place under a [`Concurrency`] limit, given back when it is dropped.
#[must_use = "it is given back when it is dropped"]
#[derive(Debug)]
pub struct Place(Concurrency);
impl Drop for Place {
    fn drop(&mut self) {
        let shared = &self.0.0;
        let mut wakes = Vec::new();
        let mut line = shared.line();
        line.release(shared.queue_time(), &mut wakes);
        shared.tell(line, wakes);
    }
}

/// The upload reserves its own eventual turn. Only its original limit can
/// move it from collecting to queued or granted.
pub(crate) struct Seat<'a>(Turn<'a>);
impl<'a> Seat<'a> {
    pub(crate) fn turn(self) -> Turn<'a> {
        self.0
    }
}

#[derive(Debug)]
struct BodyHold(Concurrency);
impl Drop for BodyHold {
    fn drop(&mut self) {
        self.0.0.line().bodies -= 1;
    }
}
/// What a caller has in memory while it waits.
#[derive(Debug)]
enum Stake {
    /// Nothing that this limit knows of.
    None,
    /// An unread upload, if it has to wait. It gets its seat then.
    Unread,
    /// All of an upload.
    Collecting,
    Whole(BodyHold),
}
/// A place, and the seat of whoever has one. That goes first: whoever finds the
/// place free finds a seat as well.
#[derive(Debug)]
pub(crate) struct Held {
    _seat: Option<BodyHold>,
    place: Place,
}

/// The queue owns a waiter until it takes a place, cancels or expires.
/// Only the caller retains a settled error.
struct Ticket {
    id: WaiterId,
    outcome: Arc<OnceLock<Outcome>>,
}

/// One caller, who is in the line while it has a number.
pub(crate) struct Turn<'a> {
    limit: &'a Concurrency,
    ticket: Option<Ticket>,
    stake: Stake,
}
impl Turn<'_> {
    /// Whether it may not wait, now that there is no free place.
    fn is_refused(&self, line: &Line) -> bool {
        let shared = &self.limit.0;
        match self.stake {
            Stake::None => !shared.has_room(line),
            Stake::Unread => !shared.has_room(line) || line.bodies >= shared.capacity(),
            // It has been counted since its upload began.
            Stake::Collecting | Stake::Whole(_) => shared.queue == 0,
        }
    }
    /// From here on it counts by its place, or as one that waits.
    fn arrive(&mut self, line: &mut Line) {
        if matches!(self.stake, Stake::Collecting) {
            line.arriving -= 1;
            self.stake = Stake::Whole(BodyHold(self.limit.clone()));
        }
    }
    fn granted(&mut self) -> Held {
        Held {
            _seat: match std::mem::replace(&mut self.stake, Stake::None) {
                Stake::Whole(seat) => Some(seat),
                Stake::None | Stake::Unread | Stake::Collecting => None,
            },
            place: Place(self.limit.clone()),
        }
    }
}
impl Future for Turn<'_> {
    type Output = Result<Held, NoPlace>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // The line is not locked while a waker is cloned or dropped.
        let waker = CallerWaker::new(cx.waker());
        let mut replaced = None;
        let limit = self.limit;
        let shared = &limit.0;
        let mut wakes = Vec::new();
        let mut line = shared.line();
        let now = shared.queue_time();
        line.expire(now, &mut wakes);
        let mut arm = None;
        let done = if let Some(Ticket { id, outcome }) = &self.ticket {
            match outcome.get() {
                Some(Outcome::Stopped) => Poll::Ready(Err(NoPlace::TimerStopped)),
                Some(Outcome::Late) => Poll::Ready(Err(NoPlace::TimedOut)),
                None if line.taken < shared.parallel => {
                    #[expect(
                        clippy::expect_used,
                        reason = "a ticket without an error is still in the line"
                    )]
                    let waiter = line.waiting.remove(id).expect("neither settled nor gone");
                    line.retired.extend(waiter.timer);
                    line.taken += 1;
                    Poll::Ready(Ok(self.granted()))
                }
                None => {
                    replaced = line.wakers.insert(*id, waker);
                    Poll::Pending
                }
            }
        } else if line.taken < shared.parallel {
            line.taken += 1;
            self.arrive(&mut line);
            Poll::Ready(Ok(self.granted()))
        } else if self.is_refused(&line) {
            Poll::Ready(Err(NoPlace::Full))
        } else {
            let id = WaiterId(line.joined);
            line.joined += 1;
            // real-time: as in `expire`. Read here, whoever comes later also ends later.
            let end = Deadline::after(now, shared.timeout);
            if let Deadline::At(at) = end {
                arm = Some((id, at));
            }
            self.arrive(&mut line);
            // With the ticket, so that nobody who waits is without.
            if matches!(self.stake, Stake::Unread) {
                line.bodies += 1;
                self.stake = Stake::Whole(BodyHold(limit.clone()));
            }
            let outcome = Arc::new(OnceLock::new());
            line.waiting.insert(
                id,
                Waiter {
                    end,
                    timer: None,
                    outcome: std::sync::Arc::clone(&outcome),
                },
            );
            line.wakers.insert(id, waker);
            self.ticket = Some(Ticket { id, outcome });
            Poll::Pending
        };
        if done.is_ready() {
            self.ticket = None;
        }
        shared.tell(line, wakes);
        drop(replaced);
        if let Some((id, at)) = arm {
            // Startup, inline expiry and cancellation can all run other code.
            let registration = shared.register(id, at);
            let mut line = shared.line();
            if let Some(waiter) = line.waiting.get_mut(&id) {
                match registration {
                    Ok(timer) => waiter.timer = Some(timer),
                    Err(error) => {
                        let old = (line.waiting.remove(&id), line.wakers.remove(&id));
                        drop(line);
                        drop(old);
                        self.ticket = None;
                        return Poll::Ready(Err(error));
                    }
                }
            }
            drop(line);
        }
        done
    }
}
impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if matches!(self.stake, Stake::Collecting) {
            let mut line = self.limit.0.line();
            line.arriving -= 1;
            line.bodies -= 1;
            return;
        }
        let Some(Ticket { id, .. }) = self.ticket.take() else {
            return;
        };
        let mut line = self.limit.0.line();
        let waiter = line.waiting.remove(&id);
        let waker = line.wakers.remove(&id);
        drop(line);
        drop((waiter, waker));
    }
}

/// A 503 with this as its [`refusal`](Reply::outcome).
impl From<NoPlace> for Reply {
    fn from(error: NoPlace) -> Self {
        super::Refusal::from(error).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::poll_once;
    use std::io;
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        task::{Wake, Waker},
        thread,
    };

    const SHORT: Duration = Duration::from_millis(30);

    /// Counts its wakes, and may panic then.
    #[derive(Default)]
    struct Bell(AtomicUsize, bool);
    impl Bell {
        fn rung(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }
    impl Wake for Bell {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
            assert!(!self.1, "test waker panic");
        }
    }
    type Waiting<'a> = Pin<Box<dyn Future<Output = Result<Place, NoPlace>> + Send + 'a>>;
    fn poll(turn: &mut Waiting<'_>, bell: &Arc<Bell>) -> Poll<Result<Place, NoPlace>> {
        let waker = Waker::from(Arc::clone(bell));
        turn.as_mut().poll(&mut Context::from_waker(&waker))
    }
    fn join<'a>(limit: &'a Concurrency, bell: &Arc<Bell>) -> Waiting<'a> {
        let mut turn: Waiting<'a> = Box::pin(limit.acquire());
        assert!(poll(&mut turn, bell).is_pending());
        turn
    }
    fn now(limit: &Concurrency) -> Option<Result<Place, NoPlace>> {
        block_on(poll_once(limit.acquire()))
    }
    fn counts(limit: &Concurrency) -> (usize, usize, usize) {
        let line = limit.0.line();
        (
            line.taken,
            line.waiting.len(),
            line.waiting
                .values()
                .filter(|w| w.outcome.get().is_some())
                .count(),
        )
    }

    #[test]
    fn a_release_inside_a_wake_does_not_recurse() {
        // The last reference to each waker owns the next place to release.
        struct Release {
            _place: Place,
            bell: Arc<Bell>,
        }
        impl Wake for Release {
            fn wake(self: Arc<Self>) {
                Arc::clone(&self.bell).wake();
            }
        }
        let limits: Vec<_> = (0..4096)
            .map(|_| Concurrency::new(1).queue(1, Timeout::Off))
            .collect();
        let bell = Arc::<Bell>::default();
        let mut waker = Waker::from(Arc::clone(&bell));
        let mut turns = Vec::new();
        for limit in &limits {
            let place = limit.acquire_blocking().unwrap();
            let mut turn = Box::pin(limit.acquire());
            assert!(
                turn.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            turns.push(turn);
            waker = Waker::from(Arc::new(Release {
                _place: place,
                bell: Arc::clone(&bell),
            }));
        }
        drop(waker);
        assert_eq!(bell.rung(), limits.len());
        for turn in turns {
            assert!(matches!(block_on(poll_once(turn)), Some(Ok(_))));
        }
    }

    #[test]
    fn a_parked_turn_cannot_keep_a_place() {
        let limit = Concurrency::new(1).queue(2, Timeout::Off);
        let first = limit.acquire_blocking().unwrap();
        let bells = [Arc::<Bell>::default(), Arc::default()];
        let mut a = join(&limit, &bells[0]);
        let mut b = join(&limit, &bells[1]);
        assert!(matches!(now(&limit), Some(Err(NoPlace::Full))));
        assert!(limit.seat().is_none());
        drop(first);
        assert_eq!((bells[0].rung(), bells[1].rung()), (1, 1));
        assert_eq!(counts(&limit), (0, 2, 0));
        assert!(limit.seat().is_some());
        let Poll::Ready(Ok(place)) = poll(&mut b, &bells[1]) else {
            panic!("a parked caller took the place");
        };
        assert!(poll(&mut a, &bells[0]).is_pending());
        let mut c = join(&limit, &bells[1]);
        drop(place);
        assert_eq!((bells[0].rung(), bells[1].rung()), (2, 2));
        let Poll::Ready(Ok(place)) = poll(&mut a, &bells[0]) else {
            panic!("no place");
        };
        assert!(poll(&mut c, &bells[1]).is_pending());
        drop((place, c));
        assert_eq!(counts(&limit), (0, 0, 0));
        assert!(limit.0.line().retired.is_empty());
    }

    #[test]
    fn the_deadline_lasts_until_the_place_is_taken() {
        let start = Instant::now();
        let clock = ManualQueueClock::new(start);
        let limit = Concurrency::new(1).queue_clock(clock.clone(), 1, Timeout::After(SHORT));
        let held = limit.acquire_blocking().unwrap();
        let bell = Arc::default();
        let mut parked = join(&limit, &bell);
        drop(held);
        assert_eq!(bell.rung(), 1);
        assert_eq!(clock.pending(), 1);
        let live = now(&limit).unwrap().unwrap();
        clock.advance_to(start + SHORT);
        assert_eq!(counts(&limit), (1, 0, 0));
        assert!(matches!(
            poll(&mut parked, &bell),
            Poll::Ready(Err(NoPlace::TimedOut))
        ));
        drop(live);
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    #[test]
    fn whoever_leaves_the_line_takes_no_place_along() {
        let limit = Concurrency::new(1).queue(3, Timeout::Off);
        let place = limit.acquire_blocking().unwrap();
        let bell = Arc::<Bell>::default();
        let (a, b) = (join(&limit, &bell), join(&limit, &bell));
        let last = Arc::<Bell>::default();
        let mut c = join(&limit, &last);
        drop(b);
        drop(place);
        assert_eq!((bell.rung(), last.rung()), (1, 1));
        // Giving up after a wake has no second place to return.
        drop(a);
        assert_eq!((bell.rung(), last.rung()), (1, 1));
        assert!(matches!(poll(&mut c, &last), Poll::Ready(Ok(_))));
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    /// The last to poll it is woken.
    #[test]
    fn waiting_turns_keep_their_own_expired_outcomes() {
        let mut at = Instant::now();
        let clock = ManualQueueClock::new(at);
        let limit = Concurrency::new(1).queue_clock(clock.clone(), 1, Timeout::After(SHORT));
        let place = limit.acquire_blocking().unwrap();
        let bell = Arc::default();
        let mut old = Vec::new();
        for _ in 0..128 {
            old.push(join(&limit, &bell));
            at += SHORT;
            clock.advance_to(at);
            assert_eq!(counts(&limit), (1, 0, 0));
        }
        drop(place);
        while let Some(mut turn) = old.pop() {
            assert!(matches!(
                poll(&mut turn, &bell),
                Poll::Ready(Err(NoPlace::TimedOut))
            ));
            drop(old.pop());
        }
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    #[test]
    fn a_caller_that_moves_is_woken_where_it_is() {
        let limit = Concurrency::new(1).queue(1, Timeout::Off);
        let place = limit.acquire_blocking().unwrap();
        let (old, new) = (Arc::<Bell>::default(), Arc::<Bell>::default());
        let mut turn = join(&limit, &old);
        assert!(poll(&mut turn, &new).is_pending());
        assert_eq!(Arc::strong_count(&old), 1);
        drop(place);
        assert_eq!((old.rung(), new.rung()), (0, 1));
    }

    #[test]
    fn many_limits_expire_together_without_repolling() {
        let start = Instant::now();
        let clock = ManualQueueClock::new(start);
        let limits: Vec<_> = (0..128)
            .map(|_| Concurrency::new(1).queue_clock(clock.clone(), 2, Timeout::After(SHORT)))
            .collect();
        let places: Vec<_> = limits
            .iter()
            .map(|l| l.acquire_blocking().unwrap())
            .collect();
        let bell = Arc::<Bell>::default();
        let turns: Vec<_> = limits
            .iter()
            .flat_map(|l| [join(l, &bell), join(l, &bell)])
            .collect();
        assert_eq!(clock.pending(), 256);
        clock.advance_to(start + SHORT);
        assert_eq!(bell.rung(), 256);
        assert_eq!(clock.pending(), 0);
        assert!(limits.iter().all(|l| counts(l) == (1, 0, 0)));
        drop((turns, places));
    }

    #[test]
    fn a_wait_ends_on_time_and_cancellation_disarms_it() {
        let limit = Concurrency::new(1).queue(2, Timeout::After(SHORT));
        for _ in 0..2 {
            let place = limit.acquire_blocking().unwrap();
            let start = Instant::now();
            thread::scope(|scope| {
                for _ in 0..2 {
                    scope.spawn(|| {
                        let late = limit.acquire_blocking().unwrap_err();
                        assert!(matches!(late, NoPlace::TimedOut));
                        assert!(start.elapsed() >= SHORT);
                    });
                }
            });
            assert_eq!(counts(&limit), (1, 0, 0));
            drop(place);
        }
        let clock = ManualQueueClock::new(Instant::now());
        let limit = Concurrency::new(1).queue_clock(
            clock.clone(),
            1,
            Timeout::After(Duration::from_secs(9999)),
        );
        let place = limit.acquire_blocking().unwrap();
        let turn = join(&limit, &Arc::default());
        assert_eq!(clock.pending(), 1);
        drop(turn);
        assert_eq!(clock.pending(), 0);
        drop(place);
    }

    /// Whatever the keeper is doing, a place that comes too late is not theirs.
    #[test]
    fn nobody_gets_a_place_or_keeps_one_out_after_its_time() {
        let limit = Concurrency::new(1).queue(1, Timeout::After(Duration::from_secs(9999)));
        let place = limit.acquire_blocking().unwrap();
        let bell = Arc::<Bell>::default();
        let mut late = join(&limit, &bell);
        // The keeper has not noticed.
        let mut line = limit.0.line();
        let mut first = line.waiting.first_entry().unwrap();
        first.get_mut().end = Deadline::At(straumr_base::time::Reading::system());
        drop(line);
        assert!(limit.seat().is_some());
        assert_eq!(bell.rung(), 1);
        let next = Arc::<Bell>::default();
        let mut turn = join(&limit, &next);
        drop(place);
        assert!(matches!(
            poll(&mut late, &bell),
            Poll::Ready(Err(NoPlace::TimedOut))
        ));
        assert!(matches!(poll(&mut turn, &next), Poll::Ready(Ok(_))));
    }

    fn seats(limit: &Concurrency) -> (usize, usize) {
        let line = limit.0.line();
        (line.arriving, line.bodies)
    }
    type Staked<'a> = Pin<Box<Turn<'a>>>;
    fn ask(turn: &mut Staked<'_>) -> Poll<Result<Held, NoPlace>> {
        turn.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn dropping_an_unpolled_collected_turn_returns_both_counts_to_its_owner() {
        let first = Concurrency::new(1);
        let second = Concurrency::new(1);
        let turn = first.seat().unwrap().turn();
        assert_eq!(seats(&first), (1, 1));
        assert_eq!(seats(&second), (0, 0));
        drop(turn);
        assert_eq!(seats(&first), (0, 0));
    }

    /// Whoever comes in between, an upload that was let in gets its turn.
    #[test]
    fn a_seat_is_room_to_wait_later() {
        let limit = Concurrency::new(1).queue(1, Timeout::Off);
        let two = [limit.seat().unwrap(), limit.seat().unwrap()];
        assert!(limit.seat().is_none());
        // They have no place yet, and take none from anybody.
        let place = now(&limit).unwrap().unwrap();
        assert!(matches!(now(&limit), Some(Err(NoPlace::Full))));
        let mut turns = two.map(|seat| Box::pin(seat.turn()));
        for turn in &mut turns {
            assert!(ask(turn).is_pending());
        }
        assert_eq!((counts(&limit), seats(&limit)), ((1, 2, 0), (0, 2)));
        let [mut first, second] = turns;
        drop(place);
        let Poll::Ready(Ok(held)) = ask(&mut first) else {
            panic!("no place");
        };
        // It has the upload as long as it runs, and so has one that waits.
        assert_eq!(seats(&limit), (0, 2));
        drop(second);
        assert_eq!((counts(&limit), seats(&limit)), ((1, 0, 0), (0, 1)));
        let given_up = limit.seat().unwrap();
        assert!(limit.seat().is_none());
        drop((held, given_up, first));
        assert_eq!((counts(&limit), seats(&limit)), ((0, 0, 0), (0, 0)));
    }

    /// The place to wait is free, but not the memory: nobody has polled whoever is
    /// late.
    #[test]
    fn an_upload_counts_until_somebody_lets_go_of_it() {
        let limit = Concurrency::new(1).queue(1, Timeout::After(Duration::from_secs(9999)));
        let place = limit.acquire_blocking().unwrap();
        let expire = || {
            let mut line = limit.0.line();
            let mut first = line.waiting.first_entry().unwrap();
            first.get_mut().end = Deadline::At(straumr_base::time::Reading::system());
        };
        let mut turns = Vec::new();
        for _ in 0..2 {
            let mut turn = Box::pin(limit.unread());
            assert!(ask(&mut turn).is_pending());
            turns.push(turn);
            expire();
        }
        assert!(limit.seat().is_none());
        let full = ask(&mut Box::pin(limit.unread()));
        assert!(matches!(full, Poll::Ready(Err(NoPlace::Full))));
        // One with nothing in memory can wait.
        drop(join(&limit, &Arc::default()));
        for turn in &mut turns {
            assert!(matches!(ask(turn), Poll::Ready(Err(NoPlace::TimedOut))));
        }
        drop(turns);
        assert_eq!(seats(&limit), (0, 0));
        // Whoever gets a place at once needs no seat.
        drop(place);
        let Poll::Ready(Ok(held)) = ask(&mut Box::pin(limit.unread())) else {
            panic!("no place");
        };
        assert_eq!(seats(&limit), (0, 0));
        drop(held);
    }

    #[test]
    fn without_a_queue_an_upload_does_not_wait_either() {
        let limit = Concurrency::new(1);
        let mut turn = Box::pin(limit.seat().unwrap().turn());
        assert!(limit.seat().is_none());
        let place = limit.acquire_blocking().unwrap();
        assert!(matches!(ask(&mut turn), Poll::Ready(Err(NoPlace::Full))));
        drop((turn, place));
        assert_eq!((counts(&limit), seats(&limit)), ((0, 0, 0), (0, 0)));
    }

    #[test]
    fn a_queue_with_no_room_or_no_time_is_none() {
        for (parallel, waiting, timeout) in [
            (0, 5, straumr_test_wait::patience().into()),
            (0, 5, Timeout::Off),
            (1, 0, straumr_test_wait::patience().into()),
            (1, 5, Duration::ZERO.into()),
        ] {
            let limit = Concurrency::new(parallel).queue(waiting, timeout);
            let place = now(&limit).expect("no wait").ok();
            assert_eq!(place.is_some(), parallel > 0);
            assert!(matches!(now(&limit), Some(Err(NoPlace::Full))));
        }
    }

    #[test]
    fn a_timer_that_stops_releases_the_waiter_and_names_the_refusal() {
        let clock = ManualQueueClock::new(Instant::now());
        let limit = Concurrency::new(1).queue_clock(clock.clone(), 1, Timeout::After(SHORT));
        let place = limit.acquire_blocking().unwrap();
        let bell = Arc::default();
        let mut turn = join(&limit, &bell);
        clock.stop();
        assert_eq!(bell.rung(), 1);
        let Poll::Ready(Err(error)) = poll(&mut turn, &bell) else {
            panic!("the timer has stopped")
        };
        assert!(matches!(error, NoPlace::TimerStopped));
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(
            error.to_string(),
            "the timer stopped while waiting for a place"
        );
        let error = io::Error::from(error);
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let reply = Reply::from(error);
        assert_eq!(reply.response().status(), 503);
        assert_eq!(
            reply.outcome().refusal().unwrap().diagnostic(),
            crate::model::ServerRefusal::PlaceTimerStopped
        );
        assert_eq!(clock.pending(), 0);
        drop(place);
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    #[test]
    #[should_panic(expected = "foreign queue deadline")]
    fn the_system_timer_rejects_a_manual_deadline() {
        let manual =
            Concurrency::new(1).queue_clock(ManualQueueClock::new(Instant::now()), 1, SHORT.into());
        let system = Concurrency::new(1).queue(1, SHORT.into());
        drop(system.0.register(WaiterId(0), manual.0.queue_time()));
    }

    #[test]
    #[should_panic(expected = "foreign queue deadline")]
    fn a_manual_timer_rejects_another_manual_clocks_deadline() {
        let now = Instant::now();
        let queue = || Concurrency::new(1).queue_clock(ManualQueueClock::new(now), 1, SHORT.into());
        drop(queue().0.register(WaiterId(0), queue().0.queue_time()));
    }

    #[test]
    #[should_panic(expected = "foreign queue deadline")]
    fn expiry_rejects_a_sample_from_another_clock() {
        let limit =
            Concurrency::new(1).queue_clock(ManualQueueClock::new(Instant::now()), 1, SHORT.into());
        let _place = limit.acquire_blocking().unwrap();
        let _turn = join(&limit, &Arc::default());
        limit
            .0
            .line()
            .expire(straumr_base::time::Reading::system(), &mut Vec::new());
    }

    #[test]
    fn without_a_thread_to_keep_the_time_nobody_waits() {
        let clock = ManualQueueClock::new(Instant::now());
        clock.refuse(true);
        let limit = Concurrency::new(1).queue_clock(
            clock.clone(),
            5,
            Timeout::After(straumr_test_wait::patience()),
        );
        let place = limit.acquire_blocking().unwrap();
        let error = now(&limit).unwrap().unwrap_err();
        let cause = std::error::Error::source(&error).unwrap();
        assert!(cause.is::<io::Error>());
        let reply = Reply::from(io::Error::from(error));
        assert_eq!(reply.response().status(), 503);
        assert!(reply.outcome().failure().is_none());
        let refusal = reply.outcome().refusal().unwrap();
        assert!(matches!(
            refusal,
            super::super::Refusal::Place(NoPlace::NoThread(_))
        ));
        assert_eq!(counts(&limit), (1, 0, 0));
        // The next one finds a keeper again.
        clock.refuse(false);
        let turn = join(&limit, &Arc::default());
        drop((place, turn));
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    #[test]
    fn replacing_or_cancelling_a_wait_contains_the_old_wakers_drop() {
        struct BadDrop;
        #[expect(clippy::manual_noop_waker, reason = "it is there for its drop")]
        impl Wake for BadDrop {
            fn wake(self: Arc<Self>) {}
        }
        impl Drop for BadDrop {
            fn drop(&mut self) {
                panic!("test waker drop");
            }
        }

        let limit = Concurrency::new(1).queue(1, Timeout::Off);
        let place = limit.acquire_blocking().unwrap();
        for replace in [false, true] {
            let mut turn = Box::pin(limit.acquire());
            {
                let waker = Waker::from(Arc::new(BadDrop));
                let mut cx = Context::from_waker(&waker);
                assert!(turn.as_mut().poll(&mut cx).is_pending());
            }
            if replace {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(turn.as_mut().poll(&mut cx).is_pending());
            }
            drop(turn);
            assert_eq!(counts(&limit), (1, 0, 0));
        }
        drop(place);
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    #[test]
    fn a_waker_that_panics_strands_nobody() {
        let limit = Concurrency::new(1).queue(2, Timeout::After(SHORT));
        let place = limit.acquire_blocking().unwrap();
        let (bad, good) = (Arc::new(Bell(AtomicUsize::new(0), true)), Arc::default());
        let _a = join(&limit, &bad);
        let _b = join(&limit, &good);
        let start = Instant::now();
        while good.rung() == 0 || bad.rung() == 0 {
            assert!(
                start.elapsed() < straumr_test_wait::patience(),
                "nobody keeps the time"
            );
            thread::yield_now();
        }
        assert_eq!((bad.rung(), good.rung()), (1, 1));
        drop(place);
    }

    /// Many at once, some of whom give up: never more than the limit, and in
    /// the end every place is back.
    #[test]
    fn a_crowd_never_has_more_places_than_there_are() {
        let limit = Concurrency::new(3).queue(64, Timeout::After(straumr_test_wait::patience()));
        let (inside, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let (tx, served) = mpsc::channel();
        thread::scope(|scope| {
            for n in 0..12 {
                let (limit, inside, most, tx) = (&limit, &inside, &most, tx.clone());
                scope.spawn(move || {
                    for round in 0..200 {
                        if (n + round) % 5 == 0 {
                            drop(block_on(poll_once(limit.acquire())));
                            continue;
                        }
                        let place = limit.acquire_blocking().unwrap();
                        let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        thread::yield_now();
                        inside.fetch_sub(1, Ordering::SeqCst);
                        drop(place);
                        tx.send(()).unwrap();
                    }
                });
            }
        });
        drop(tx);
        assert_eq!(served.iter().count(), 12 * 160);
        assert!((1..=3).contains(&most.load(Ordering::SeqCst)));
        assert_eq!(counts(&limit), (0, 0, 0));
    }
}
