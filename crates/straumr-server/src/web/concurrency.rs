//! A limit on how much of an application runs at once, whose callers can wait
//! their turn.
use super::{Reply, Threads, sync};
use crate::time::{Deadline, MAX_WAIT};
use futures_lite::future::block_on;
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// So many at once, and the others wait or are turned away. A clone is the same
/// limit, so it can be shared: by several routes, see
/// [`App::sync_route`](super::App::sync_route) and
/// [`App::collected_route`](super::App::collected_route), by layers and handlers
/// with [`acquire`](Self::acquire), and by apps and servers.
///
/// Whoever has waited longest gets the next place. Nobody who comes later takes
/// it, also if the one it went to is slow to pick it up. The timeout is for the
/// wait until then. It goes by the system's clock and not by the
/// [`Clocks`](crate::Clocks) of a server, since several may share the limit. One
/// thread of the process keeps the time for as long as anybody waits with a
/// timeout.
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
    timeout: Duration,
    /// Where the keeper runs. It has no place under any limit.
    threads: Threads,
    line: Mutex<Line>,
    /// For the keeper: nobody waits any more.
    empty: Condvar,
}
/// Whoever has a place and whoever waits. Each place that is taken belongs to
/// one [`Place`], or to a grant that its caller has not collected yet. While
/// there is a free one, nobody waits.
#[derive(Default)]
struct Line {
    taken: usize,
    /// How many have ever waited, which numbers them.
    joined: u64,
    /// In the order they came. All have the same time, so the first is also
    /// the next to run out of it.
    waiting: BTreeMap<u64, Waiter>,
    /// What became of those who have yet to hear of it.
    settled: HashMap<u64, Outcome>,
    /// The keeper is there, and looks at the line again before it goes.
    kept: bool,
}
struct Waiter {
    end: Deadline,
    waker: Waker,
}
enum Outcome {
    Granted,
    Late,
}
impl Line {
    /// Turn away whoever is late. Nobody has a place by an old look at the
    /// clock, so this comes first in everything, with the time as it is now that
    /// the line is locked.
    fn expire(&mut self, wakes: &mut Vec<Waker>) -> Instant {
        let now = Instant::now();
        while let Some(first) = self.waiting.first_entry()
            && first.get().end.passed(now)
        {
            let (id, waiter) = first.remove_entry();
            self.settled.insert(id, Outcome::Late);
            wakes.push(waiter.waker);
        }
        now
    }
    /// A place is given back, and goes to the first who waits.
    fn release(&mut self, wakes: &mut Vec<Waker>) {
        self.expire(wakes);
        if let Some((id, waiter)) = self.waiting.pop_first() {
            self.settled.insert(id, Outcome::Granted);
            wakes.push(waiter.waker);
        } else {
            self.taken -= 1;
        }
    }
}
impl Shared {
    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Unlock the line and wake whom that concerns. A waker is somebody else's
    /// code, and its panic is not for whoever happens to wake it.
    fn tell(&self, line: MutexGuard<'_, Line>, wakes: Vec<Waker>) {
        if line.kept && line.waiting.is_empty() {
            self.empty.notify_one();
        }
        drop(line);
        for waker in wakes {
            sync::contained(|| waker.wake());
        }
    }
    fn watch(&self) {
        loop {
            let mut wakes = Vec::new();
            let mut line = self.line();
            loop {
                let now = line.expire(&mut wakes);
                if !wakes.is_empty() {
                    break;
                }
                let Some((_, first)) = line.waiting.first_key_value() else {
                    line.kept = false;
                    return;
                };
                let left = first.end.step(now).unwrap_or(MAX_WAIT);
                let woken = self.empty.wait_timeout(line, left);
                line = woken.unwrap_or_else(PoisonError::into_inner).0;
            }
            self.tell(line, wakes);
        }
    }
}

impl Concurrency {
    /// At most `parallel` at once, and nobody waits: the next one is refused.
    /// With zero that is everybody.
    #[must_use]
    pub fn new(parallel: usize) -> Self {
        Self::with_queue(parallel, 0, Duration::ZERO)
    }
    /// At most `parallel` at once, and up to `waiting` more wait for a place, for
    /// `timeout` at most. [`Duration::MAX`] is no limit on that. A place that is
    /// free is given at once, whatever the other two are.
    #[must_use]
    pub fn with_queue(parallel: usize, waiting: usize, timeout: Duration) -> Self {
        Self::on(Threads::shared(), parallel, waiting, timeout)
    }
    fn on(threads: Threads, parallel: usize, waiting: usize, timeout: Duration) -> Self {
        let none = parallel == 0 || timeout.is_zero();
        Self(Arc::new(Shared {
            parallel,
            queue: if none { 0 } else { waiting },
            timeout,
            threads,
            line: Mutex::default(),
            empty: Condvar::new(),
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
    /// app.route(Method::GET, "/", BodyLimit(0), move |_| {
    ///     let limit = limit.clone();
    ///     async move {
    ///         let _place = limit.acquire().await?;
    ///         Ok::<_, NoPlace>(Response::new(FinalStatus::NO_CONTENT))
    ///     }
    /// });
    /// ```
    ///
    /// # Errors
    ///
    /// There is no place, or none in time. A handler that returns the error
    /// answers 503.
    pub async fn acquire(&self) -> Result<Place, NoPlace> {
        Turn {
            limit: self,
            id: None,
        }
        .await
    }
    /// [`acquire`](Self::acquire) for synchronous code, which waits on its
    /// thread. That may not be the one that whoever has a place needs to go on.
    ///
    /// # Errors
    ///
    /// Those of [`acquire`](Self::acquire).
    pub fn acquire_blocking(&self) -> Result<Place, NoPlace> {
        block_on(self.acquire())
    }
    /// Whether somebody who comes now would be refused at once.
    pub(super) fn is_full(&self) -> bool {
        let mut wakes = Vec::new();
        let mut line = self.0.line();
        line.expire(&mut wakes);
        let full = line.taken >= self.0.parallel && line.waiting.len() >= self.0.queue;
        self.0.tell(line, wakes);
        full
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
        line.release(&mut wakes);
        shared.tell(line, wakes);
    }
}

/// One caller, who is in the line while it has a number.
struct Turn<'a> {
    limit: &'a Concurrency,
    id: Option<u64>,
}
impl Future for Turn<'_> {
    type Output = Result<Place, NoPlace>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // The line is not locked while a waker is cloned or dropped.
        let mut waker = cx.waker().clone();
        let limit = self.limit;
        let shared = &limit.0;
        // Reserving may start a system thread. Recheck admission and the
        // keeper after that unlocked interval, even if reservation failed.
        // A spare reservation returns to the pool after tell unlocks.
        let mut reservation = None;
        let (mut line, now, wakes) = loop {
            let mut wakes = Vec::new();
            let mut line = shared.line();
            let now = line.expire(&mut wakes);
            if self.id.is_some()
                || line.taken < shared.parallel
                || line.waiting.len() >= shared.queue
                || line.kept
                || shared.timeout == Duration::MAX
                || reservation.is_some()
            {
                break (line, now, wakes);
            }
            shared.tell(line, wakes);
            reservation = Some(shared.threads.reserve());
        };
        let done = if let Some(id) = self.id {
            match line.settled.remove(&id) {
                Some(Outcome::Granted) => Poll::Ready(Ok(Place(limit.clone()))),
                Some(Outcome::Late) => Poll::Ready(Err(NoPlace::TimedOut)),
                None => {
                    let waiter = line.waiting.get_mut(&id).expect("neither settled nor gone");
                    std::mem::swap(&mut waiter.waker, &mut waker);
                    Poll::Pending
                }
            }
        } else if line.taken < shared.parallel {
            line.taken += 1;
            Poll::Ready(Ok(Place(limit.clone())))
        } else if line.waiting.len() >= shared.queue {
            Poll::Ready(Err(NoPlace::Full))
        } else {
            // Install the keeper and its first waiter under the same lock.
            if !line.kept && shared.timeout != Duration::MAX {
                let thread = match reservation.take().expect("reserved for a timed wait") {
                    Ok(thread) => thread,
                    Err(error) => {
                        shared.tell(line, wakes);
                        return Poll::Ready(Err(NoPlace::NoThread(Arc::new(error))));
                    }
                };
                let keeper = Arc::clone(shared);
                thread.run(Box::new(move || keeper.watch()));
                line.kept = true;
            }
            let id = line.joined;
            line.joined += 1;
            let end = Deadline::after(now, shared.timeout);
            line.waiting.insert(id, Waiter { end, waker });
            self.id = Some(id);
            Poll::Pending
        };
        if done.is_ready() {
            self.id = None;
        }
        shared.tell(line, wakes);
        done
    }
}
impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id else {
            return;
        };
        let shared = &self.limit.0;
        let mut wakes = Vec::new();
        let mut line = shared.line();
        let waiter = line.waiting.remove(&id);
        if let Some(Outcome::Granted) = line.settled.remove(&id) {
            line.release(&mut wakes);
        }
        shared.tell(line, wakes);
        drop(waiter);
    }
}

/// There is no place under a [`Concurrency`] limit. A handler or layer that
/// returns this, or an [`io::Error`] with it as its cause, answers 503.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum NoPlace {
    /// All are taken, and as many wait as may.
    Full,
    /// None was free in time.
    TimedOut,
    /// The system has no thread to give that would keep the time of the wait.
    NoThread(Arc<io::Error>),
}
impl fmt::Display for NoPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "every place under the concurrency limit is taken",
            Self::TimedOut => "no place under the concurrency limit was free in time",
            Self::NoThread(_) => "no thread could be started for a wait with a timeout",
        })
    }
}
impl std::error::Error for NoPlace {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoThread(error) => Some(&**error),
            Self::Full | Self::TimedOut => None,
        }
    }
}
impl From<NoPlace> for io::Error {
    fn from(error: NoPlace) -> Self {
        let kind = match &error {
            NoPlace::Full => io::ErrorKind::WouldBlock,
            NoPlace::TimedOut => io::ErrorKind::TimedOut,
            NoPlace::NoThread(error) => error.kind(),
        };
        Self::new(kind, error)
    }
}
/// A 503, without the error in it: nothing has failed.
impl From<NoPlace> for Reply {
    fn from(_: NoPlace) -> Self {
        sync::unavailable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::poll_once;
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        task::Wake,
        thread,
    };

    const SOON: Duration = Duration::from_secs(5);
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
        (line.taken, line.waiting.len(), line.settled.len())
    }

    #[test]
    fn places_go_round_in_the_order_of_the_line() {
        let limit = Concurrency::with_queue(1, 2, Duration::MAX);
        let first = limit.acquire_blocking().unwrap();
        let bells = [Arc::<Bell>::default(), Arc::default()];
        let mut a = join(&limit, &bells[0]);
        let mut b = join(&limit, &bells[1]);
        assert!(matches!(now(&limit), Some(Err(NoPlace::Full))));
        assert!(limit.is_full());
        drop(first);
        assert_eq!((bells[0].rung(), bells[1].rung()), (1, 0));
        // It is the first one's, though that has not picked it up. Another one
        // can wait behind.
        assert!(!limit.is_full());
        assert!(poll(&mut b, &bells[1]).is_pending());
        let mut c = join(&limit, &bells[1]);
        let Poll::Ready(Ok(place)) = poll(&mut a, &bells[0]) else {
            panic!("no place");
        };
        drop(place);
        assert_eq!(bells[1].rung(), 1);
        let Poll::Ready(Ok(place)) = poll(&mut b, &bells[1]) else {
            panic!("no place");
        };
        assert!(poll(&mut c, &bells[1]).is_pending());
        drop((place, c));
        assert_eq!(counts(&limit), (0, 0, 0));
        // No time was to be kept.
        assert!(!limit.0.line().kept);
    }

    #[test]
    fn whoever_leaves_the_line_takes_no_place_along() {
        let limit = Concurrency::with_queue(1, 3, Duration::MAX);
        let place = limit.acquire_blocking().unwrap();
        let bell = Arc::<Bell>::default();
        let (a, b) = (join(&limit, &bell), join(&limit, &bell));
        let last = Arc::<Bell>::default();
        let mut c = join(&limit, &last);
        drop(b);
        drop(place);
        assert_eq!((bell.rung(), last.rung()), (1, 0));
        // It had the place already, which goes on to the next.
        drop(a);
        assert_eq!((bell.rung(), last.rung()), (1, 1));
        assert!(matches!(poll(&mut c, &last), Poll::Ready(Ok(_))));
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    /// The last to poll it is woken.
    #[test]
    fn a_caller_that_moves_is_woken_where_it_is() {
        let limit = Concurrency::with_queue(1, 1, Duration::MAX);
        let place = limit.acquire_blocking().unwrap();
        let (old, new) = (Arc::<Bell>::default(), Arc::<Bell>::default());
        let mut turn = join(&limit, &old);
        assert!(poll(&mut turn, &new).is_pending());
        assert_eq!(Arc::strong_count(&old), 1);
        drop(place);
        assert_eq!((old.rung(), new.rung()), (0, 1));
    }

    #[test]
    fn a_wait_ends_on_time_and_the_keeper_with_the_last_one() {
        let limit = Concurrency::with_queue(1, 2, SHORT);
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
        // One that waits for hours goes as soon as nobody else does.
        let limit = Concurrency::with_queue(1, 1, Duration::from_secs(9999));
        let place = limit.acquire_blocking().unwrap();
        let turn = join(&limit, &Arc::default());
        assert!(limit.0.line().kept);
        drop(turn);
        let start = Instant::now();
        while limit.0.line().kept {
            assert!(start.elapsed() < SOON, "the keeper stays");
            thread::yield_now();
        }
        drop(place);
    }

    /// Whatever the keeper is doing, a place that comes too late is not theirs.
    #[test]
    fn nobody_gets_a_place_or_keeps_one_out_after_its_time() {
        let limit = Concurrency::with_queue(1, 1, Duration::from_secs(9999));
        let place = limit.acquire_blocking().unwrap();
        let bell = Arc::<Bell>::default();
        let mut late = join(&limit, &bell);
        // The keeper has not noticed.
        let mut line = limit.0.line();
        let mut first = line.waiting.first_entry().unwrap();
        first.get_mut().end = Deadline::at(Instant::now());
        drop(line);
        assert!(!limit.is_full());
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

    #[test]
    fn a_queue_with_no_room_or_no_time_is_none() {
        for (parallel, waiting, timeout) in [
            (0, 5, SOON),
            (0, 5, Duration::MAX),
            (1, 0, SOON),
            (1, 5, Duration::ZERO),
        ] {
            let limit = Concurrency::with_queue(parallel, waiting, timeout);
            let place = now(&limit).expect("no wait").ok();
            assert_eq!(place.is_some(), parallel > 0);
            assert!(matches!(now(&limit), Some(Err(NoPlace::Full))));
        }
    }

    #[test]
    fn without_a_thread_to_keep_the_time_nobody_waits() {
        let threads = Threads::default();
        threads.set_barren(true);
        let limit = Concurrency::on(threads.clone(), 1, 5, SOON);
        let place = limit.acquire_blocking().unwrap();
        let error = now(&limit).unwrap().unwrap_err();
        let cause = std::error::Error::source(&error).unwrap();
        assert!(cause.is::<io::Error>());
        let reply = Reply::from(io::Error::from(error));
        assert_eq!(reply.response().status(), 503);
        assert!(reply.error().is_none());
        assert_eq!(counts(&limit), (1, 0, 0));
        // The next one finds a keeper again.
        threads.set_barren(false);
        let turn = join(&limit, &Arc::default());
        drop((place, turn));
        assert_eq!(counts(&limit), (0, 0, 0));
    }

    #[test]
    fn a_waker_that_panics_strands_nobody() {
        let limit = Concurrency::with_queue(1, 2, SHORT);
        let place = limit.acquire_blocking().unwrap();
        let (bad, good) = (Arc::new(Bell(AtomicUsize::new(0), true)), Arc::default());
        let _a = join(&limit, &bad);
        let _b = join(&limit, &good);
        let start = Instant::now();
        while good.rung() == 0 || limit.0.line().kept {
            assert!(start.elapsed() < SOON, "nobody keeps the time");
            thread::yield_now();
        }
        assert_eq!((bad.rung(), good.rung()), (1, 1));
        drop(place);
    }

    /// Many at once, some of whom give up: never more than the limit, and in
    /// the end every place is back.
    #[test]
    fn a_crowd_never_has_more_places_than_there_are() {
        let limit = Concurrency::with_queue(3, 64, SOON);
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
