//! Calls to the system that block and that nothing interrupts: name lookups, and the reading of
//! the installed roots. Each runs on a thread of its own, whichever driver asks and whatever
//! features other crates enable.
//!
//! No pool of the driver's or of the application's will do. What such a call takes up, a place
//! for a lookup or the one load of a policy, is shared by clients of both drivers. Queued for a
//! pool whose threads all wait for that, it would never run: an application that uses the
//! blocking client in Tokio's `spawn_blocking` has such threads. Here nothing is queued behind
//! work, only for a [`Place`], and whoever has one runs.
//!
//! A waker is the executor's code. It can poll the task at once, or panic. So one is
//! called with no lock held and only after everything is up to date that a task could look
//! at: the result, and the place, which has been returned to its pool.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct WaiterId(u64);
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct RegistrationId(u64);

use crate::locks::{GroupLock, LaterLock, PlacesLock};
use crate::socket::tuning::WAITERS;
use std::{
    collections::BTreeMap,
    io, mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    task::{Context, Poll},
    thread,
};
use straumr_base::{
    panics::{Contained, discard},
    wakers::{CallerWaker, Together, handoff},
};
use straumr_diagnostics::gather;
use straumr_host::NamedThread;

/// Only the queues can vouch for capacity. A thread may fail to start
/// with the very same I/O kind.
#[derive(Debug)]
struct Full;
impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the queue for blocking work is full")
    }
}
impl std::error::Error for Full
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Full {}

fn full() -> io::Error {
    io::Error::new(io::ErrorKind::QuotaExceeded, Full)
}
pub(crate) fn refused(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Full>)
}

/// Runs `work` on a thread of its own, and a panic of it goes on here. An error is that of the
/// thread, which did not start.
///
/// Once the thread has started the work runs to its end, also if this is dropped. It has the
/// place until then. `settle` is told what came of it, or nothing after a panic, before
/// anybody is woken, and its panic also goes to the caller. It is dropped unused if there is no thread.
///
/// A logger can need what this is for, such as the roots of a policy, and nobody but this thread
/// can give it to it. So events of the work, or that there is no thread, are told once all of that is done, unless
/// whoever asked gathers them.
pub(crate) fn run<T: Send + 'static>(
    place: Place,
    work: impl FnOnce() -> T + Send + 'static,
    settle: impl FnOnce(Option<&T>) + Send + 'static,
) -> impl Future<Output = io::Result<T>> {
    let (promise, done) = channel();
    let body = move || {
        // panic: goes to whoever waits. If nobody does, `Contained` drops it.
        let (outcome, events) = gather(|| catch_unwind(AssertUnwindSafe(work)));
        // Whoever gathers has them by the time that it has the outcome.
        let events = events.forward();
        let all = Together::begin();
        // panic: Settlement failure replaces the result in the guarded promise.
        let outcome = match catch_unwind(AssertUnwindSafe(|| settle(outcome.as_ref().ok()))) {
            Ok(()) => outcome,
            Err(panic) => {
                discard(outcome);
                Err(panic)
            }
        };
        // Publish before returning capacity, but give those already waiting
        // for work a wake before this caller can ask again.
        let ready = promise.publish(Contained::new(outcome));
        drop(place);
        drop(ready);
        drop(all);
        events.deliver();
    };
    // Somebody waits for it, so its events go where that one's go.
    let body = straumr_diagnostics::carry(body);
    // Without a thread the place and what `settle` has are given back here.
    let started = straumr_diagnostics::told_after(|| {
        let _all = Together::begin();
        NamedThread::new(straumr_host::ThreadRole::Offload).spawn(body)
    });
    async move {
        started?;
        let mut result: Contained<thread::Result<T>> = done.take().await?;
        // Leave a harmless payload in the containment guard.
        let outcome = mem::replace(&mut *result, Err(Box::new(())));
        // panic: Resume the worker panic on the awaiting task.
        Ok(outcome.unwrap_or_else(|panic| resume_unwind(panic)))
    }
}

struct Later<T>(LaterLock<Held<T>>);
pub(crate) struct Sender<T>(Option<Arc<Later<T>>>);
struct Receiver<T>(Arc<Later<T>>);

fn channel<T>() -> (Sender<T>, Receiver<T>) {
    let cell = Arc::new(Later::default());
    (Sender(Some(Arc::clone(&cell))), Receiver(cell))
}

impl<T> Sender<T> {
    fn publish(mut self, value: T) -> Ready {
        self.0.take().unwrap().complete(Some(value))
    }

    pub(crate) fn put(self, value: T) {
        self.publish(value);
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        if let Some(cell) = self.0.take() {
            cell.complete(None);
        }
    }
}

impl<T> Receiver<T> {
    async fn take(self) -> io::Result<T> {
        self.0.ready().await?;
        let value = self.0.0.lock().value.take();
        value.ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

pub(crate) struct Shared<T>(Arc<Later<Arc<T>>>);

pub(crate) fn shared<T>() -> (Sender<Arc<T>>, Arc<Shared<T>>) {
    let (send, recv) = channel();
    (send, Arc::new(Shared(recv.0)))
}

impl<T> Shared<T> {
    pub(crate) fn peek(&self) -> Option<Option<Arc<T>>> {
        let held = self.0.0.lock();
        held.complete.then(|| held.value.clone())
    }

    pub(crate) async fn wait(&self) -> io::Result<Option<Arc<T>>> {
        self.0.ready().await?;
        Ok(self.0.0.lock().value.clone())
    }
}

// A pool can ask all callers of one load to try starting it. A wake
// consumes their wakers, but each still counts until it stops waiting.
impl<T: Send + Sync> std::task::Wake for Shared<T> {
    fn wake(self: Arc<Self>) {
        let wakes: Vec<_> = self
            .0
            .0
            .lock()
            .waiting
            .values_mut()
            .filter_map(Option::take)
            .collect();
        handoff(wakes);
    }
}

struct Ready(BTreeMap<WaiterId, Option<CallerWaker>>);
impl Drop for Ready {
    fn drop(&mut self) {
        handoff(mem::take(&mut self.0).into_values().flatten());
    }
}

struct Held<T> {
    complete: bool,
    value: Option<T>,
    /// One for each wait that was polled and is not over, with that of its last poll.
    waiting: BTreeMap<WaiterId, Option<CallerWaker>>,
    next: u64,
}

impl<T> Default for Later<T> {
    fn default() -> Self {
        Self(LaterLock::new(Held {
            complete: false,
            value: None,
            waiting: BTreeMap::new(),
            next: 0,
        }))
    }
}

impl<T> Later<T> {
    fn complete(&self, value: Option<T>) -> Ready {
        let mut held = self.0.lock();
        held.complete = true;
        held.value = value;
        Ready(mem::take(&mut held.waiting))
    }

    async fn ready(&self) -> io::Result<()> {
        let mut wait = Waiting {
            later: self,
            id: None,
        };
        std::future::poll_fn(|cx| wait.poll(cx)).await
    }
}

struct Waiting<'a, T> {
    later: &'a Later<T>,
    id: Option<WaiterId>,
}

impl<T> Waiting<'_, T> {
    fn poll(&mut self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let mut waker = Some(CallerWaker::new(cx.waker()));
        let mut held = self.later.0.lock();
        let result = if held.complete {
            Poll::Ready(Ok(()))
        } else if self.id.is_none() && held.waiting.len() >= WAITERS {
            Poll::Ready(Err(full()))
        } else {
            let id = *self.id.get_or_insert_with(|| {
                held.next += 1;
                WaiterId(held.next)
            });
            waker = held.waiting.insert(id, waker.take()).flatten();
            Poll::Pending
        };
        drop(held);
        // That of the last poll, or this one if it is not needed.
        discard(waker);
        result
    }
}

impl<T> Drop for Waiting<'_, T> {
    fn drop(&mut self) {
        let Some(id) = self.id else { return };
        let mut held = self.later.0.lock();
        let left = held.waiting.remove(&id);
        drop(held);
        discard(left);
    }
}

/// A release wakes all registered callers in order. The next poll that
/// finds a free place takes it. A newcomer can overtake a waiting caller.
pub struct Places(PlacesLock<Queue>, pub(crate) usize);
pub(crate) struct Group(GroupLock<Queue>);

struct Queue {
    free: usize,
    limit: usize,
    next: u64,
    // A wake drains the map in one pass, even when every task immediately
    // returns its place. It does not remove anyone from the queue.
    registered: usize,
    waiting: BTreeMap<RegistrationId, CallerWaker>,
}

impl Queue {
    fn new(free: usize, limit: usize) -> Self {
        Self {
            free,
            limit,
            next: 0,
            registered: 0,
            waiting: BTreeMap::new(),
        }
    }

    fn join(&mut self) -> io::Result<RegistrationId> {
        if self.registered >= self.limit {
            return Err(full());
        }
        self.registered += 1;
        self.next += 1;
        Ok(RegistrationId(self.next))
    }

    fn leave(&mut self, id: RegistrationId) -> Option<CallerWaker> {
        self.registered -= 1;
        self.waiting.remove(&id)
    }

    fn release(&mut self) -> BTreeMap<RegistrationId, CallerWaker> {
        self.free += 1;
        mem::take(&mut self.waiting)
    }
}

/// The right to run, held by the worker until it returns.
pub struct Place(Arc<Places>, Option<Arc<Group>>);

impl Places {
    pub(crate) fn new(count: usize) -> Arc<Self> {
        Self::bounded(count, WAITERS)
    }

    pub fn bounded(count: usize, limit: usize) -> Arc<Self> {
        Arc::new(Self(PlacesLock::new(Queue::new(count, limit)), count))
    }

    #[cfg(test)]
    pub(crate) fn try_take(self: &Arc<Self>) -> Option<Place> {
        let mut queue = self.0.lock();
        queue.free = queue.free.checked_sub(1)?;
        Some(Place(Arc::clone(self), None))
    }

    #[cfg(test)]
    pub(crate) async fn take(self: &Arc<Self>) -> io::Result<Place> {
        self.take_reporting(|| {}).await
    }

    pub async fn take_reporting(self: &Arc<Self>, queued: impl FnOnce()) -> io::Result<Place> {
        struct Registration<'a>(&'a Places, RegistrationId);
        impl Drop for Registration<'_> {
            fn drop(&mut self) {
                let old = self.0.0.lock().leave(self.1);
                drop(old);
            }
        }
        let registration = {
            let mut queue = self.0.lock();
            if queue.free != 0 {
                queue.free -= 1;
                return Ok(Place(Arc::clone(self), None));
            }
            Registration(self, queue.join()?)
        };
        queued();
        std::future::poll_fn(|cx| {
            // Retire the last task before taking capacity. Even its destructor
            // may need a place. Recheck after the callback and any foreign clone.
            let old = self.0.lock().waiting.remove(&registration.1);
            drop(old);
            loop {
                let mut queue = self.0.lock();
                if queue.free != 0 {
                    queue.free -= 1;
                    return Poll::Ready(Ok(Place(Arc::clone(self), None)));
                }
                drop(queue);
                let wake = CallerWaker::new(cx.waker());
                let mut queue = self.0.lock();
                if queue.free == 0 {
                    queue.waiting.insert(registration.1, wake);
                    return Poll::Pending;
                }
                drop(queue);
                drop(wake);
            }
        })
        .await
    }
}

impl Group {
    pub(crate) fn bounded(count: usize, limit: usize) -> Arc<Self> {
        Arc::new(Self(GroupLock::new(Queue::new(count, limit))))
    }
}

/// One registration per load. The group and process limits are checked
/// together. Only the queue that currently prevents the start counts it.
pub(crate) struct Admission {
    places: Arc<Places>,
    group: Option<Arc<Group>>,
    waiting: Option<Pool>,
}

#[derive(Clone, Copy)]
enum Pool {
    Group(RegistrationId),
    Process(RegistrationId),
}

impl Admission {
    pub(crate) fn new(places: Arc<Places>, group: Option<Arc<Group>>) -> Self {
        Self {
            places,
            group,
            waiting: None,
        }
    }

    pub(crate) fn queued(&self) -> bool {
        self.waiting.is_some()
    }

    // The caller supplies the internal wake of the shared load and disposes
    // of it (or its predecessor) once the start lock too is released.
    pub(crate) fn poll(&mut self, wake: &mut Option<CallerWaker>) -> Poll<io::Result<Place>> {
        let mut group = self.group.as_ref().map(|g| g.0.lock());
        let mut process = self.places.0.lock();
        // A load can find its group full again after waiting in the
        // process queue. If the new queue is full too, refuse the load
        // here. Staying in the old queue could miss the next release.
        let target = match group.as_mut() {
            Some(local) if local.free == 0 => match self.waiting {
                Some(Pool::Group(id)) => Pool::Group(id),
                _ => Pool::Group(local.join()?),
            },
            _ if process.free == 0 => match self.waiting {
                Some(Pool::Process(id)) => Pool::Process(id),
                _ => Pool::Process(process.join()?),
            },
            _ => {
                process.free -= 1;
                if let Some(local) = group.as_mut() {
                    local.free -= 1;
                }
                return Poll::Ready(Ok(Place(Arc::clone(&self.places), self.group.clone())));
            }
        };
        // Leave the old queue only after successful admission to the new
        // one. A spurious poll can find a group full again before the
        // process has woken us, so even a move can retire a waker.
        let old = match (self.waiting.replace(target), target) {
            (Some(Pool::Group(id)), Pool::Process(_)) => group.as_mut().unwrap().leave(id),
            (Some(Pool::Process(id)), Pool::Group(_)) => process.leave(id),
            _ => None,
        };
        let (queue, id) = match target {
            Pool::Group(id) => (&mut **group.as_mut().unwrap(), id),
            Pool::Process(id) => (&mut *process, id),
        };
        *wake = queue.waiting.insert(id, wake.take().unwrap()).or(old);
        Poll::Pending
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let old = match self.waiting {
            Some(Pool::Group(id)) => self.group.as_ref().unwrap().0.lock().leave(id),
            Some(Pool::Process(id)) => self.places.0.lock().leave(id),
            None => None,
        };
        drop(old);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut group = self.1.as_ref().map(|g| g.0.lock());
        let process = self.0.0.lock().release();
        let local = group.as_mut().map(|g| g.release());
        drop(group);
        handoff(
            local
                .into_iter()
                .flat_map(BTreeMap::into_values)
                .chain(process.into_values()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::{
        pin::Pin,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
            mpsc,
        },
        task::Wake,
    };
    use straumr_test_support::{eventually, patience, watched};

    #[test]
    fn lost_sender_and_panicking_settler_finish_the_wait() {
        let (sender, receiver) = channel::<()>();
        drop(sender);
        assert_eq!(
            block_on(receiver.take()).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let places = Places::new(1);
        let place = places.try_take().unwrap();
        let result = catch_unwind(AssertUnwindSafe(|| {
            block_on(run(place, || (), |_| panic!("settlement")))
        }));
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"settlement")
        );
        assert!(places.try_take().is_some());
    }

    #[test]
    fn a_lost_producer_wakes_a_registered_waiter() {
        let (send, receive) = channel::<()>();
        let ended = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&ended);
        inside(async move {
            assert_eq!(
                receive.take().await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            done.store(true, SeqCst);
        });
        assert!(!ended.load(SeqCst));
        drop(send);
        assert!(ended.load(SeqCst));
    }

    #[test]
    fn a_parked_waiter_leaves_the_place_free() {
        let places = Places::new(1);
        let held = places.try_take().unwrap();
        let mut first = Box::pin(places.take());
        let mut second = Box::pin(places.take());
        assert!(block_on(poll_once(&mut first)).is_none());
        assert!(block_on(poll_once(&mut second)).is_none());
        drop(held);
        let next = block_on(poll_once(&mut second)).unwrap().unwrap();
        assert!(places.try_take().is_none());
        drop(next);
        let resumed = block_on(poll_once(&mut first)).unwrap().unwrap();
        assert!(places.try_take().is_none());
        drop(resumed);
        assert!(places.try_take().is_some());
    }

    #[test]
    fn waking_does_not_forget_the_queue_bound() {
        let places = Places::bounded(1, 1);
        let held = places.try_take().unwrap();
        let mut first = Box::pin(places.take());
        assert!(block_on(poll_once(&mut first)).is_none());
        drop(held);
        let newcomer = places.try_take().unwrap();
        assert!(matches!(block_on(poll_once(places.take())), Some(Err(e)) if refused(&e)));
        drop(first);
        let mut next = Box::pin(places.take());
        assert!(block_on(poll_once(&mut next)).is_none());
        drop(newcomer);
        assert!(matches!(block_on(poll_once(next)), Some(Ok(_))));
    }

    type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

    /// An executor that polls the task inside of the wake.
    struct Inside(std::sync::Mutex<Option<Task>>);
    impl Wake for Inside {
        fn wake(self: Arc<Self>) {
            let Some(mut task) = self.0.lock().unwrap().take() else {
                return;
            };
            let waker = Arc::clone(&self).into();
            if task
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
            {
                *self.0.lock().unwrap() = Some(task);
            }
        }
    }
    fn inside(task: impl Future<Output = ()> + Send + 'static) {
        Arc::new(Inside(std::sync::Mutex::new(Some(Box::pin(task))))).wake();
    }

    /// Whatever comes of the work, the task has that and can have the place by the time that
    /// it is woken, and `settle` was called.
    #[test]
    fn a_task_that_is_polled_inside_the_wake_finds_all_of_it_done() {
        for works in [true, false] {
            let places = Places::new(1);
            let (release, hold) = mpsc::channel::<()>();
            let (tell, told) = mpsc::channel();
            let (settle, settled) = channel();
            let own = (Arc::clone(&places), settled);
            // It waits for what `settle` says, which comes first of the three.
            inside(async move {
                let (places, settled) = own;
                let place = places.try_take().unwrap();
                let work = move || {
                    hold.recv().unwrap();
                    assert!(works, "the work");
                };

                let settle = move |outcome: Option<&()>| settle.put(outcome.is_some());
                let mut done = Box::pin(run(place, work, settle));
                assert!(poll_once(&mut done).await.is_none());
                let settled = settled.take().await.unwrap();
                let done = AssertUnwindSafe(poll_once(done));
                let done = futures_lite::FutureExt::catch_unwind(done).await;
                let done = done.ok().map(|done| done.unwrap().is_ok());
                let free = places.try_take().is_some();
                tell.send((settled, done, free)).unwrap();
            });
            release.send(()).unwrap();
            let expected = (works, works.then_some(true), true);
            assert_eq!(told.recv_timeout(patience()), Ok(expected));
        }
    }

    /// One wake is not made inside of another, or this would end the process.
    #[test]
    fn a_long_row_of_tasks_that_pass_a_place_on_takes_no_stack() {
        const TASKS: usize = 100_000;
        let places = Places::new(1);
        let held = places.try_take().unwrap();
        let ran = Arc::new(AtomicUsize::new(0));
        places.0.lock().limit = TASKS;
        for _ in 0..TASKS {
            let (places, ran) = (Arc::clone(&places), Arc::clone(&ran));
            inside(async move {
                drop(places.take().await.unwrap());
                ran.fetch_add(1, SeqCst);
            });
        }
        drop(held);
        assert_eq!(ran.load(SeqCst), TASKS);
        assert!(places.try_take().is_some());
    }

    #[test]
    fn cancellation_reclaims_both_queues_with_a_stalled_worker() {
        let places = Places::new(1);
        let _held = places.try_take().unwrap();
        let (_sender, load) = shared::<()>();
        block_on(async {
            let mut joins = Vec::new();
            let mut waits = Vec::new();
            for _ in 0..WAITERS {
                let mut join = Box::pin(load.wait());
                let mut wait = Box::pin(places.take());
                assert!(poll_once(&mut join).await.is_none());
                assert!(poll_once(&mut wait).await.is_none());
                joins.push(join);
                waits.push(wait);
            }
            assert_eq!(
                load.wait().await.unwrap_err().kind(),
                io::ErrorKind::QuotaExceeded
            );
            assert!(matches!(places.take().await,Err(e) if e.kind()==io::ErrorKind::QuotaExceeded));
        });
        assert!(places.0.lock().waiting.is_empty());
        assert_eq!(places.0.lock().registered, 0);
        assert!(load.0.0.lock().waiting.is_empty());
    }

    #[test]
    fn queue_observation_runs_only_after_registration() {
        let places = Places::new(1);
        let held =
            futures_lite::future::block_on(places.take_reporting(|| panic!("free place"))).unwrap();
        let next = futures_lite::future::block_on(places.take_reporting(|| {
            assert_eq!(places.0.lock().registered, 1);
            drop(held);
            assert!(places.try_take().is_some());
        }))
        .unwrap();
        drop(next);
        assert!(places.try_take().is_some());
    }

    #[test]
    fn queued_tasks_are_woken_before_the_worker_caller() {
        let places = Places::new(1);
        let (release, hold) = mpsc::channel::<()>();
        let (tell, told) = mpsc::channel();
        let (own, first) = (Arc::clone(&places), tell.clone());
        inside(async move {
            let place = own.take().await.unwrap();
            run(place, move || hold.recv().unwrap(), |_| ())
                .await
                .unwrap();
            // Somebody was first, and is done before this has it.
            let place = own.take().await.unwrap();
            first.send("again").unwrap();
            drop(place);
        });
        let own = Arc::clone(&places);
        inside(async move {
            let place = own.take().await.unwrap();
            tell.send("next").unwrap();
            drop(place);
        });
        release.send(()).unwrap();
        assert_eq!(told.recv_timeout(patience()), Ok("next"));
        assert_eq!(told.recv_timeout(patience()), Ok("again"));
    }

    #[test]
    fn a_waker_that_panics_keeps_nobody_from_the_value() {
        let (sender, later) = shared::<u8>();
        let mut broken = Box::pin(later.wait());
        let (waker, seen) = straumr_test_support::hostile::waker();
        let poll = broken.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(poll.is_pending());
        let (tell, told) = mpsc::channel();
        let own = Arc::clone(&later);
        inside(async move { tell.send(*own.wait().await.unwrap().unwrap()).unwrap() });
        drop(waker);
        sender.put(Arc::new(7));
        assert_eq!(seen.counts(), (1, 1));
        assert_eq!(told.try_recv(), Ok(7));
        assert_eq!(*block_on(broken).unwrap().unwrap(), 7);
    }

    /// Only the waker of the last poll is kept, and none once nobody waits.
    #[test]
    fn a_wait_that_is_given_up_leaves_no_waker() {
        struct Unasked;
        impl Wake for Unasked {
            fn wake(self: Arc<Self>) {
                panic!("nothing to wake for")
            }
        }
        let (_sender, later) = shared::<()>();
        let mut wait = Box::pin(later.wait());
        let tasks = [(); 2].map(|()| Arc::new(Unasked));
        for task in &tasks {
            let waker = Arc::clone(task).into();
            let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
        }
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 2]);
        drop(wait);
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1]);
    }

    /// It goes to whoever waits, and otherwise nowhere: neither if it is thrown after everybody
    /// has gone, nor if it is there already and nobody has looked.
    #[test]
    fn a_panic_of_the_work_goes_to_whoever_waits() {
        watched(patience() * 2, || {
            let places = Places::new(1);
            let caught = catch_unwind(AssertUnwindSafe(|| {
                let place = places.try_take().unwrap();
                block_on(run(place, || panic!("the work"), |_| ()))
            }));
            let panic: Result<io::Result<()>, _> = caught;
            assert_eq!(panic.unwrap_err().downcast_ref(), Some(&"the work"));
            for late in [false, true] {
                let (bomb, dropped) = straumr_test_support::hostile::Payload::counted();
                let (release, hold) = mpsc::channel::<()>();
                block_on(async {
                    let place = places.take().await.unwrap();
                    let work = move || {
                        hold.recv().unwrap();
                        std::panic::panic_any(bomb)
                    };
                    let mut wait = Box::pin(run::<()>(place, work, |_| ()));
                    assert!(poll_once(&mut wait).await.is_none());
                    if late {
                        drop(wait);
                        release.send(()).unwrap();
                        // The place comes after the outcome.
                        drop(places.take().await.unwrap());
                    } else {
                        release.send(()).unwrap();
                        drop(places.take().await.unwrap());
                        drop(wait);
                    }
                });
                eventually("the payload", || dropped.count() != 0);
                assert_eq!(dropped.count(), 1);
            }
        });
    }

    /// A logger that needs what this is for must not be asked while it is waited for.
    #[test]
    fn the_work_tells_where_its_caller_does() {
        use straumr_crypto::telemetry::Event::RsaBlindingCacheBusy;
        use straumr_diagnostics::{gather, report};
        watched(patience(), || {
            let place = Places::new(1).try_take().unwrap();
            let work = || report!(RsaBlindingCacheBusy);
            let (done, events) = gather(|| block_on(run(place, work, |_| ())));
            done.unwrap();
            assert_eq!(events, [RsaBlindingCacheBusy]);
        });
    }

    /// Giving up after a wake returns just the registration.
    #[test]
    fn whoever_gives_up_leaves_the_place_to_the_next() {
        let places = Places::new(1);
        let work = async move {
            let held = places.try_take().unwrap();
            assert!(places.try_take().is_none());
            let mut waits: Vec<_> = (0..4).map(|_| Box::pin(places.take())).collect();
            for wait in &mut waits {
                assert!(poll_once(wait).await.is_none());
            }
            let last = waits.pop().unwrap();
            let given = waits.remove(1);
            drop(waits.remove(0));
            drop(held);
            assert_eq!(places.0.lock().registered, 3);
            assert!(places.try_take().is_some());
            drop(given);
            drop(waits);
            drop(last.await.unwrap());
            assert!(places.try_take().is_some());
            assert_eq!(places.0.lock().free, 1);
        };
        watched(patience(), || block_on(work));
    }

    /// Nobody waits for the work, and the place is its own until it is over.
    #[test]
    fn work_goes_on_without_its_caller() {
        watched(patience() * 2, || {
            let places = Places::new(1);
            let (release, hold) = mpsc::channel::<()>();
            let over = Arc::new(AtomicBool::new(false));
            let done = Arc::clone(&over);
            block_on(async {
                let place = places.take().await.unwrap();
                let work = move || {
                    hold.recv().unwrap();
                    done.store(true, SeqCst);
                };
                let mut wait = Box::pin(run(place, work, |_| ()));
                assert!(poll_once(&mut wait).await.is_none());
                drop(wait);
                assert!(places.try_take().is_none());
                release.send(()).unwrap();
                drop(places.take().await.unwrap());
                assert!(over.load(SeqCst));
            });
        });
    }
}
