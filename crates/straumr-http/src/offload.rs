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
//! at: the result, and the place, which is free or already the next caller's.
use crate::locks::{LaterLock, PlacesLock};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io, mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, Weak},
    task::{Context, Poll},
    thread,
};
use straumr_base::panics::{CallerWaker, Contained, discard, wake_all};
use straumr_diagnostics::{Event, NamedThread, gather, pass_on};

/// Runs `work` on a thread of its own, and a panic of it goes on here. An error is that of the
/// thread, which did not start.
///
/// Once the thread has started the work runs to its end, also if this is dropped. It has the
/// place until then. `settle` is told what came of it, or nothing after a panic, before
/// anybody is woken, and must not panic. It is dropped unused if there is no thread.
///
/// A logger can need what this is for, such as the roots of a policy, and nobody but this thread
/// can give it to it. So events of the work, or that there is no thread, are told once all of that is done, unless
/// whoever asked gathers them.
pub(crate) async fn run<T: Send + 'static>(
    place: Place,
    work: impl FnOnce() -> T + Send + 'static,
    settle: impl FnOnce(Option<&T>) + Send + 'static,
) -> io::Result<T> {
    let done = Arc::new(Later::default());
    let promise = Arc::clone(&done);
    let body = move || {
        // panic: goes to whoever waits. If nobody does, `Contained` drops it.
        let (outcome, events) = gather(|| catch_unwind(AssertUnwindSafe(work)));
        // Whoever gathers has them by the time that it has the outcome.
        let events = pass_on(events);
        let all = Together::begin();
        settle(outcome.as_ref().ok());
        promise.put(Contained::new(Some(outcome)));
        drop(place);
        drop(all);
        tell(events);
    };
    // Somebody waits for it, so its events go where that one's go.
    let body = straumr_diagnostics::carry(body);
    // Without a thread the place and what `settle` has are given back here.
    let all = Together::begin();
    let (started, refusal) = gather(|| NamedThread::new("offload").spawn(body));
    drop(all);
    tell(refusal);
    started?;
    let outcome: thread::Result<T> = done
        .wait(|outcome: &mut Contained<Option<_>>| outcome.take().expect("taken only here"))
        .await;
    // panic: goes on in the task that asked.
    Ok(outcome.unwrap_or_else(|panic| resume_unwind(panic)))
}

fn tell(events: Vec<Event>) {
    for event in events {
        straumr_diagnostics::report!(event);
    }
}

thread_local! {
    /// Who is to be woken by this thread, while a [`Together`] is there.
    static WAKES: RefCell<Option<VecDeque<CallerWaker>>> = const { RefCell::new(None) };
}

/// While the first one on a thread lasts, wakes are put off. It then wakes them one after the
/// other, those too that come of a wake. If each were called inside of the last one, a
/// row of tasks that only pass a place on would go as deep as it is long.
struct Together {
    first: bool,
}

impl Together {
    fn begin() -> Self {
        let first = WAKES.try_with(|wakes| {
            let mut wakes = wakes.borrow_mut();
            let first = wakes.is_none();
            wakes.get_or_insert_default();
            first
        });
        Self {
            first: first.unwrap_or(false),
        }
    }
}

impl Drop for Together {
    fn drop(&mut self) {
        if !self.first {
            return;
        }
        let next = || WAKES.with_borrow_mut(|wakes| wakes.as_mut()?.pop_front());
        while let Some(waker) = next() {
            wake_all([waker]);
        }
        WAKES.set(None);
    }
}

fn wake(wakers: Vec<CallerWaker>) {
    let _all = Together::begin();
    let mut left = Some(wakers);
    let _gone = WAKES.try_with(|wakes| {
        if let Some(wakes) = &mut *wakes.borrow_mut() {
            wakes.extend(left.take().into_iter().flatten());
        }
    });
    // Only on a thread that is ending, and has no list any more.
    wake_all(left.into_iter().flatten());
}

/// A value that is not there yet, for any number of tasks.
pub(crate) struct Later<T>(LaterLock<Held<T>>);

struct Held<T> {
    value: Option<T>,
    /// One for each wait that was polled and is not over, with that of its last poll.
    waiting: Vec<(u64, CallerWaker)>,
    next: u64,
}

impl<T> Default for Later<T> {
    fn default() -> Self {
        Self(LaterLock::new(Held {
            value: None,
            waiting: Vec::new(),
            next: 0,
        }))
    }
}

impl<T> Later<T> {
    /// To be called once.
    pub(crate) fn put(&self, value: T) {
        let mut held = self.0.lock();
        debug_assert!(held.value.is_none());
        held.value = Some(value);
        let waiting = mem::take(&mut held.waiting);
        drop(held);
        wake(waiting.into_iter().map(|(_, waker)| waker).collect());
    }

    /// `look` runs under the lock, here and in [`wait`](Self::wait), so it only takes or clones
    /// what is there.
    pub(crate) fn peek<R>(&self, look: impl FnOnce(&T) -> R) -> Option<R> {
        self.0.lock().value.as_ref().map(look)
    }

    pub(crate) async fn wait<R>(&self, mut look: impl FnMut(&mut T) -> R) -> R {
        let mut wait = Waiting {
            later: self,
            id: None,
        };
        std::future::poll_fn(|cx| wait.poll(cx, &mut look)).await
    }
}

struct Waiting<'a, T> {
    later: &'a Later<T>,
    id: Option<u64>,
}

impl<T> Waiting<'_, T> {
    fn poll<R>(&mut self, cx: &Context<'_>, look: &mut impl FnMut(&mut T) -> R) -> Poll<R> {
        let mut waker = Some(CallerWaker::new(cx.waker()));
        let mut held = self.later.0.lock();
        let found = held.value.as_mut().map(look);
        if found.is_none() {
            let id = *self.id.get_or_insert(held.next);
            if let Some((_, last)) = held.waiting.iter_mut().find(|(of, _)| *of == id) {
                waker = waker.map(|waker| mem::replace(last, waker));
            } else {
                held.next += 1;
                held.waiting.extend(waker.take().map(|waker| (id, waker)));
            }
        }
        drop(held);
        // That of the last poll, or this one if it is not needed.
        discard(waker);
        found.map_or(Poll::Pending, Poll::Ready)
    }
}

impl<T> Drop for Waiting<'_, T> {
    fn drop(&mut self) {
        let Some(id) = self.id else { return };
        let mut held = self.later.0.lock();
        let at = held.waiting.iter().position(|(of, _)| *of == id);
        let left = at.map(|at| held.waiting.swap_remove(at));
        drop(held);
        discard(left);
    }
}

/// How many pieces of work can run at a time. Whoever finds no place free gets one in the order
/// of asking.
pub(crate) struct Places(PlacesLock<Queue>, pub(crate) usize);

struct Queue {
    free: usize,
    /// Those that gave up can still be here, and get nothing.
    waiting: VecDeque<Weak<Later<Option<Place>>>>,
}

/// The right to run. Dropped, it is the next one's.
pub(crate) struct Place(Option<Arc<Places>>);

impl Places {
    pub(crate) fn new(count: usize) -> Arc<Self> {
        Arc::new(Self(
            PlacesLock::new(Queue {
                free: count,
                waiting: VecDeque::new(),
            }),
            count,
        ))
    }

    /// A place, if one is free.
    pub(crate) fn try_take(self: &Arc<Self>) -> Option<Place> {
        let mut queue = self.0.lock();
        queue.free = queue.free.checked_sub(1)?;
        Some(Place(Some(Arc::clone(self))))
    }

    pub(crate) async fn take(self: &Arc<Self>) -> Place {
        let mine = {
            let mut queue = self.0.lock();
            if let Some(free) = queue.free.checked_sub(1) {
                queue.free = free;
                return Place(Some(Arc::clone(self)));
            }
            queue.waiting.retain(|waiting| waiting.strong_count() > 0);
            let mine = Arc::new(Later::default());
            queue.waiting.push_back(Arc::downgrade(&mine));
            mine
        };
        mine.wait(|place| place.take().expect("taken only here"))
            .await
    }

    /// Who gets a place that is given back. If nobody waits it is free.
    fn next(&self) -> Option<Arc<Later<Option<Place>>>> {
        let mut queue = self.0.lock();
        while let Some(next) = queue.waiting.pop_front() {
            if let Some(next) = next.upgrade() {
                return Some(next);
            }
        }
        queue.free += 1;
        None
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        while let Some(places) = self.0.take() {
            let Some(next) = places.next() else { return };
            next.put(Some(Self(Some(places))));
            // If that one has given up meanwhile, the place is here again.
            let back = Arc::into_inner(next).and_then(|later| later.0.into_inner().value);
            self.0 = back.flatten().and_then(|mut place| place.0.take());
        }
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
    use straumr_base::Lock;
    use straumr_test_support::{eventually, patience, watched};

    type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

    /// An executor that polls the task inside of the wake.
    struct Inside(Lock<Option<Task>>);
    impl Wake for Inside {
        fn wake(self: Arc<Self>) {
            let Some(mut task) = self.0.lock().take() else {
                return;
            };
            let waker = Arc::clone(&self).into();
            if task
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
            {
                *self.0.lock() = Some(task);
            }
        }
    }
    fn inside(task: impl Future<Output = ()> + Send + 'static) {
        Arc::new(Inside(Lock::new(Some(Box::pin(task))))).wake();
    }

    /// Whatever comes of the work, the task has that and can have the place by the time that
    /// it is woken, and `settle` was called.
    #[test]
    fn a_task_that_is_polled_inside_the_wake_finds_all_of_it_done() {
        for works in [true, false] {
            let places = Places::new(1);
            let (release, hold) = mpsc::channel::<()>();
            let (tell, told) = mpsc::channel();
            let settled = Arc::new(Later::default());
            let own = (Arc::clone(&places), Arc::clone(&settled));
            // It waits for what `settle` says, which comes first of the three.
            inside(async move {
                let (places, settled) = own;
                let place = places.try_take().unwrap();
                let work = move || {
                    hold.recv().unwrap();
                    assert!(works, "the work");
                };
                let settle = Arc::clone(&settled);
                let settle = move |outcome: Option<&()>| settle.put(outcome.is_some());
                let mut done = Box::pin(run(place, work, settle));
                assert!(poll_once(&mut done).await.is_none());
                let settled = settled.wait(|settled| *settled).await;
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
        for _ in 0..TASKS {
            let (places, ran) = (Arc::clone(&places), Arc::clone(&ran));
            // Asked for here, so that the row is not looked through for each of them.
            let next = Arc::new(Later::default());
            places.0.lock().waiting.push_back(Arc::downgrade(&next));
            inside(async move {
                drop(next.wait(|place: &mut Option<Place>| place.take()).await);
                ran.fetch_add(1, SeqCst);
            });
        }
        drop(held);
        assert_eq!(ran.load(SeqCst), TASKS);
        assert!(places.try_take().is_some());
    }

    #[test]
    fn a_place_goes_to_whoever_asked_first() {
        let places = Places::new(1);
        let (release, hold) = mpsc::channel::<()>();
        let (tell, told) = mpsc::channel();
        let (own, first) = (Arc::clone(&places), tell.clone());
        inside(async move {
            let place = own.take().await;
            run(place, move || hold.recv().unwrap(), |_| ())
                .await
                .unwrap();
            // Somebody was first, and is done before this has it.
            let place = own.take().await;
            first.send("again").unwrap();
            drop(place);
        });
        let own = Arc::clone(&places);
        inside(async move {
            let place = own.take().await;
            tell.send("next").unwrap();
            drop(place);
        });
        release.send(()).unwrap();
        assert_eq!(told.recv_timeout(patience()), Ok("next"));
        assert_eq!(told.recv_timeout(patience()), Ok("again"));
    }

    #[test]
    fn a_waker_that_panics_keeps_nobody_from_the_value() {
        struct Panics;
        impl Wake for Panics {
            fn wake(self: Arc<Self>) {
                panic!("a waker")
            }
        }
        let later = Arc::new(Later::default());
        let mut broken = Box::pin(later.wait(|n: &mut u8| *n));
        let waker = Arc::new(Panics).into();
        let poll = broken.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(poll.is_pending());
        let (tell, told) = mpsc::channel();
        let own = Arc::clone(&later);
        inside(async move { tell.send(own.wait(|n| *n).await).unwrap() });
        later.put(7);
        assert_eq!(told.try_recv(), Ok(7));
        assert_eq!(block_on(broken), 7);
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
        let later = Later::<()>::default();
        let mut wait = Box::pin(later.wait(|()| ()));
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

    /// It panics when it is dropped, and says that it was.
    struct Bomb(Arc<AtomicUsize>);
    impl Drop for Bomb {
        fn drop(&mut self) {
            self.0.fetch_add(1, SeqCst);
            if !thread::panicking() {
                panic!("dropped")
            }
        }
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
                let dropped = Arc::new(AtomicUsize::new(0));
                let bomb = Bomb(Arc::clone(&dropped));
                let (release, hold) = mpsc::channel::<()>();
                block_on(async {
                    let place = places.take().await;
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
                        drop(places.take().await);
                    } else {
                        release.send(()).unwrap();
                        drop(places.take().await);
                        drop(wait);
                    }
                });
                eventually("the payload", || dropped.load(SeqCst) != 0);
                assert_eq!(dropped.load(SeqCst), 1);
            }
        });
    }

    /// A logger that needs what this is for must not be asked while it is waited for.
    #[test]
    fn the_work_tells_where_its_caller_does() {
        use straumr_diagnostics::{Event::RsaBlindingCacheBusy, gather, report};
        watched(patience(), || {
            let place = Places::new(1).try_take().unwrap();
            let work = || report!(RsaBlindingCacheBusy);
            let (done, events) = gather(|| block_on(run(place, work, |_| ())));
            done.unwrap();
            assert_eq!(events, [RsaBlindingCacheBusy]);
        });
    }

    /// Also one that was given a place and did not come back for it.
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
            // It is the second one's by now, though nothing is free.
            assert!(places.try_take().is_none());
            drop(given);
            drop(waits);
            drop(last.await);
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
                let place = places.take().await;
                let work = move || {
                    hold.recv().unwrap();
                    done.store(true, SeqCst);
                };
                let mut wait = Box::pin(run(place, work, |_| ()));
                assert!(poll_once(&mut wait).await.is_none());
                drop(wait);
                assert!(places.try_take().is_none());
                release.send(()).unwrap();
                drop(places.take().await);
                assert!(over.load(SeqCst));
            });
        });
    }
}
