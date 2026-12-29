//! What becomes of a panic that is not left to go its way.
//!
//! What a panic carries is a value of whoever panicked, and dropping it can panic again. During
//! another panic that ends the process, and behind a `catch_unwind` it is one that nobody
//! expects any more. So a payload goes on to somebody, or it is dropped here.
//!
//! What is somebody else's can do anything as it runs or is dropped, also come back for a lock.
//! So nothing is to be cloned, woken or dropped here with a lock held. [`CallerWaker::new`],
//! [`wake`], [`wake_all`], [`discard`], [`QuietWaker`] and the drop of a [`Contained`] ask
//! [`nothing_locked`], and [`waker_of`] and [`let_go`] for what keeps its panics. To put something into one of these types, or to clone an `Arc` in one, runs
//! no code of others.
//!
//! Panic hooks run before containment and can print application data.
use crate::nothing_locked;
use std::{
    mem,
    ops::{Deref, DerefMut},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::pin,
    sync::Arc,
    task::{Context, Wake, Waker},
    thread,
};

static RETAINED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Count of panic payloads deliberately retained after a destructor panicked.
/// Dropping the next payload could repeat that indefinitely. Wraps at usize::MAX.
#[must_use]
pub fn retained_payloads() -> usize {
    RETAINED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Run what may panic where nobody waits for the panic, as in a destructor.
pub fn contain(work: impl FnOnce()) {
    if let Err(panic) = catch_unwind(AssertUnwindSafe(work))
        && let Err(again) = catch_unwind(AssertUnwindSafe(|| drop(panic)))
    {
        RETAINED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        mem::forget(again);
    }
}

/// Drop what is somebody else's, such as a waker, a reader or the payload of a panic.
pub fn discard<T>(value: T) {
    nothing_locked();
    contain(|| drop(value));
}

/// The waker of whoever polls, to keep. A panic of the clone goes on.
#[track_caller]
pub fn waker_of(cx: &Context<'_>) -> Waker {
    nothing_locked();
    cx.waker().clone()
}

/// Drop what is somebody else's where its panic can go on.
#[track_caller]
pub fn let_go<T>(value: T) {
    nothing_locked();
    drop(value);
}

/// The waker of a task of somebody else's, to be kept until there is something to wake it for.
/// All that can be done with one is the code of others, as cloning it is and dropping it.
pub struct CallerWaker(Contained<Waker>);

impl CallerWaker {
    pub fn new(waker: &Waker) -> Self {
        nothing_locked();
        waker.clone().into()
    }

    /// This one compares two pointers, and can be asked with a lock held.
    pub fn will_wake(&self, waker: &Waker) -> bool {
        self.0.will_wake(waker)
    }

    /// Its panic is not for whoever happens to wake it.
    ///
    /// `Waker::wake` would drop what it wakes while it unwinds, and if that panics too the process
    /// ends. So the waker outlives the call, and its drop stays here by itself.
    pub fn wake(self) {
        nothing_locked();
        contain(|| self.0.wake_by_ref());
    }
}

impl From<Waker> for CallerWaker {
    fn from(waker: Waker) -> Self {
        Self(Contained::new(waker))
    }
}

/// As [`CallerWaker::wake`].
pub fn wake(waker: impl Into<CallerWaker>) {
    nothing_locked();
    waker.into().wake();
}

/// Wake all of them, as [`wake`] does.
pub fn wake_all(wakers: impl IntoIterator<Item: Into<CallerWaker>>) {
    nothing_locked();
    for waker in wakers {
        wake(waker);
    }
}

/// The waker of a task for those who would not outlive its panic: code of others that calls it,
/// or drops it, in the middle of something. There it is woken as [`wake`] does.
///
/// It keeps the one of the last task, so that a poll of the same task has the same waker.
#[derive(Default)]
pub struct QuietWaker(Option<(Arc<Quiet>, Waker)>);

struct Quiet(Contained<Waker>);

impl Wake for Quiet {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        nothing_locked();
        contain(|| self.0.wake_by_ref());
    }
}

impl QuietWaker {
    pub const fn new() -> Self {
        Self(None)
    }

    pub fn of(&mut self, waker: &Waker) -> &Waker {
        nothing_locked();
        let last = self.0.take();
        let kept = last.filter(|(of, _)| of.0.will_wake(waker));
        let (_, quiet) = self.0.insert(kept.unwrap_or_else(|| {
            let of = Arc::new(Quiet(Contained::new(waker.clone())));
            let quiet = Arc::clone(&of).into();
            (of, quiet)
        }));
        quiet
    }
}

/// Wait for `work`, which gets a [`QuietWaker`].
pub async fn quietly<F: Future>(work: F) -> F::Output {
    let mut work = pin!(work);
    let mut waker = QuietWaker::new();
    std::future::poll_fn(|cx| {
        let mut cx = Context::from_waker(waker.of(cx.waker()));
        work.as_mut().poll(&mut cx)
    })
    .await
}

/// Something of somebody else's that can go anywhere, also among what others need. A panic when
/// it is dropped stays there.
pub struct Contained<T>(Option<T>);

impl<T> Contained<T> {
    pub fn new(value: T) -> Self {
        Self(Some(value))
    }
}

impl<T: ?Sized> Clone for Contained<Arc<T>> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Deref for Contained<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("taken only by the drop")
    }
}

impl<T> DerefMut for Contained<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("taken only by the drop")
    }
}

impl<T> Drop for Contained<T> {
    fn drop(&mut self) {
        discard(self.0.take());
    }
}

/// Run both, also if the first panics. That panic goes on in the end, and one of the second goes
/// on only if the first had none.
///
/// It goes on also while the thread unwinds from another one, so do not call this from a
/// destructor. [`to_each`] is for those.
pub fn run_both(first: impl FnOnce(), second: impl FnOnce()) {
    match catch_unwind(AssertUnwindSafe(first)) {
        Ok(()) => second(),
        Err(panic) => {
            contain(second);
            resume_unwind(panic);
        }
    }
}

/// Call `act` with all of them, one by one, also if it panics for some. The first of those
/// panics goes on in the end, unless the thread unwinds from another one already: two at a time
/// would end the process. A panic from the iterator ends iteration. It and a panic from
/// dropping `act` follow the same rule as one from a call.
pub fn to_each<T>(all: impl IntoIterator<Item = T>, mut act: impl FnMut(T)) {
    let mut first = None;
    let mut record = |result: thread::Result<()>| {
        if let Err(panic) = result {
            if first.is_none() {
                first = Some(panic);
            } else {
                discard(panic);
            }
        }
    };
    // Both the iterator and the callback can own values that panic on drop. Finish
    // each separately before resuming anything, with the first payload out of reach.
    let iteration = catch_unwind(AssertUnwindSafe(|| {
        for one in all {
            record(catch_unwind(AssertUnwindSafe(|| act(one))));
        }
    }));
    record(iteration);
    record(catch_unwind(AssertUnwindSafe(|| drop(act))));
    if let Some(panic) = first {
        if thread::panicking() {
            discard(panic);
        } else {
            resume_unwind(panic);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        panic::panic_any,
        sync::atomic::{AtomicUsize, Ordering},
        task::Poll,
    };

    /// It panics when it is dropped, and with another one of its kind until `left` is used up.
    struct Again<'a> {
        dropped: &'a Cell<usize>,
        left: usize,
    }
    impl Drop for Again<'_> {
        fn drop(&mut self) {
            self.dropped.set(self.dropped.get() + 1);
            if let Some(left) = self.left.checked_sub(1) {
                panic_any(Bomb(left));
            }
        }
    }
    /// The same as the payload of a panic, which has to be `'static`.
    struct Bomb(usize);
    impl Drop for Bomb {
        fn drop(&mut self) {
            if let Some(left) = self.0.checked_sub(1) {
                panic_any(Bomb(left));
            }
        }
    }

    #[test]
    fn a_payload_that_panics_when_dropped_stays_here() {
        for left in 0..4 {
            let before = retained_payloads();
            contain(|| panic_any(Bomb(left)));
            if left > 0 {
                assert_ne!(before, retained_payloads());
            }
            discard(Bomb(left));
            let dropped = Cell::new(0);
            discard(Again {
                dropped: &dropped,
                left,
            });
            assert_eq!(dropped.get(), 1);
        }
    }

    #[test]
    fn what_is_contained_is_there_until_its_drop_which_stays_here() {
        let dropped = Cell::new(0);
        for left in 0..4 {
            let mut held = Contained::new(Again {
                dropped: &dropped,
                left: 0,
            });
            held.left = left;
            assert_eq!(held.left, left);
            drop(held);
        }
        assert_eq!(dropped.get(), 4);
        let shared = Contained::new(Arc::new(()));
        assert_eq!(Arc::strong_count(&shared.clone()), 2);
        assert_eq!(Arc::strong_count(&shared), 1);
    }

    #[test]
    fn a_waker_that_panics_keeps_nobody_asleep() {
        struct Counts(AtomicUsize);
        impl Wake for Counts {
            fn wake(self: Arc<Self>) {
                let left = self.0.fetch_add(1, Ordering::Relaxed);
                panic_any(Bomb(left));
            }
        }
        let counts = Arc::new(Counts(AtomicUsize::new(0)));
        wake_all((0..3).map(|_| Waker::from(Arc::clone(&counts))));
        assert_eq!(counts.0.load(Ordering::Relaxed), 3);
    }

    /// It counts, and panics when it is woken and when it is dropped.
    struct Worst {
        woken: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
    }
    impl Wake for Worst {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::Relaxed);
            panic_any(Bomb(2));
        }
    }
    impl Drop for Worst {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            panic_any(Bomb(2));
        }
    }
    fn worst() -> (Waker, impl Fn() -> (usize, usize)) {
        let [woken, dropped] = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
        let counts = [&woken, &dropped].map(Arc::clone);
        let waker = Arc::new(Worst { woken, dropped }).into();
        let counted = move || {
            let [woken, dropped] = counts.each_ref().map(|n| n.load(Ordering::Relaxed));
            (woken, dropped)
        };
        (waker, counted)
    }

    /// Nobody else has it, so that the wake would drop it as it unwinds.
    #[test]
    fn a_waker_can_panic_as_it_wakes_and_as_it_is_dropped() {
        let (waker, counted) = worst();
        wake(waker);
        assert_eq!(counted(), (1, 1));
    }

    #[test]
    fn a_quiet_waker_wakes_its_task_and_keeps_its_panics() {
        let (waker, counted) = worst();
        let mut quiet = QuietWaker::new();
        let first = quiet.of(&waker).clone();
        assert!(quiet.of(&waker).will_wake(&first), "it is the same task");
        first.wake_by_ref();
        first.wake();
        assert_eq!(counted(), (2, 0));
        discard(waker);
        // With another task the one before goes.
        let last = quiet.of(Waker::noop()).clone();
        assert_eq!(counted(), (2, 1));
        last.wake();
    }

    #[test]
    fn work_that_is_waited_for_quietly_has_such_a_waker() {
        let (waker, counted) = worst();
        let kept = Cell::new(None);
        let mut work = Box::pin(quietly(std::future::poll_fn(|cx| {
            kept.set(Some(cx.waker().clone()));
            Poll::<()>::Pending
        })));
        let polled = work.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        drop(work);
        discard(waker);
        kept.take().unwrap().wake();
        assert_eq!(counted(), (1, 1));
    }

    #[test]
    fn of_two_both_run_and_the_first_panic_goes_on() {
        let ran = Cell::new(0);
        let run = |first: Option<&'static str>, second: Option<usize>| {
            ran.set(0);
            catch_unwind(AssertUnwindSafe(|| {
                run_both(
                    || {
                        ran.set(ran.get() + 1);
                        if let Some(first) = first {
                            panic_any(first);
                        }
                    },
                    || {
                        ran.set(ran.get() + 2);
                        if let Some(left) = second {
                            panic_any(Bomb(left));
                        }
                    },
                );
            }))
        };
        assert!(run(None, None).is_ok());
        assert_eq!(ran.get(), 3);
        for second in [None, Some(0), Some(3)] {
            let panic = run(Some("first"), second).unwrap_err();
            assert_eq!(panic.downcast_ref(), Some(&"first"));
            assert_eq!(ran.get(), 3);
        }
        assert!(run(None, Some(0)).unwrap_err().is::<Bomb>());
        assert_eq!(ran.get(), 3);
    }

    #[test]
    fn every_one_has_its_turn_and_the_first_panic_goes_on() {
        let seen = Cell::new(0);
        let all = |panics: [Option<usize>; 4]| {
            seen.set(0);
            catch_unwind(AssertUnwindSafe(|| {
                to_each(panics.into_iter().enumerate(), |(at, panics)| {
                    seen.set(seen.get() + 1);
                    if let Some(left) = panics {
                        assert_ne!(left, 0, "number {at}");
                        panic_any(Bomb(left));
                    }
                });
            }))
        };
        assert!(all([None; 4]).is_ok());
        assert_eq!(seen.get(), 4);
        let panic = all([None, Some(0), Some(2), Some(0)]).unwrap_err();
        assert!(panic.downcast_ref::<String>().unwrap().contains("number 1"));
        assert_eq!(seen.get(), 4);
    }

    #[test]
    fn cleanup_of_the_iterator_and_callback_keeps_the_first_panic() {
        for left in [0, 1] {
            let dropped = Cell::new(0);
            let capture = |left| Again {
                dropped: &dropped,
                left,
            };
            let iterator = capture(1);
            let callback = capture(left);
            let all = [()].into_iter().inspect(move |_| {
                let _keep = &iterator;
            });
            let panic = catch_unwind(AssertUnwindSafe(|| {
                to_each(all, move |()| {
                    let _keep = &callback;
                    panic_any("first");
                });
            }));
            assert_eq!(panic.unwrap_err().downcast_ref(), Some(&"first"));
            assert_eq!(dropped.get(), 2);
        }
    }

    #[test]
    fn none_goes_on_while_the_thread_unwinds() {
        struct Holds<'a>(&'a Cell<usize>);
        impl Drop for Holds<'_> {
            fn drop(&mut self) {
                to_each(0..3, |left| {
                    self.0.set(self.0.get() + 1);
                    panic_any(Bomb(left));
                });
            }
        }
        let seen = Cell::new(0);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _holds = Holds(&seen);
            panic_any("outer");
        }));
        assert_eq!(panic.unwrap_err().downcast_ref(), Some(&"outer"));
        assert_eq!(seen.get(), 3);
        assert!(catch_unwind(AssertUnwindSafe(|| drop(Holds(&seen)))).is_err());
        assert_eq!(seen.get(), 6);
    }
}
