//! What becomes of a panic that is not left to go its way.
//!
//! What a panic carries is a value of whoever panicked, and dropping it can panic again. During
//! another panic that ends the process, and behind a `catch_unwind` it is one that nobody
//! expects any more. So a payload goes on to somebody, or it is dropped here.
//!
//! What is somebody else's can do anything as it runs or is dropped, also come back for a lock.
//! Never drop such a value under a lock. Task wakers and their clone and
//! wake checks live in [`crate::wakers`]. Cloning a contained Arc only increments its count.
//!
//! Panic hooks run before containment and can print application data.
use crate::ambient::foreign;
use std::{
    mem,
    ops::{Deref, DerefMut},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
    thread,
};

#[cfg(test)]
static RETAINED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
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
        #[cfg(test)]
        RETAINED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        mem::forget(again);
    }
}

/// Drop what is somebody else's, such as a waker, a reader or the payload of a panic.
pub fn discard<T>(value: T) {
    foreign(|| contain(|| drop(value)));
}

/// Drop what is somebody else's where its panic can go on.
#[track_caller]
pub fn let_go<T>(value: T) {
    foreign(|| drop(value));
}

/// Something of somebody else's that can go anywhere, also among what others need. A panic when
/// it is dropped stays there.
pub struct Contained<T>(Option<T>);

impl<T> Contained<T> {
    pub fn new(value: T) -> Self {
        Self(Some(value))
    }

    /// Transfer responsibility for dropping the value to the caller.
    pub fn into_inner(mut self) -> T {
        self.0.take().expect("owned value")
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
        self.0.as_ref().expect("borrowed value is still owned")
    }
}

impl<T> DerefMut for Contained<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("borrowed value is still owned")
    }
}

impl<T> Drop for Contained<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take() {
            discard(value);
        }
    }
}

/// An original I/O error retained as a cause. Each error is protected separately
/// so a panic on release cannot unwind through another application's destructor.
/// Borrow the inner error directly for `Error::source` and payload inspection.
///
/// A socket may be shut down under a lock. A bare OS code or kind has no
/// payload to release. Every custom payload, even on an interruption or
/// disconnect, must be released outside locks.
pub struct IoCause(Option<std::io::Error>);

impl Drop for IoCause {
    fn drop(&mut self) {
        if let Some(error) = self.0.take()
            && error.get_ref().is_some()
        {
            discard(error);
        }
    }
}

impl From<std::io::Error> for IoCause {
    fn from(error: std::io::Error) -> Self {
        Self(Some(error))
    }
}
impl From<std::io::ErrorKind> for IoCause {
    fn from(kind: std::io::ErrorKind) -> Self {
        std::io::Error::from(kind).into()
    }
}
impl Deref for IoCause {
    type Target = std::io::Error;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("borrowed cause is still owned")
    }
}
impl std::fmt::Debug for IoCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::Shown::new(&**self).fmt(f)
    }
}
impl IoCause {
    /// Hand the original error back to an I/O caller, including responsibility
    /// for dropping its payload.
    pub fn into_io(mut self) -> std::io::Error {
        self.0.take().expect("owned cause")
    }
}

impl From<std::io::Error> for Shared<std::io::Error> {
    fn from(error: std::io::Error) -> Self {
        Self::new(Arc::new(error))
    }
}
impl Shared<std::io::Error> {
    /// Recover a sole owner's original error, keeping it protected.
    pub fn try_into_cause(self) -> Result<IoCause, Self> {
        Arc::try_unwrap(self.0.into_inner())
            .map(IoCause::from)
            .map_err(Self::new)
    }
}

/// A shared application object. Clones keep the same object and the same
/// protection against a panic on final drop, even during unwinding.
/// Release handles outside locks. Calls through a handle can still panic.
///
/// The underlying Arc is never lent out. An application retaining its own
/// references is responsible for their release.
pub struct Shared<T: ?Sized>(Contained<Arc<T>>);

/// An application error whose last owner can go away during unwinding.
/// Borrow the error itself for `source()` so callers can downcast it directly.
pub type SharedCause = Shared<dyn std::error::Error + Send + Sync>;

impl SharedCause {
    /// Accept an error, boxed cause or message. For an existing Arc use
    /// [`Shared::new`] so the concrete cause remains the value inside the Arc.
    pub fn from_error(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::new(Arc::from(error.into()))
    }
}

impl<T: ?Sized> Shared<T> {
    /// Take responsibility for this reference.
    pub fn new(value: Arc<T>) -> Self {
        Self(Contained::new(value))
    }

    /// Whether both refer to the same allocation.
    #[must_use]
    pub fn ptr_eq(one: &Self, other: &Self) -> bool {
        Arc::ptr_eq(&one.0, &other.0)
    }
}

impl<T: ?Sized> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: ?Sized> Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: ?Sized> AsRef<T> for Shared<T> {
    fn as_ref(&self) -> &T {
        self
    }
}

impl<T: ?Sized> std::fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Shared(..)")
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
    use crate::wakers::*;
    use std::task::{Context, Wake, Waker};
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
                panic_any(Payload::depth(left));
            }
        }
    }
    use straumr_test_wait::hostile::{Payload, waker};

    #[test]
    fn a_payload_that_panics_when_dropped_stays_here() {
        for left in 0..4 {
            let before = retained_payloads();
            contain(|| panic_any(Payload::depth(left)));
            if left > 0 {
                assert_ne!(before, retained_payloads());
            }
            discard(Payload::depth(left));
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
                panic_any(Payload::depth(left));
            }
        }
        let counts = Arc::new(Counts(AtomicUsize::new(0)));
        wake_all((0..3).map(|_| Waker::from(Arc::clone(&counts))));
        assert_eq!(counts.0.load(Ordering::Relaxed), 3);
    }

    /// Nobody else has it, so that the wake would drop it as it unwinds.
    #[test]
    fn a_waker_can_panic_as_it_wakes_and_as_it_is_dropped() {
        let (waker, counted) = waker();
        wake(waker);
        assert_eq!(counted.counts(), (1, 1));
    }

    #[test]
    fn a_quiet_waker_wakes_its_task_and_keeps_its_panics() {
        let (waker, counted) = waker();
        let mut quiet = QuietWaker::new();
        let first = quiet.of(&waker).clone();
        assert!(quiet.of(&waker).will_wake(&first), "it is the same task");
        first.wake_by_ref();
        first.wake();
        assert_eq!(counted.counts(), (2, 0));
        discard(waker);
        // With another task the one before goes.
        let last = quiet.of(Waker::noop()).clone();
        assert_eq!(counted.counts(), (2, 1));
        last.wake();
    }

    #[test]
    fn work_that_is_waited_for_quietly_has_such_a_waker() {
        let (waker, counted) = waker();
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
        assert_eq!(counted.counts(), (1, 1));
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
                            panic_any(Payload::depth(left));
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
        assert!(run(None, Some(0)).unwrap_err().is::<Payload>());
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
                        panic_any(Payload::depth(left));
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
                    panic_any(Payload::depth(left));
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
