//! How the asynchronous driver waits for the [crew](super::crew) that does its blocking work,
//! without assuming any runtime.
//!
//! The crew answers a task through a [`Promise`]. A waker is the executor's
//! code and what a job leaves behind is the caller's, so neither is touched with
//! a lock held, nor where its panic would take one of the threads along.
use super::crew::Place;
use crate::locks::PromisedLock;
use crate::tls::Error;
use alloc::sync::Arc;
use core::future::poll_fn;
use core::task::Poll;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use straumr_base::{
    RankedGuard,
    panics::discard,
    wakers::{CallerWaker, wake_all},
};
use straumr_diagnostics::TlsWorkerFailure;

/// What a thread has for a task, or a panic on its way there.
type Outcome<T> = std::thread::Result<T>;

struct Slot<T>(PromisedLock<Held<T>>);
struct Held<T> {
    state: State<T>,
    /// What the work takes up until its outcome is somebody else's.
    place: Option<Place>,
}

enum State<T> {
    Waiting(Option<CallerWaker>),
    Ready(Outcome<T>),
    Lost,
    Gone,
}

impl<T> Slot<T> {
    fn lock(&self) -> RankedGuard<'_, Held<T>> {
        self.0.lock()
    }
}

/// A sender dropped before publication reports worker loss to its task.
pub(super) struct Promise<T>(Arc<Slot<T>>);

/// The task's side. Dropped, it gives up. An outcome that is there by then is its to drop.
pub(super) struct Awaited<T>(Arc<Slot<T>>);

pub(super) fn promise<T>(place: Option<Place>) -> (Promise<T>, Awaited<T>) {
    let slot = Arc::new(Slot(PromisedLock::new(Held {
        state: State::Waiting(None),
        place,
    })));
    (Promise(Arc::clone(&slot)), Awaited(slot))
}

impl<T> Promise<T> {
    /// With what comes of `work`, a panic too. Nothing is begun that nobody waits for.
    pub(super) fn fulfil(self, work: impl FnOnce() -> T) {
        if matches!(self.0.lock().state, State::Gone) {
            return self.let_go(work);
        }
        // panic: is the outcome.
        self.keep(catch_unwind(AssertUnwindSafe(work)));
    }

    /// The task may go on inside the wake, as far as to its end. It has the outcome by then,
    /// and the place is free: it may be the next to need one.
    fn keep(self, outcome: Outcome<T>) {
        let waker = {
            let mut held = self.0.lock();
            let State::Waiting(waker) = &mut held.state else {
                drop(held);
                return self.let_go(outcome);
            };
            let waker = waker.take();
            held.state = State::Ready(outcome);
            drop(held.place.take());
            waker
        };
        drop(self);
        wake_all(waker);
    }

    /// Drops what nobody waits for, and then only the place: that drop can hang as the work
    /// itself can.
    fn let_go<L>(self, left: L) {
        discard(left);
        let place = self.0.lock().place.take();
        drop(place);
    }
}

impl<T> Drop for Promise<T> {
    fn drop(&mut self) {
        let mut held = self.0.lock();
        if let State::Waiting(waker) = &mut held.state {
            let waker = waker.take();
            held.state = State::Lost;
            drop(held.place.take());
            drop(held);
            wake_all(waker);
        }
    }
}

impl<T> Awaited<T> {
    /// A panic goes on here. Worker loss has no result to resume.
    pub(super) async fn wait(self) -> Result<T, Error> {
        let outcome = poll_fn(|cx| {
            let waker = CallerWaker::new(cx.waker());
            let mut held = self.0.lock();
            if let State::Waiting(last) = &mut held.state {
                let before = last.replace(waker);
                drop(held);
                drop(before);
                return Poll::Pending;
            }
            let state = core::mem::replace(&mut held.state, State::Gone);
            drop(held);
            drop(waker);
            Poll::Ready(state)
        })
        .await;
        match outcome {
            // panic: goes on in the task.
            State::Ready(result) => Ok(result.unwrap_or_else(|panic| resume_unwind(panic))),
            State::Lost => Err(Error::Worker(TlsWorkerFailure::Lost)),
            _ => Err(Error::Worker(TlsWorkerFailure::AlreadyTaken)),
        }
    }
}

impl<T> Drop for Awaited<T> {
    fn drop(&mut self) {
        let mut held = self.0.lock();
        if let Some(place) = &mut held.place {
            place.abandon();
        }
        let left = core::mem::replace(&mut held.state, State::Gone);
        drop(held);
        discard(left);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloc::boxed::Box;
    use core::pin::{Pin, pin};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Waker};
    use std::sync::mpsc;
    use std::task::Wake;

    /// Leave for one more poll, however often it is given. The executor may be gone by then.
    struct Again(mpsc::SyncSender<()>);
    impl Wake for Again {
        fn wake(self: Arc<Self>) {
            let _given = self.0.try_send(());
        }
    }

    /// Polls only what was woken, so a wake that is lost shows.
    pub(in crate::stream) fn block_on<T>(future: impl Future<Output = T>) -> T {
        let (again, wakes) = mpsc::sync_channel(1);
        let waker = Arc::new(Again(again)).into();
        let mut cx = Context::from_waker(&waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
            wakes
                .recv_timeout(straumr_test_support::patience())
                .expect("nobody wakes it");
        }
    }

    /// Its waker sends word, and does nothing else.
    pub(in crate::stream) struct Tells(pub(in crate::stream) mpsc::Sender<()>);
    impl Wake for Tells {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
        }
    }

    /// It panics when it is dropped, unless that is the end of another panic, and
    /// says that it was.
    pub(in crate::stream) struct Bomb(pub(in crate::stream) mpsc::Sender<()>);
    impl Drop for Bomb {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
            if !std::thread::panicking() {
                panic!("dropped");
            }
        }
    }

    /// Its waker sends word and panics, with something that does so again.
    pub(in crate::stream) struct Panics(pub(in crate::stream) mpsc::Sender<()>);
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
            std::panic::panic_any(Bomb(self.0.clone()));
        }
    }

    /// It panics when it is woken and when it is dropped, and counts both.
    pub(in crate::stream) struct Worst(Arc<[AtomicUsize; 2]>);
    impl Worst {
        /// It, and how often it was woken and dropped.
        pub(in crate::stream) fn counted() -> (Waker, impl Fn() -> [usize; 2]) {
            let counts = Arc::new([0, 0].map(AtomicUsize::new));
            let waker = Arc::new(Self(Arc::clone(&counts))).into();
            let seen = move || counts.each_ref().map(|n| n.load(Ordering::Relaxed));
            (waker, seen)
        }
    }
    impl Wake for Worst {
        fn wake(self: Arc<Self>) {
            self.0[0].fetch_add(1, Ordering::Relaxed);
            panic!("woken");
        }
    }
    impl Drop for Worst {
        fn drop(&mut self) {
            self.0[1].fetch_add(1, Ordering::Relaxed);
            panic!("dropped");
        }
    }

    #[test]
    fn a_lost_sender_wakes_the_waiter_with_an_error() {
        let (sender, task) = promise::<()>(None);
        let (tx, rx) = mpsc::sync_channel(1);
        let waker = Waker::from(Arc::new(Again(tx)));
        let mut cx = Context::from_waker(&waker);
        let mut wait = pin!(task.wait());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        drop(sender);
        rx.try_recv().unwrap();
        let Poll::Ready(Err(error)) = wait.poll(&mut cx) else {
            panic!("worker loss must end the wait");
        };
        assert_worker(error, TlsWorkerFailure::Lost);
    }

    fn assert_worker(error: Error, expected: TlsWorkerFailure) {
        use straumr_diagnostics::{TlsCause, TlsFailure, TlsFailureClass};
        assert_eq!(error.alert(), crate::tls::AlertDescription::InternalError);
        let error = error.into_io();
        assert_eq!(Error::of(&error), Some(&Error::Worker(expected)));
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        let failure = TlsFailure::Worker(expected);
        assert_eq!(failure.class(), TlsFailureClass::Local);
        assert_eq!(crate::failure_cause(&error), TlsCause::Tls(failure));
    }

    #[test]
    fn a_consumed_slot_is_a_local_failure() {
        let (sender, task) = promise::<()>(None);
        task.0.lock().state = State::Gone;
        assert_worker(
            block_on(task.wait()).unwrap_err(),
            TlsWorkerFailure::AlreadyTaken,
        );
        drop(sender);
    }

    /// Nobody else has it, so that it goes with the wake.
    #[test]
    fn a_promise_is_kept_though_the_waker_panics_in_every_way() {
        let (kept, over) = promise(None);
        let mut wait = pin!(over.wait());
        let (waker, seen) = Worst::counted();
        let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        drop(waker);
        kept.fulfil(|| 1);
        assert_eq!(seen(), [1, 1]);
        let polled = wait.poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(polled, Poll::Ready(Ok(1))));
    }

    /// Only the waker of the last poll is kept, and none once nobody waits, though the promise
    /// is still there.
    #[test]
    fn a_wait_keeps_one_waker_and_lets_go_of_it() {
        let (_kept, over) = promise::<()>(None);
        let mut wait: Pin<Box<dyn Future<Output = Result<(), Error>>>> = Box::pin(over.wait());
        let tasks = [(); 2].map(|()| Arc::new(Again(mpsc::sync_channel(1).0)));
        for task in &tasks {
            let waker = Arc::clone(task).into();
            let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
        }
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 2]);
        drop(wait);
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1]);
    }
}
