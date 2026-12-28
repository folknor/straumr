//! How a worker answers a handler that waits for it. A thread that sleeps on a channel of the
//! standard library can be ended by nothing else, so [`Context::wait`](super::Context::wait) would
//! have to look up again and again.
use super::Wait;
use crate::locks::AnswerLock;
use std::{cell::Cell, fmt, marker::PhantomData, mem, sync::Arc, task::Waker};
use straumr_base::panics::wake;

enum State<T> {
    /// Nobody has answered. The waker is that of the handler, while it waits.
    Pending(Option<Waker>),
    Ready(T),
    /// Nobody will answer, or the answer was taken, or nobody is left to take one.
    Closed,
}
type Shared<T> = Arc<AnswerLock<State<T>>>;

/// For the one answer to a job that a handler has given to a worker. The sender goes with the job, and
/// the handler waits with [`Context::wait`](super::Context::wait).
///
/// ```
/// use straumr_server::blocking::reply_channel;
///
/// let (reply, replied) = reply_channel();
/// reply.send("done").unwrap();
///
/// let (reply, gone) = reply_channel();
/// drop(gone);
/// assert_eq!(reply.send("done"), Err("done"));
/// # drop(replied);
/// ```
#[must_use]
pub fn reply_channel<T>() -> (ReplySender<T>, ReplyReceiver<T>) {
    let shared: Shared<T> = Arc::new(AnswerLock::new(State::Pending(None)));
    let sender = ReplySender(Arc::clone(&shared));
    (sender, ReplyReceiver(shared, PhantomData))
}

/// The end of a [`reply_channel`] that answers. If it is dropped without an answer, the handler
/// gets [`Wait::Closed`].
pub struct ReplySender<T>(Shared<T>);

impl<T> ReplySender<T> {
    /// Answer, and wake the handler if it waits. This waits for nothing. The answer comes back if
    /// the handler has let go of its end.
    pub fn send(self, answer: T) -> Result<(), T> {
        let mut state = self.0.lock();
        let State::Pending(waiting) = &mut *state else {
            return Err(answer);
        };
        let waiting = waiting.take();
        *state = State::Ready(answer);
        drop(state);
        waiting.into_iter().for_each(wake);
        Ok(())
    }
}

impl<T> Drop for ReplySender<T> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        // Otherwise it has answered, or nobody is there.
        let State::Pending(waiting) = &mut *state else {
            return;
        };
        let waiting = waiting.take();
        *state = State::Closed;
        drop(state);
        waiting.into_iter().for_each(wake);
    }
}

/// The end of a [`reply_channel`] that a handler waits on. One thread at a time can.
///
/// It is there after a wait that has [expired](Wait::Expired), and the answer can still come.
pub struct ReplyReceiver<T>(Shared<T>, PhantomData<Cell<()>>);

impl<T> ReplyReceiver<T> {
    /// Whether [`take`](Self::take) gives something. That stays, since nobody else takes it.
    pub(super) fn has_come(&self) -> bool {
        !matches!(*self.0.lock(), State::Pending(_))
    }

    /// What has come, if anything has. The answer is there once.
    pub(super) fn take(&self) -> Option<Wait<T>> {
        let mut state = self.0.lock();
        if matches!(*state, State::Pending(_)) {
            return None;
        }
        Some(match mem::replace(&mut *state, State::Closed) {
            State::Ready(answer) => Wait::Ready(answer),
            _ => Wait::Closed,
        })
    }

    /// Whom to wake from here on, for what has not come yet. Look again behind this.
    pub(super) fn wakes(&self, waker: Option<Waker>) {
        let before = match &mut *self.0.lock() {
            State::Pending(waiting) => mem::replace(waiting, waker),
            State::Ready(_) | State::Closed => waker,
        };
        drop(before);
    }
}

impl<T> Drop for ReplyReceiver<T> {
    fn drop(&mut self) {
        let left = mem::replace(&mut *self.0.lock(), State::Closed);
        // It is the application's, and nothing is locked any more.
        drop(left);
    }
}

impl<T> fmt::Debug for ReplySender<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplySender").finish_non_exhaustive()
    }
}
impl<T> fmt::Debug for ReplyReceiver<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyReceiver").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::Wake,
    };

    #[derive(Default)]
    struct Woken(AtomicUsize);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn whoever_waits_is_woken_once_and_finds_what_has_come() {
        for answers in [true, false] {
            let woken = Arc::new(Woken::default());
            let (sender, receiver) = reply_channel();
            receiver.wakes(Some(Arc::clone(&woken).into()));
            assert!(!receiver.has_come());
            assert_eq!(receiver.take(), None);
            if answers {
                sender.send(7).unwrap();
            } else {
                drop(sender);
            }
            assert_eq!(woken.0.load(Ordering::Relaxed), 1);
            assert!(receiver.has_come());
            if answers {
                assert_eq!(receiver.take(), Some(Wait::Ready(7)));
            }
            assert_eq!(receiver.take(), Some(Wait::Closed));
            // Nothing is kept for who comes too late.
            receiver.wakes(Some(Arc::clone(&woken).into()));
            assert_eq!(Arc::strong_count(&woken), 1);
        }
    }

    #[test]
    fn who_has_stopped_waiting_is_let_go_of() {
        let woken = Arc::new(Woken::default());
        let (sender, receiver) = reply_channel();
        receiver.wakes(Some(Arc::clone(&woken).into()));
        receiver.wakes(None);
        assert_eq!(Arc::strong_count(&woken), 1);
        sender.send(()).unwrap();
        assert_eq!(woken.0.load(Ordering::Relaxed), 0);
        assert_eq!(receiver.take(), Some(Wait::Ready(())));
    }

    /// An answer that looks at the channel again as it is dropped finds no lock held.
    #[test]
    fn an_answer_is_dropped_with_nothing_locked() {
        struct Answer(Arc<AtomicUsize>);
        impl Drop for Answer {
            fn drop(&mut self) {
                straumr_base::nothing_locked();
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let dropped = Arc::<AtomicUsize>::default();
        let (sender, receiver) = reply_channel();
        assert!(sender.send(Answer(Arc::clone(&dropped))).is_ok());
        drop(receiver);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        let (sender, receiver) = reply_channel();
        drop(receiver);
        assert!(sender.send(Answer(Arc::clone(&dropped))).is_err());
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
    }
}
