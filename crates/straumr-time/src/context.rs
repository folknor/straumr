//! One isolation boundary for nested polls, loss listeners and unrelated callbacks.
//! Blocking operation bounds and suspensions deliberately remain active.
#[cfg(feature = "stream")]
use std::cell::Cell;
#[cfg(feature = "stream")]
mod poll {
    use super::*;
    thread_local! {
        /// Whether the poll that runs in this thread was put off. A mark beside the result passes
        /// through every stream that only hands a poll on, whoever wrote it.
        static PUT_OFF: Cell<bool> = const { Cell::new(false) };
    }

    /// Puts the mark back as it was, also if the poll panics and somebody around it goes on.
    pub(crate) struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            PUT_OFF.set(self.0);
        }
    }
    /// Begins without a mark, for as long as this is kept.
    pub(crate) fn unmarked() -> Restore {
        Restore(PUT_OFF.replace(false))
    }

    pub(crate) fn put_off() {
        PUT_OFF.set(true);
    }
    pub(crate) fn was_put_off() -> bool {
        PUT_OFF.get()
    }
}
#[cfg(feature = "stream")]
pub(crate) use poll::{put_off, unmarked, was_put_off};
#[cfg(feature = "stream")]
pub(crate) mod observation {
    use super::*;
    use std::io;
    use straumr_base::panics::discard;
    /// What is known in the call of [`crate::read_past_loss`] that runs in this thread.
    #[derive(Default)]
    pub(crate) enum Scope {
        /// There is none.
        #[default]
        Closed,
        Open(Listener),
    }

    #[derive(Default)]
    pub(crate) struct Listener {
        /// The caller has heard of the loss before.
        pub(crate) known: bool,
        /// The first loss that was said.
        pub(crate) heard: Option<io::Error>,
    }

    thread_local! {
        /// Beside the result, as with [`ask`](crate::ask), so that it passes through every stream
        /// that only hands a read on.
        static SCOPE: Cell<Scope> = const { Cell::new(Scope::Closed) };
    }

    /// Gives the one before. None, and no change, if this thread is about to end and its variables
    /// are gone. There is no scope then.
    pub(crate) fn replace(scope: Scope) -> Option<Scope> {
        SCOPE.try_with(|now| now.replace(scope)).ok()
    }

    /// Puts back what was there, also after a panic.
    pub(crate) struct Restore(pub(crate) Scope);
    impl Restore {
        pub(crate) fn after(scope: Scope) -> Self {
            Self(replace(scope).unwrap_or_default())
        }
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            // If a panic cut the call short, what is left there is an error that the transport made.
            // Its drop has no part in the call around this one.
            if let Some(Scope::Open(Listener {
                heard: Some(error), ..
            })) = replace(std::mem::take(&mut self.0))
            {
                apart(|| discard(error));
            }
        }
    }
}
#[cfg(feature = "stream")]
/// Does something in the middle of a poll that has nothing to do with the stream that is polled,
/// such as a call of a waker or a poll of another connection. Whoever polls through
/// [`ask`](crate::ask) or [`crate::read_past_loss`] hears nothing of it, and it does not find itself in
/// their call. Blocking operation bounds and transport suspensions
/// remain in effect throughout this synchronous call.
///
/// ```
/// use straumr_time::{Asked, apart, ask, come_again};
/// use std::task::{Context, Poll, Waker};
///
/// let mut cx = Context::from_waker(Waker::noop());
/// let asked = ask(&mut cx, |cx| {
///     assert!(apart(|| come_again::<()>(cx)).is_pending());
///     Poll::<()>::Pending
/// });
/// assert_eq!(asked, Asked::Nothing);
/// ```
pub fn apart<T>(work: impl FnOnce() -> T) -> T {
    let _mark = unmarked();
    let _scope = observation::Restore::after(observation::Scope::Closed);
    work()
}

#[cfg(not(feature = "stream"))]
fn apart<T>(work: impl FnOnce() -> T) -> T {
    work()
}

/// Enter unrelated application code without leaking a surrounding poll's
/// suspension or read-loss listener. A synchronous panic goes to its caller.
#[track_caller]
pub fn foreign<T>(work: impl FnOnce() -> T) -> T {
    straumr_base::nothing_locked();
    apart(work)
}

/// Request another poll. The executor may run a task inline.
pub fn repoll(waker: &std::task::Waker) {
    foreign(|| waker.wake_by_ref());
}

/// Cleanup of a discarded foreign value cannot replace the operation's outcome.
pub fn discard_foreign<T>(value: T) {
    foreign(|| straumr_base::panics::discard(value));
}
