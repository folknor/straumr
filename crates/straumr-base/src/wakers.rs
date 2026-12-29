//! Task wakers, panic isolation and deferred handoffs.
use crate::{
    ambient::foreign,
    nothing_locked,
    panics::{Contained, contain},
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    pin::pin,
    sync::Arc,
    task::{Context, Wake, Waker},
};

/// The waker of whoever polls, to keep. A panic of the clone goes on.
#[track_caller]
pub fn waker_of(cx: &Context<'_>) -> Waker {
    foreign(|| cx.waker().clone())
}

/// The waker of a task of somebody else's, to be kept until there is something to wake it for.
/// All that can be done with one is the code of others, as cloning it is and dropping it.
pub struct CallerWaker(Contained<Waker>);

impl CallerWaker {
    pub fn new(waker: &Waker) -> Self {
        foreign(|| waker.clone()).into()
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
        self.signal();
    }

    /// Borrow the registration when combining it with another task's waker.
    pub fn waker(&self) -> &Waker {
        &self.0
    }

    /// Wake without consuming the registration, also for a shared transport.
    pub fn signal(&self) {
        foreign(|| contain(|| self.0.wake_by_ref()));
    }
}

impl From<Waker> for CallerWaker {
    fn from(waker: Waker) -> Self {
        Self(Contained::new(waker))
    }
}

/// As [`CallerWaker::wake`].
pub fn wake(waker: impl Into<CallerWaker>) {
    foreign(|| waker.into()).wake();
}

/// Wake all of them, as [`wake`] does.
pub fn wake_all(wakers: impl IntoIterator<Item: Into<CallerWaker>>) {
    foreign(|| {
        for waker in wakers {
            waker.into().wake();
        }
    });
}

/// The waker of a task for those who would not outlive its panic: code of others that calls it,
/// or drops it, in the middle of something. There it is woken as [`wake`] does.
///
/// It keeps the one of the last task, so that a poll of the same task has the same waker.
#[derive(Default)]
pub struct QuietWaker(Option<(Arc<Quiet>, Waker)>);

struct Quiet(CallerWaker);

impl Wake for Quiet {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.signal();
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
            let of = Arc::new(Quiet(CallerWaker::new(waker)));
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

thread_local! {
    /// Who is to be woken by this thread, while a [`Together`] is there.
    static WAKES: RefCell<Option<VecDeque<CallerWaker>>> = const { RefCell::new(None) };
}

/// While the first one on a thread lasts, wakes are put off. It then wakes them one after the
/// other, those too that come of a wake. If each were called inside of the last one, a
/// row of tasks that only pass a place on would go as deep as it is long.
#[must_use]
pub struct Together {
    thread: std::marker::PhantomData<std::rc::Rc<()>>,
    first: bool,
}

impl Together {
    pub fn begin() -> Self {
        let first = WAKES.try_with(|wakes| {
            let mut wakes = wakes.borrow_mut();
            let first = wakes.is_none();
            wakes.get_or_insert_default();
            first
        });
        Self {
            thread: std::marker::PhantomData,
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

/// Wake handoff recipients in order after the outermost settlement.
/// An inline executor can pass the same resource on without growing the stack.
pub fn handoff(wakers: impl IntoIterator<Item = CallerWaker>) {
    foreign(|| {
        let _all = Together::begin();
        for waker in wakers {
            let mut left = Some(waker);
            let _gone = WAKES.try_with(|wakes| {
                if let Some(queue) = &mut *wakes.borrow_mut() {
                    queue.extend(left.take());
                }
            });
            wake_all(left);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[test]
    fn handoffs_drain_at_constant_depth_even_after_a_panic() {
        struct Pass(AtomicUsize, AtomicUsize);
        impl Wake for Pass {
            fn wake(self: Arc<Self>) {
                assert_eq!(self.0.fetch_add(1, Relaxed), 0);
                let n = self.1.fetch_add(1, Relaxed);
                if n < 4096 {
                    handoff([CallerWaker::from(Waker::from(std::sync::Arc::clone(&self)))]);
                }
                self.0.fetch_sub(1, Relaxed);
                assert_ne!(n, 10, "wake panic");
            }
        }
        let pass = Arc::new(Pass(AtomicUsize::new(0), AtomicUsize::new(0)));
        let group = Together::begin();
        handoff([CallerWaker::from(Waker::from(std::sync::Arc::clone(&pass)))]);
        assert_eq!(pass.1.load(Relaxed), 0);
        drop(group);
        assert_eq!(pass.1.load(Relaxed), 4097);
        assert_eq!(pass.0.load(Relaxed), 0);
    }
}
