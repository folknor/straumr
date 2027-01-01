//! What several callers wait for, each by itself.
//!
//! Every change wakes all who wait, and whoever is polled then sees for itself whether that was
//! what it waits for. So nothing is ever set aside for a caller that is not polled: a future can
//! be parked for as long as its owner likes, and holds up nobody. A semaphore or an
//! asynchronous mutex wakes one waiter, and as long as that one does not come, all others sleep
//! beside what is free.
//!
//! The places for blocking calls in `straumr-dial/src/offload.rs` look like the same thing and are
//! not. There a place that is given back is handed to the first who waits, in the order of asking, and a
//! future that is not polled keeps it. What a caller holds here it has taken itself, in no order,
//! which the test `whoever_does_not_come_leaves_it_to_the_others` below is about. One home for both
//! would have to have both rules.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct WatchId(u64);

use std::collections::BTreeMap;
use std::{ops::ControlFlow, task::Context, task::Waker};
use straumr_base::{
    Rank, Ranked,
    panics::discard,
    wakers::{wake_all, waker_of},
};

/// Its lock is of the class `R`, and `look` and `change` are called with it held.
pub(crate) struct Board<T, R: Rank>(Ranked<Posted<T>, R>);

struct Posted<T> {
    state: T,
    /// Each with the number of its [`Watch`], as two can have the same waker.
    watchers: BTreeMap<WatchId, Option<Waker>>,
    /// The last number given out.
    last: u64,
}

impl<T, R: Rank> Board<T, R> {
    pub const fn new(state: T) -> Self {
        Self(Ranked::new(Posted {
            state,
            watchers: BTreeMap::new(),
            last: 0,
        }))
    }

    /// Looks at the state, or changes it in a way that nobody waits for.
    pub fn with<O>(&self, look: impl FnOnce(&mut T) -> O) -> O {
        look(&mut self.0.lock().state)
    }

    /// Changes the state and wakes everybody.
    pub fn change<O>(&self, change: impl FnOnce(&mut T) -> O) -> O {
        let mut posted = self.0.lock();
        let result = change(&mut posted.state);
        let watchers = std::mem::take(&mut posted.watchers);
        drop(posted);
        wake_all(watchers.into_values().flatten());
        result
    }

    /// Wakes everybody for something that is not in the state.
    pub fn call(&self) {
        self.change(|_| ());
    }

    pub fn watch(&self) -> Watch<'_, T, R> {
        Watch {
            board: self,
            number: None,
        }
    }
}

/// The place of one caller among those who wait.
pub(crate) struct Watch<'a, T, R: Rank> {
    board: &'a Board<T, R>,
    number: Option<WatchId>,
}

impl<T, R: Rank> Watch<'_, T, R> {
    /// Looks at the state, and may take what it finds there. With `Continue` the caller is woken
    /// by the next change after this very look.
    ///
    /// Nobody is woken by this itself. Two who look in vain would wake each other for ever.
    pub fn look<B, C>(
        &mut self,
        cx: &Context<'_>,
        look: impl FnOnce(&mut T) -> ControlFlow<B, C>,
    ) -> ControlFlow<B, C> {
        // Retire the old task before taking a turn. Its destructor may
        // synchronously ask for the same turn. Clone only on the waiting path.
        if self.number.is_some() {
            let old = self.leave(&mut self.board.0.lock());
            discard(old);
        }
        let mut posted = self.board.0.lock();
        let found = look(&mut posted.state);
        if found.is_break() {
            return found;
        }
        posted.last += 1;
        let number = WatchId(posted.last);
        self.number = Some(number);
        // Reserve a slot across the foreign clone. If a change drains it
        // meanwhile we owe ourselves a wake.
        posted.watchers.insert(number, None);
        drop(posted);
        let waker = waker_of(cx);
        let mut posted = self.board.0.lock();
        if let Some(slot) = posted.watchers.get_mut(&number) {
            *slot = Some(waker);
        } else {
            drop(posted);
            straumr_base::wakers::wake(waker);
        }
        found
    }

    fn leave(&mut self, posted: &mut Posted<T>) -> Option<Waker> {
        posted.watchers.remove(&self.number.take()?).flatten()
    }
}

impl<T, R: Rank> Drop for Watch<'_, T, R> {
    fn drop(&mut self) {
        if self.number.is_some() {
            let mut posted = self.board.0.lock();
            let waker = self.leave(&mut posted);
            drop(posted);
            discard(waker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::Admission;
    use std::{
        ops::ControlFlow::{Break, Continue},
        sync::{
            Arc, Weak,
            atomic::{AtomicUsize, Ordering::SeqCst},
        },
        task::Wake,
    };

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, SeqCst);
        }
    }
    impl Count {
        fn take(&self) -> usize {
            self.0.swap(0, SeqCst)
        }
    }
    fn wait(watch: &mut Watch<'_, bool, Admission>, waker: &Waker) -> bool {
        let cx = Context::from_waker(waker);
        let look = |free: &mut bool| match std::mem::take(free) {
            true => Break(()),
            false => Continue(()),
        };
        watch.look(&cx, look).is_break()
    }

    #[test]
    fn whoever_does_not_come_leaves_it_to_the_others() {
        let board = Board::<_, Admission>::new(false);
        let counts = [(); 2].map(|()| Arc::<Count>::default());
        let wakers = counts
            .each_ref()
            .map(|count| Waker::from(Arc::clone(count)));
        let mut parked = board.watch();
        let mut live = board.watch();
        assert!(!wait(&mut parked, &wakers[0]) && !wait(&mut live, &wakers[1]));
        assert_eq!(counts.each_ref().map(|count| count.take()), [0, 0]);
        board.change(|free| *free = true);
        assert_eq!(counts.each_ref().map(|count| count.take()), [1, 1]);
        assert!(wait(&mut live, &wakers[1]));
        // Woken once, and again only if it has looked since.
        board.change(|free| *free = true);
        assert_eq!(counts.each_ref().map(|count| count.take()), [0, 0]);
        assert!(wait(&mut parked, &wakers[0]));
    }

    #[test]
    fn two_of_one_task_are_two() {
        let board = Board::<_, Admission>::new(false);
        let count = Arc::<Count>::default();
        let waker = Waker::from(Arc::clone(&count));
        let (mut one, mut other) = (board.watch(), board.watch());
        for _ in 0..2 {
            assert!(!wait(&mut one, &waker) && !wait(&mut other, &waker));
        }
        drop(one);
        board.call();
        assert_eq!(count.take(), 1);
        drop(other);
        board.call();
        assert_eq!(count.take(), 0);
        drop(board);
        assert_eq!(Arc::strong_count(&count), 2);
    }

    #[test]
    fn a_replaced_task_is_released_before_taking_the_turn() {
        struct Check(Arc<Board<bool, Admission>>, Arc<AtomicUsize>);
        impl Wake for Check {
            fn wake(self: Arc<Self>) {
                panic!("the replaced waker must only be dropped")
            }
        }
        impl Drop for Check {
            fn drop(&mut self) {
                if self.0.with(|free| *free) {
                    self.1.fetch_add(1, SeqCst);
                }
            }
        }
        let board = Arc::new(Board::new(false));
        let seen = Arc::new(AtomicUsize::new(0));
        let mut watch = board.watch();
        let old = Arc::new(Check(Arc::clone(&board), Arc::clone(&seen))).into();
        assert!(!wait(&mut watch, &old));
        drop(old);
        board.with(|free| *free = true);
        assert!(wait(&mut watch, Waker::noop()));
        assert_eq!(seen.load(SeqCst), 1);
    }

    /// Its waker comes back when it is woken and when it is dropped.
    #[test]
    fn no_waker_runs_under_the_lock() {
        struct Returns(Weak<Board<bool, Admission>>, Arc<AtomicUsize>);
        impl Returns {
            fn look(&self) {
                if let Some(board) = self.0.upgrade() {
                    board.with(|_| ());
                }
                self.1.fetch_add(1, SeqCst);
            }
        }
        impl Wake for Returns {
            fn wake(self: Arc<Self>) {
                self.look();
            }
        }
        impl Drop for Returns {
            fn drop(&mut self) {
                self.look();
            }
        }
        let board = Arc::new(Board::<_, Admission>::new(false));
        let returned = Arc::new(AtomicUsize::new(0));
        let waker = || Arc::new(Returns(Arc::downgrade(&board), Arc::clone(&returned))).into();
        let mut watch = board.watch();
        assert!(!wait(&mut watch, &waker()));
        // This replaces the one before.
        assert!(!wait(&mut watch, &waker()));
        assert_eq!(returned.load(SeqCst), 1);
        // It is woken, and is gone then.
        board.change(|free| *free = true);
        assert_eq!(returned.load(SeqCst), 3);
        assert!(wait(&mut watch, &waker()));
        assert!(!wait(&mut watch, &waker()));
        drop(watch);
        assert_eq!(returned.load(SeqCst), 5);
    }
}
