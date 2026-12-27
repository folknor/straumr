//! What several callers wait for, each by itself.
//!
//! Every change wakes all who wait, and whoever is polled then sees for itself whether that was
//! what it waits for. So nothing is ever set aside for a caller that is not polled: a future can
//! be parked for as long as its owner likes, and holds up nobody. A semaphore or an
//! asynchronous mutex wakes one waiter, and as long as that one does not come, all others sleep
//! beside what is free.
use std::{ops::ControlFlow, task::Context, task::Waker};
use straumr_base::{
    Lock,
    panics::{discard, wake_all},
};

pub(crate) struct Board<T>(Lock<Posted<T>>);

struct Posted<T> {
    state: T,
    /// Each with the number of its [`Watch`], as two can have the same waker.
    watchers: Vec<(u64, Waker)>,
    /// The last number given out.
    last: u64,
}

impl<T> Board<T> {
    pub const fn new(state: T) -> Self {
        Self(Lock::new(Posted {
            state,
            watchers: Vec::new(),
            last: 0,
        }))
    }

    /// Looks at the state, or changes it in a way that nobody waits for.
    pub fn with<R>(&self, look: impl FnOnce(&mut T) -> R) -> R {
        look(&mut self.0.lock().state)
    }

    /// Changes the state and wakes everybody.
    pub fn change<R>(&self, change: impl FnOnce(&mut T) -> R) -> R {
        let mut posted = self.0.lock();
        let result = change(&mut posted.state);
        let watchers = std::mem::take(&mut posted.watchers);
        drop(posted);
        wake_all(watchers.into_iter().map(|(_, waker)| waker));
        result
    }

    /// Wakes everybody for something that is not in the state.
    pub fn call(&self) {
        self.change(|_| ());
    }

    pub fn watch(&self) -> Watch<'_, T> {
        Watch {
            board: self,
            number: None,
        }
    }
}

/// The place of one caller among those who wait.
pub(crate) struct Watch<'a, T> {
    board: &'a Board<T>,
    number: Option<u64>,
}

impl<T> Watch<'_, T> {
    /// Looks at the state, and may take what it finds there. With `Continue` the caller is woken
    /// by the next change after this very look.
    ///
    /// Nobody is woken by this itself. Two who look in vain would wake each other for ever.
    pub fn look<B, C>(
        &mut self,
        cx: &Context<'_>,
        look: impl FnOnce(&mut T) -> ControlFlow<B, C>,
    ) -> ControlFlow<B, C> {
        // Wakers are code of others, which does not run under the lock.
        let waker = cx.waker().clone();
        let mut posted = self.board.0.lock();
        let found = look(&mut posted.state);
        let before = if found.is_break() {
            let before = self.leave(&mut posted);
            [Some(waker), before]
        } else {
            let number = *self.number.get_or_insert_with(|| {
                posted.last += 1;
                posted.last
            });
            let mut watchers = posted.watchers.iter_mut();
            let before = match watchers.find(|(of, _)| *of == number) {
                Some((_, last)) => Some(std::mem::replace(last, waker)),
                None => {
                    posted.watchers.push((number, waker));
                    None
                }
            };
            [before, None]
        };
        drop(posted);
        before.into_iter().for_each(discard);
        found
    }

    fn leave(&mut self, posted: &mut Posted<T>) -> Option<Waker> {
        let number = self.number.take()?;
        let at = posted.watchers.iter().position(|(of, _)| *of == number)?;
        Some(posted.watchers.swap_remove(at).1)
    }
}

impl<T> Drop for Watch<'_, T> {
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
    fn wait(watch: &mut Watch<'_, bool>, waker: &Waker) -> bool {
        let cx = Context::from_waker(waker);
        let look = |free: &mut bool| match std::mem::take(free) {
            true => Break(()),
            false => Continue(()),
        };
        watch.look(&cx, look).is_break()
    }

    #[test]
    fn whoever_does_not_come_leaves_it_to_the_others() {
        let board = Board::new(false);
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
        let board = Board::new(false);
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

    /// Its waker comes back when it is woken and when it is dropped.
    #[test]
    fn no_waker_runs_under_the_lock() {
        struct Returns(Weak<Board<bool>>, Arc<AtomicUsize>);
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
        let board = Arc::new(Board::new(false));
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
