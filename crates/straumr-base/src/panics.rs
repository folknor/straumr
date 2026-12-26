//! What becomes of a panic that is not left to go its way.
//!
//! What a panic carries is a value of whoever panicked, and dropping it can panic again. During
//! another panic that ends the process, and behind a `catch_unwind` it is one that nobody
//! expects any more. So a payload goes on to somebody, or it is dropped here.
//!
//! If a panic hook tells of a panic, it has by the time it is stopped here.
use std::{
    mem,
    ops::{Deref, DerefMut},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    task::Waker,
    thread,
};

/// Run what may panic where nobody waits for the panic, as in a destructor.
pub fn contain(work: impl FnOnce()) {
    if let Err(panic) = catch_unwind(AssertUnwindSafe(work))
        && let Err(again) = catch_unwind(AssertUnwindSafe(|| drop(panic)))
    {
        mem::forget(again);
    }
}

/// Drop what is somebody else's, such as a waker, a reader or the payload of a panic.
pub fn discard<T>(value: T) {
    contain(|| drop(value));
}

/// Wake all of them. A waker is somebody else's code, and its panic is not for whoever happens
/// to wake it.
pub fn wake_all(wakers: impl IntoIterator<Item = Waker>) {
    for waker in wakers {
        contain(|| waker.wake());
    }
}

/// Something of somebody else's that can go anywhere, also among what others need. A panic when
/// it is dropped stays there.
pub struct Contained<T>(Option<T>);

impl<T> Contained<T> {
    pub fn new(value: T) -> Self {
        Self(Some(value))
    }
}

impl<T: Clone> Clone for Contained<T> {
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
/// would end the process.
pub fn to_each<T>(all: impl IntoIterator<Item = T>, mut act: impl FnMut(T)) {
    let mut first = None;
    for one in all {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| act(one))) {
            if first.is_none() {
                first = Some(panic);
            } else {
                discard(panic);
            }
        }
    }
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
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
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
            contain(|| panic_any(Bomb(left)));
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
        wake_all((0..3).map(|_| Arc::clone(&counts).into()));
        assert_eq!(counts.0.load(Ordering::Relaxed), 3);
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
