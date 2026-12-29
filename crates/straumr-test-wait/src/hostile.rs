//! Foreign code whose panic payload itself panics on drop.
use std::{
    panic::panic_any,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};

#[derive(Debug)]
pub struct Payload {
    left: usize,
    dropped: Option<Arc<AtomicUsize>>,
}

impl Payload {
    /// Number of consecutive drops that panic, including this one.
    pub fn depth(left: usize) -> Self {
        Self {
            left,
            dropped: None,
        }
    }

    /// Count original values, excluding their nested panic payloads.
    pub fn counted() -> (Self, Dropped) {
        let dropped = Dropped(Arc::default());
        let value = Self {
            left: 2,
            dropped: Some(Arc::clone(&dropped.0)),
        };
        (value, dropped)
    }

    pub fn another(&self) -> Self {
        Self {
            left: self.left,
            dropped: self.dropped.clone(),
        }
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        if let Some(count) = &self.dropped {
            count.fetch_add(1, SeqCst);
        }
        if let Some(left) = self.left.checked_sub(1) {
            panic_any(Self::depth(left));
        }
    }
}

impl std::fmt::Display for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bomb")
    }
}
impl std::error::Error for Payload where Self: Send + Sync + 'static {}

pub struct Dropped(Arc<AtomicUsize>);
impl Dropped {
    pub fn count(&self) -> usize {
        self.0.load(SeqCst)
    }
}

pub struct Counts(Arc<[AtomicUsize; 2]>);
impl Counts {
    /// Number of wakes and final drops, in that order.
    pub fn counts(&self) -> (usize, usize) {
        let [wakes, drops] = self.0.each_ref().map(|n| n.load(SeqCst));
        (wakes, drops)
    }
}

/// Keep a handle alive across the wake. Consuming the last handle in a
/// panicking wake would panic again during unwind and abort the process.
pub fn waker() -> (Waker, Counts) {
    waker_that(|| {})
}

/// The same, which first does this in each wake, such as a look at a lock.
/// Whatever that finds has to be kept: a panic of it is one of many here.
pub fn waker_that(looks: impl Fn() + Send + Sync + 'static) -> (Waker, Counts) {
    struct Task<F>(Arc<[AtomicUsize; 2]>, F);
    impl<F: Fn() + Send + Sync + 'static> Wake for Task<F> {
        fn wake(self: Arc<Self>) {
            self.0[0].fetch_add(1, SeqCst);
            self.1();
            panic_any(Payload::depth(2));
        }
    }
    impl<F> Drop for Task<F> {
        fn drop(&mut self) {
            self.0[1].fetch_add(1, SeqCst);
            panic_any(Payload::depth(2));
        }
    }
    let counts = Counts(Arc::default());
    (Arc::new(Task(Arc::clone(&counts.0), looks)).into(), counts)
}

#[test]
fn both_panics_carry_payloads_that_panic_twice() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let (task, seen) = waker();
    let wake = catch_unwind(AssertUnwindSafe(|| task.wake_by_ref()));
    let end = catch_unwind(AssertUnwindSafe(|| drop(task)));
    for result in [wake, end] {
        let mut payload = result.unwrap_err();
        for _ in 0..2 {
            payload = catch_unwind(AssertUnwindSafe(|| drop(payload))).unwrap_err();
        }
        drop(payload);
    }
    assert_eq!(seen.counts(), (1, 1));
}
