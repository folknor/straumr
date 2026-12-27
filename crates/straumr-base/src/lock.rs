use std::{
    fmt,
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::{Condvar, Mutex, MutexGuard, PoisonError, TryLockError, WaitTimeoutResult},
    time::Duration,
};

/// A mutex that does not pass on that somebody panicked with it.
///
/// Nearly every lock in these crates guards something that is right after each statement, or is
/// held for nothing that can panic. A poisoned one would then turn one panic into one of
/// everybody who comes after it, or into an error that says nothing.
///
/// A place where that does not hold uses the mutex of the standard library, and says there what
/// a panic leaves behind and what is done about it.
#[derive(Default)]
pub struct Lock<T: ?Sized>(Mutex<T>);

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    pub fn into_inner(self) -> T {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: ?Sized> Lock<T> {
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` if somebody has it.
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        match self.0.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.0.get_mut().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Lock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_tuple("Lock");
        match self.try_lock() {
            Some(value) => shown.field(&&*value).finish(),
            None => shown.finish_non_exhaustive(),
        }
    }
}

/// A class of locks, and which others a thread may hold when it takes one of this class. A crate
/// declares all of its classes in one place.
pub trait Rank {
    const NAME: &'static str;
    /// One bit, that of no other class in the process. Its number is in the message about a
    /// violation. Only straumr-http has classes, and nothing compares them with those of a second
    /// crate: that would need one list for both.
    const BIT: u32;
    /// The bits of all classes of which one may be held, not only of the last that was taken. They
    /// are all lower than [`Self::BIT`], so no order that is declared has a cycle, and nobody
    /// takes two locks of one class.
    const UNDER: u32;
}

/// A [`Lock`] with a place in the order in which locks are taken.
///
/// With debug assertions, a lock that is taken out of order ends the process, and so does code of
/// others that is run with one held: see [`nothing_locked`]. It is no panic, since many places
/// stop one: a test would go on and pass. Without them this is a [`Lock`] and nothing else.
pub struct Ranked<T, R: Rank> {
    lock: Lock<T>,
    rank: PhantomData<fn() -> R>,
}

impl<T, R: Rank> Ranked<T, R> {
    const ORDERED: () = assert!(
        R::BIT.is_power_of_two() && R::UNDER < R::BIT,
        "a class of locks has one bit, and comes after all that may be held with it"
    );

    pub const fn new(value: T) -> Self {
        let () = Self::ORDERED;
        Self {
            lock: Lock::new(value),
            rank: PhantomData,
        }
    }

    pub fn into_inner(self) -> T {
        self.lock.into_inner()
    }

    #[track_caller]
    pub fn lock(&self) -> RankedGuard<'_, T> {
        order::check(R::NAME, !R::UNDER);
        RankedGuard {
            guard: self.lock.lock(),
            _entered: Entered::new(R::BIT),
        }
    }

    /// `None` if somebody has it. The order is the same as for [`Self::lock`].
    #[track_caller]
    pub fn try_lock(&self) -> Option<RankedGuard<'_, T>> {
        order::check(R::NAME, !R::UNDER);
        Some(RankedGuard {
            guard: self.lock.try_lock()?,
            _entered: Entered::new(R::BIT),
        })
    }
}

impl<T: Default, R: Rank> Default for Ranked<T, R> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

/// Has a [`Ranked`] locked.
pub struct RankedGuard<'a, T> {
    // Before the entry: the lock is free by the time that it counts as free.
    guard: MutexGuard<'a, T>,
    _entered: Entered,
}

impl<T> Deref for RankedGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for RankedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

/// Code of others is about to run: a waker, a reader, a connector, or the drop of any of them or
/// of an error's cause. It can do anything, also come back for a lock that this thread holds. So
/// this ends the process if that is a [`Ranked`] one, with debug assertions.
#[track_caller]
pub fn nothing_locked() {
    order::check("code of others", u32::MAX);
}

/// That a lock is held, until this is dropped, in whatever order.
struct Entered {
    #[cfg(debug_assertions)]
    bit: u32,
}

#[cfg(debug_assertions)]
impl Entered {
    fn new(bit: u32) -> Self {
        order::HELD.set(order::HELD.get() | bit);
        Self { bit }
    }
}

#[cfg(debug_assertions)]
impl Drop for Entered {
    fn drop(&mut self) {
        order::HELD.set(order::HELD.get() & !self.bit);
    }
}

#[cfg(not(debug_assertions))]
impl Entered {
    fn new(_: u32) -> Self {
        Self {}
    }
}

#[cfg(debug_assertions)]
mod order {
    use std::{backtrace::Backtrace, cell::Cell, io::Write, panic::Location, process::abort};

    thread_local! {
        /// The bits of the classes of which this thread holds a lock.
        pub(super) static HELD: Cell<u32> = const { Cell::new(0) };
    }

    #[track_caller]
    pub(super) fn check(next: &str, forbidden: u32) {
        let held = HELD.get();
        if held & forbidden != 0 {
            violated(next, held);
        }
    }

    /// The message is only an attempt. No panic hook, logger or observer is asked, which are code
    /// of others too, but somebody can have standard error locked.
    #[cold]
    #[track_caller]
    fn violated(next: &str, held: u32) -> ! {
        let held: Vec<u32> = (0..u32::BITS).filter(|n| held >> n & 1 == 1).collect();
        let mut out = std::io::stderr();
        let _told = writeln!(
            out,
            "straumr: {next} with locks of the classes {held:?} held"
        );
        let _told = writeln!(out, "at {}", Location::caller());
        let _told = writeln!(out, "{}", Backtrace::force_capture());
        abort()
    }
}

#[cfg(not(debug_assertions))]
mod order {
    pub(super) fn check(_: &str, _: u32) {}
}

/// The condition variable for a [`Lock`].
#[derive(Debug, Default)]
pub struct Signal(Condvar);

impl Signal {
    pub const fn new() -> Self {
        Self(Condvar::new())
    }

    pub fn notify_one(&self) {
        self.0.notify_one();
    }

    pub fn notify_all(&self) {
        self.0.notify_all();
    }

    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        self.0.wait(guard).unwrap_or_else(PoisonError::into_inner)
    }

    pub fn wait_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Duration,
    ) -> (MutexGuard<'a, T>, WaitTimeoutResult) {
        self.0
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait while `condition` holds, for `timeout` at most.
    pub fn wait_timeout_while<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Duration,
        condition: impl FnMut(&mut T) -> bool,
    ) -> (MutexGuard<'a, T>, WaitTimeoutResult) {
        self.0
            .wait_timeout_while(guard, timeout, condition)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    #[cfg(debug_assertions)]
    use std::{io::Write, process::Stdio};

    fn poisoned() -> Lock<u8> {
        let lock = Lock::new(1);
        catch_unwind(AssertUnwindSafe(|| {
            let mut value = lock.lock();
            *value = 2;
            panic!("with the lock");
        }))
        .unwrap_err();
        assert!(lock.0.is_poisoned());
        lock
    }

    #[test]
    fn every_way_in_is_open_after_a_panic() {
        let mut lock = poisoned();
        assert_eq!(*lock.lock(), 2);
        assert_eq!(*lock.try_lock().unwrap(), 2);
        assert_eq!(*lock.get_mut(), 2);
        assert_eq!(format!("{lock:?}"), "Lock(2)");
        assert_eq!(lock.into_inner(), 2);
    }

    #[test]
    fn a_lock_that_is_held_is_not_had_twice() {
        for lock in [Lock::new(2), poisoned()] {
            let held = lock.lock();
            assert!(lock.try_lock().is_none());
            assert_eq!(format!("{lock:?}"), "Lock(..)");
            drop(held);
            assert!(lock.try_lock().is_some());
        }
    }

    struct Outer;
    impl Rank for Outer {
        const NAME: &'static str = "outer";
        const BIT: u32 = 1;
        const UNDER: u32 = 0;
    }
    struct Inner;
    impl Rank for Inner {
        const NAME: &'static str = "inner";
        const BIT: u32 = 2;
        const UNDER: u32 = Outer::BIT;
    }
    /// Under nothing, though it comes after the others.
    struct Alone;
    impl Rank for Alone {
        const NAME: &'static str = "alone";
        const BIT: u32 = 4;
        const UNDER: u32 = 0;
    }
    static OUTER: Ranked<u8, Outer> = Ranked::new(1);
    static INNER: Ranked<u8, Inner> = Ranked::new(2);
    static ALONE: Ranked<u8, Alone> = Ranked::new(3);

    #[test]
    fn locks_that_are_taken_in_order_can_be_let_go_in_any() {
        for outer_first in [true, false] {
            let outer = OUTER.lock();
            assert!(OUTER.lock.try_lock().is_none());
            let mut inner = INNER.try_lock().unwrap();
            assert_eq!((*outer, *inner), (1, 2));
            *inner = 2;
            if outer_first {
                drop(outer);
                // The other still counts, and the first one no more.
                drop(inner);
            } else {
                drop(inner);
                drop(INNER.lock());
                drop(outer);
            }
            nothing_locked();
            assert_eq!(*ALONE.lock(), 3);
        }
        // Also after a panic, and whatever another thread holds.
        catch_unwind(|| {
            let _outer = OUTER.lock();
            panic!("with the lock");
        })
        .unwrap_err();
        nothing_locked();
        let _held = ALONE.lock();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                nothing_locked();
                drop(OUTER.lock());
            });
        });
        assert_eq!(Ranked::<u8, Outer>::default().into_inner(), 0);
    }

    /// What must not be done, each with what the message says of it.
    #[cfg(debug_assertions)]
    const VIOLATIONS: [(&str, fn()); 8] = [
        ("outer with locks of the classes [1]", || {
            let _inner = INNER.lock();
            drop(OUTER.lock());
        }),
        ("outer with locks of the classes [0]", || {
            let _outer = OUTER.lock();
            drop(OUTER.try_lock());
        }),
        ("alone with locks of the classes [0, 1]", || {
            let _both = (OUTER.lock(), INNER.lock());
            drop(ALONE.lock());
        }),
        ("inner with locks of the classes [2]", || {
            let _alone = ALONE.lock();
            drop(INNER.lock());
        }),
        ("code of others with locks of the classes [0]", || {
            let _outer = OUTER.lock();
            crate::panics::discard(());
        }),
        ("code of others with locks of the classes [1]", || {
            let value = crate::panics::Contained::new(());
            let _inner = INNER.lock();
            drop(value);
        }),
        ("code of others with locks of the classes [0]", || {
            let _outer = OUTER.lock();
            crate::panics::wake(std::task::Waker::noop().clone());
        }),
        ("code of others with locks of the classes [2]", || {
            let _alone = ALONE.lock();
            // Its drop is another case.
            std::mem::forget(crate::panics::CallerWaker::new(std::task::Waker::noop()));
        }),
    ];

    /// None of them is stopped by what stops a panic. Each ends a process of its own.
    #[cfg(debug_assertions)]
    #[test]
    fn a_violation_ends_the_process() {
        for (at, (says, _)) in VIOLATIONS.iter().enumerate() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "lock::tests::the_child_violates_the_order"])
                .args(["--ignored", "--nocapture"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            write!(child.stdin.take().unwrap(), "{at}").unwrap();
            let run = child.wait_with_output().unwrap();
            let err = String::from_utf8_lossy(&run.stderr);
            assert!(
                err.contains(&format!("straumr: {says} held")),
                "{at}: {err}"
            );
            let out = String::from_utf8_lossy(&run.stdout);
            assert!(
                !run.status.success() && !out.contains("test result"),
                "{out}"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    #[ignore = "run in a process of its own by the test that wants to see it end"]
    fn the_child_violates_the_order() {
        let at = std::io::read_to_string(std::io::stdin()).unwrap();
        // It has none if somebody runs all that is ignored.
        let Ok(at) = at.parse::<usize>() else { return };
        let (_, violate) = VIOLATIONS[at];
        crate::panics::contain(violate);
    }

    #[test]
    fn a_wait_ends_as_well_after_a_panic() {
        let signal = Signal::new();
        for lock in [Lock::new(2), poisoned()] {
            let (value, over) = signal.wait_timeout(lock.lock(), Duration::ZERO);
            assert_eq!(*value, 2);
            assert!(over.timed_out());
            let (value, over) =
                signal.wait_timeout_while(value, Duration::from_secs(60), |value| *value == 0);
            assert_eq!(*value, 2);
            assert!(!over.timed_out());
        }
        let lock = poisoned();
        std::thread::scope(|scope| {
            let mut value = lock.lock();
            scope.spawn(|| {
                *lock.lock() = 3;
                signal.notify_all();
                signal.notify_one();
            });
            while *value != 3 {
                value = signal.wait(value);
            }
        });
    }
}
