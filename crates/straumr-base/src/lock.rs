#[cfg(debug_assertions)]
use std::any::TypeId;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    fmt,
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::{Condvar, Mutex, MutexGuard, PoisonError, TryLockError, WaitTimeoutResult},
    time::{Duration, Instant},
};

/// What only whoever has it alone can get at. A shared reference gives nothing, so one can go to
/// another thread whatever `T` is, and nobody waits for anything.
///
/// It is for a value that is `Send` and no more, in a type that has to be `Sync` though all its
/// calls take `&mut self`.
pub struct Exclusive<T>(Mutex<T>);

impl<T> Exclusive<T> {
    pub const fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    // Nobody locks it, so it is never poisoned.
    pub fn get_mut(&mut self) -> &mut T {
        self.0.get_mut().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn into_inner(self) -> T {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T> fmt::Debug for Exclusive<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Exclusive(..)")
    }
}

/// A mutex that does not pass on that somebody panicked with it. Whoever locks something outside
/// of here has a [`Ranked`] one.
struct Lock<T>(Mutex<T>);

impl<T> Lock<T> {
    const fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    fn into_inner(self) -> T {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` if somebody has it.
    fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        match self.0.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

/// The locks of one crate, by the type that [`lock_classes!`](crate::lock_classes) makes for it.
pub trait Locks: 'static {
    /// The name of the crate.
    const OF: &'static str;
}

/// A class of locks, and which others a thread may hold when it takes one of this class. A crate
/// declares all of its classes in one place, with [`lock_classes!`](crate::lock_classes).
pub trait Rank {
    /// The crate, whose classes alone can be held.
    type Of: Locks;
    const NAME: &'static str;
    /// One bit, that of no other class of the crate.
    const BIT: u32;
    /// The bits of all classes of which one may be held, not only of the last that was taken. They
    /// are all lower than [`Self::BIT`], so no order that is declared has a cycle, and nobody
    /// takes two locks of one class.
    const UNDER: u32;
}

/// Declares all locks of a crate, in its `locks.rs`: a class for each, the type of the lock, and
/// all classes of which one may be held when it is taken. Those come first.
///
/// That list is what the crate does, and not all that would be free of a deadlock: a new way to
/// take two locks at a time is to be thought about, and written down there. A lock of another
/// crate cannot be on it, so nobody calls what takes one with a lock held.
#[doc(hidden)]
#[macro_export]
macro_rules! lock_classes {
    ($($(#[$about:meta])* $class:ident: $lock:ident
        under [$($(#[$held_if:meta])* $held:ident),*];)*) => {
        /// For a bit that no other class has.
        #[derive(Clone, Copy)]
        enum Number {
            $($(#[$about])* $class,)*
        }
        /// All of these together.
        pub(crate) enum Own {}
        impl $crate::Locks for Own {
            const OF: &'static str = env!("CARGO_PKG_NAME");
        }
        $(
            $(#[$about])*
            pub(crate) enum $class {}
            $(#[$about])*
            impl $crate::Rank for $class {
                type Of = Own;
                const NAME: &'static str = stringify!($class);
                const BIT: u32 = 1 << Number::$class as u32;
                const UNDER: u32 = {
                    let bits = 0;
                    $(
                        $(#[$held_if])*
                        let bits = bits | <$held as $crate::Rank>::BIT;
                    )*
                    bits
                };
            }
            $(#[$about])*
            pub(crate) type $lock<T> = $crate::Ranked<T, $class>;
        )*
    };
}

/// A mutex with a place in the order in which locks are taken, which does not pass on that
/// somebody panicked with it.
///
/// Nearly every lock in these crates guards something that is right after each statement, or is
/// held for nothing that can panic. A poisoned one would then turn one panic into one of
/// everybody who comes after it, or into an error that says nothing. A place where that does not
/// hold uses the mutex of the standard library, and says there what a panic leaves behind and what
/// is done about it.
///
/// With debug assertions, a lock that is taken out of order ends the process, and so does code of
/// others that is run with one held: see [`nothing_locked`]. It is no panic, since many places
/// stop one: a test would go on and pass. Every build checks the identity on a [`Signal`] wait.
pub struct Ranked<T, R: Rank> {
    lock: Lock<T>,
    identity: Identity,
    rank: PhantomData<fn() -> R>,
}

impl<T, R: Rank> Ranked<T, R> {
    const ORDERED: () = assert!(
        R::BIT.is_power_of_two() && R::UNDER < R::BIT,
        "a class of locks has one bit, and comes after all that may be held with it"
    );

    pub const fn new(value: T) -> Self {
        let () = Self::ORDERED;
        Self::of(Lock::new(value))
    }

    const fn of(lock: Lock<T>) -> Self {
        Self {
            lock,
            identity: Identity::new(),
            rank: PhantomData,
        }
    }

    pub fn into_inner(self) -> T {
        self.lock.into_inner()
    }

    #[track_caller]
    pub fn lock(&self) -> RankedGuard<'_, T> {
        order::check::<R>();
        RankedGuard {
            guard: self.lock.lock(),
            identity: &self.identity,
            entered: Entered::new::<R>(),
        }
    }

    /// `None` if somebody has it. The order is the same as for [`Self::lock`], so this thread must
    /// not be the one.
    #[track_caller]
    pub fn try_lock(&self) -> Option<RankedGuard<'_, T>> {
        order::check::<R>();
        Some(RankedGuard {
            guard: self.lock.try_lock()?,
            identity: &self.identity,
            entered: Entered::new::<R>(),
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
    identity: &'a Identity,
    entered: Entered,
}

impl<'a, T> RankedGuard<'a, T> {
    /// Give the lock to `wait`, which gives it back.
    fn lend<R>(self, wait: impl FnOnce(MutexGuard<'a, T>) -> (MutexGuard<'a, T>, R)) -> (Self, R) {
        let (guard, result) = wait(self.guard);
        (Self { guard, ..self }, result)
    }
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

/// Code of others is about to run: a waker, a clock, a logger, a reader, a connector, or the drop
/// of any of them or of an error's cause. It can do anything, also come back for a lock that this
/// thread holds. So this ends the process if that is a [`Ranked`] one of any crate, with debug
/// assertions.
#[track_caller]
pub fn nothing_locked() {
    order::nothing();
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct LockId(u64);

/// Which lock it is, wherever it is moved to. Another one in its place has another number. Zero
/// until somebody asks.
#[derive(Debug, Default)]
struct Identity(AtomicU64);

impl Identity {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// What it is, and `number` from now on if it was nothing. Only the one value counts, and
    /// nothing is told with it.
    fn settle(&self, number: LockId) -> LockId {
        let settled = self
            .0
            .compare_exchange(0, number.0, Ordering::Relaxed, Ordering::Relaxed);
        settled.map_or_else(LockId, |_| number)
    }

    fn number(&self) -> LockId {
        static LAST: crate::ids::Numbers = crate::ids::Numbers::new();
        match self.0.load(Ordering::Relaxed) {
            0 => {
                // A panic hook could itself ask for a lock identity.
                let id = LAST.issue_or_abort();
                self.settle(LockId(id.get()))
            }
            number => LockId(number),
        }
    }
}

/// That a lock is held, until this is dropped, in whatever order.
struct Entered {
    #[cfg(debug_assertions)]
    bit: u32,
}

#[cfg(debug_assertions)]
impl Entered {
    fn new<R: Rank>() -> Self {
        order::HELD.with(|held| {
            held.bits.set(held.bits.get() | R::BIT);
            held.of.set((TypeId::of::<R::Of>, R::Of::OF));
            held.names[R::BIT.trailing_zeros() as usize].set(R::NAME);
        });
        Self { bit: R::BIT }
    }

    /// The thread is about to sleep, and nobody gets what else it holds meanwhile.
    #[track_caller]
    fn alone(&self) {
        let at = std::panic::Location::caller();
        order::HELD.with(|held| {
            if held.bits.get() != self.bit {
                order::violated("a wait", held, at);
            }
        });
    }
}

#[cfg(debug_assertions)]
impl Drop for Entered {
    fn drop(&mut self) {
        order::HELD.with(|held| held.bits.set(held.bits.get() & !self.bit));
    }
}

#[cfg(not(debug_assertions))]
impl Entered {
    fn new<R: Rank>() -> Self {
        Self {}
    }
    fn alone(&self) {}
}

#[cfg(debug_assertions)]
mod order;

#[cfg(not(debug_assertions))]
mod order {
    pub(super) fn check<R: super::Rank>() {}
    pub(super) fn nothing() {}
}

/// The condition variable for a [`Ranked`]. That one is all that the thread may hold as it waits.
///
/// It belongs to the first lock that anybody waits with, for as long as it is there. On macOS, among
/// others, the standard library panics at a wait with a second one. A mismatch ends the process
/// on every system in every build.
#[derive(Debug, Default)]
pub struct Signal {
    condvar: Condvar,
    /// That of its lock, once somebody has waited.
    of: Identity,
}

impl Signal {
    pub const fn new() -> Self {
        Self {
            condvar: Condvar::new(),
            of: Identity::new(),
        }
    }

    /// Before every wait, also one that ends at once.
    #[track_caller]
    fn check<T>(&self, held: &RankedGuard<'_, T>) {
        held.entered.alone();
        {
            let number = held.identity.number();
            if self.of.settle(number) != number {
                #[cfg(not(debug_assertions))]
                std::process::abort();
                #[cfg(debug_assertions)]
                {
                    let at = std::panic::Location::caller();
                    order::HELD.with(|held| {
                        order::violated("a wait on the signal of another lock", held, at)
                    });
                }
            }
        }
    }

    pub fn notify_one(&self) {
        self.condvar.notify_one();
    }

    pub fn notify_all(&self) {
        self.condvar.notify_all();
    }

    #[track_caller]
    pub fn wait<'a, T>(&self, held: RankedGuard<'a, T>) -> RankedGuard<'a, T> {
        self.check(&held);
        let wait = |guard| {
            let waited = self.condvar.wait(guard);
            (waited.unwrap_or_else(PoisonError::into_inner), ())
        };
        held.lend(wait).0
    }

    #[track_caller]
    pub fn wait_timeout<'a, T>(
        &self,
        held: RankedGuard<'a, T>,
        timeout: Duration,
    ) -> (RankedGuard<'a, T>, WaitTimeoutResult) {
        self.check(&held);
        held.lend(|guard| {
            // real-time: whoever calls this has the reason.
            let waited = self.condvar.wait_timeout(guard, timeout);
            waited.unwrap_or_else(PoisonError::into_inner)
        })
    }

    /// Wait while `condition` holds, for `timeout` at most. It is asked with the lock held. True if
    /// it still holds, and the time is up.
    ///
    /// The method of the same name in the standard library comes back from the first wake if the
    /// lock is poisoned, whatever the condition says.
    #[track_caller]
    pub fn wait_timeout_while<'a, T>(
        &self,
        mut held: RankedGuard<'a, T>,
        timeout: Duration,
        mut condition: impl FnMut(&mut T) -> bool,
    ) -> (RankedGuard<'a, T>, bool) {
        self.check(&held);
        // real-time: as above.
        let start = Instant::now();
        while condition(&mut held) {
            // real-time: as above.
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return (held, true);
            }
            // real-time: as above.
            held = self.wait_timeout(held, left).0;
        }
        (held, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    #[cfg(debug_assertions)]
    use straumr_test_wait::child;
    use straumr_test_wait::{patience, watched};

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
        let lock = poisoned();
        assert_eq!(*lock.lock(), 2);
        assert_eq!(*lock.try_lock().unwrap(), 2);
        assert_eq!(lock.into_inner(), 2);
    }

    #[test]
    fn what_one_has_alone_can_be_shared_and_shows_nothing() {
        struct Foreign(std::cell::Cell<u8>);
        fn shared<T: Sync>(_: &T) {}
        let mut alone = Exclusive::new(Foreign(std::cell::Cell::new(1)));
        shared(&alone);
        alone.get_mut().0.set(2);
        assert_eq!(format!("{alone:?}"), "Exclusive(..)");
        assert_eq!(alone.into_inner().0.get(), 2);
    }

    #[test]
    fn a_lock_that_is_held_is_not_had_twice() {
        for lock in [Lock::new(2), poisoned()] {
            let held = lock.lock();
            assert!(lock.try_lock().is_none());
            drop(held);
            assert!(lock.try_lock().is_some());
        }
    }

    /// Their bits are those of the ones that the tests have.
    mod other {
        crate::lock_classes! {
            /// Of another crate.
            Stranger: StrangerLock under [];
        }
    }
    use other::StrangerLock;
    crate::lock_classes! {
        /// The first.
        Outer: OuterLock under [];
        /// The second.
        Inner: InnerLock under [Outer];
        /// Under nothing, though it comes after the others.
        Alone: AloneLock under [];
    }
    static OUTER: OuterLock<u8> = Ranked::new(1);
    static INNER: InnerLock<u8> = Ranked::new(2);
    static ALONE: AloneLock<u8> = Ranked::new(3);
    static STRANGER: StrangerLock<u8> = Ranked::new(4);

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
        assert_eq!(OuterLock::<u8>::default().into_inner(), 0);
    }

    /// What must not be done, each with what the message says of it.
    #[cfg(debug_assertions)]
    const FIRST_LOCK: u32 = line!() + 5;
    #[cfg(debug_assertions)]
    const VIOLATIONS: [(&str, &str, fn()); 15] = [
        ("Outer of straumr-base", "Inner", || {
            let _inner = INNER.lock();
            drop(OUTER.lock());
        }),
        ("Outer of straumr-base", "Outer", || {
            let _outer = OUTER.lock();
            drop(OUTER.try_lock());
        }),
        ("Alone of straumr-base", "Outer, Inner", || {
            let _both = (OUTER.lock(), INNER.lock());
            drop(ALONE.lock());
        }),
        ("Inner of straumr-base", "Alone", || {
            let _alone = ALONE.lock();
            drop(INNER.lock());
        }),
        // Nobody could say that it may be, though its number would do.
        ("Inner of straumr-base", "Stranger", || {
            let _stranger = STRANGER.lock();
            drop(INNER.lock());
        }),
        ("Stranger of straumr-base", "Inner", || {
            let _inner = INNER.lock();
            drop(STRANGER.lock());
        }),
        ("a wait", "Outer, Inner", || {
            let _outer = OUTER.lock();
            drop(Signal::new().wait_timeout(INNER.lock(), Duration::ZERO));
        }),
        // Also if they are of one class, and one after the other in the same place.
        ("a wait on the signal of another lock", "Outer", || {
            let signal = Signal::new();
            for lock in [1, 2].map(OuterLock::new) {
                drop(signal.wait_timeout(lock.lock(), Duration::ZERO));
            }
        }),
        ("code of others", "Stranger", || {
            let _stranger = STRANGER.lock();
            nothing_locked();
        }),
        ("code of others", "Outer", || {
            let _outer = OUTER.lock();
            crate::panics::discard(());
        }),
        ("code of others", "Outer", || {
            let cause = crate::IoCause::from(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "custom",
            ));
            let _outer = OUTER.lock();
            drop(cause);
        }),
        ("code of others", "Outer", || {
            let value = crate::Shared::new(std::sync::Arc::new(()));
            let _outer = OUTER.lock();
            drop(value.clone());
        }),
        ("code of others", "Inner", || {
            let value = crate::panics::Contained::new(());
            let _inner = INNER.lock();
            drop(value);
        }),
        ("code of others", "Outer", || {
            let _outer = OUTER.lock();
            crate::wakers::wake(std::task::Waker::noop().clone());
        }),
        ("code of others", "Alone", || {
            let _alone = ALONE.lock();
            // Its drop is another case.
            std::mem::forget(crate::wakers::CallerWaker::new(std::task::Waker::noop()));
        }),
    ];

    /// None of them is stopped by what stops a panic. Each ends a process of its own.
    #[cfg(debug_assertions)]
    #[test]
    fn a_violation_ends_the_process_even_without_output() {
        let mut command = child::Case::new(VIOLATION, "closed").command();
        command.ignored();
        let run = command.observe(patience(), child::Ends::Dies);
        assert!(!run.status.success());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_violation_ends_the_process() {
        for (at, (next, held, _)) in VIOLATIONS.iter().enumerate() {
            let case = at.to_string();
            let mut command = child::Case::new(VIOLATION, &case).command();
            command.ignored();
            let run = command.observe(patience(), child::Ends::Dies);
            let err = String::from_utf8_lossy(&run.stderr);
            assert!(
                err.contains(&format!(
                    "straumr: {next} with a lock held: {held} of straumr-base\n"
                )),
                "{at}: {err}"
            );
            if at == 0 {
                assert!(
                    err.contains(&format!("at {}:{FIRST_LOCK}:", file!())),
                    "{err}"
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(run.status.signal(), Some(6), "expected SIGABRT");
            }
            #[cfg(not(unix))]
            assert!(!run.status.success());
        }
    }

    #[cfg(debug_assertions)]
    const VIOLATION: &str = "lock::tests::the_child_violates_the_order";

    #[cfg(debug_assertions)]
    #[test]
    #[ignore = "run in a process of its own by the test that wants to see it end"]
    fn the_child_violates_the_order() {
        let Some(entered) = child::enter_selected(VIOLATION) else {
            return;
        };
        let case = entered.id();
        if case == "closed" {
            struct Closed;
            impl std::io::Write for Closed {
                fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                    Err(std::io::ErrorKind::BrokenPipe.into())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            order::end(Closed, b"test");
        }
        let at: usize = case.parse().unwrap();
        let (.., violate) = VIOLATIONS[at];
        crate::panics::contain(violate);
    }

    #[test]
    fn signal_identity_survives_a_move() {
        let lock = OuterLock::new(0);
        let signal = Signal::new();
        drop(signal.wait_timeout(lock.lock(), Duration::ZERO));
        let moved = Box::new((signal, lock));
        drop(moved.0.wait_timeout(moved.1.lock(), Duration::ZERO));
        assert_ne!(
            moved.1.identity.number(),
            OuterLock::new(0).identity.number()
        );
    }

    #[test]
    fn a_wait_ends_as_well_after_a_panic() {
        watched(patience(), || {
            for lock in [Lock::new(2), poisoned()].map(OuterLock::of) {
                let signal = Signal::new();
                let (value, over) = signal.wait_timeout(lock.lock(), Duration::ZERO);
                assert_eq!(*value, 2);
                assert!(over.timed_out());
                let (value, over) =
                    signal.wait_timeout_while(value, patience(), |value| *value == 0);
                assert_eq!(*value, 2);
                assert!(!over);
                // A wake does not end it while the condition holds. Nobody else gets the lock but in a wait.
                let short = Duration::from_millis(100);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        let mut value = lock.lock();
                        *value = 3;
                        signal.notify_all();
                    });
                    let mut value = value;
                    while *value != 3 {
                        let start = Instant::now();
                        let waited = signal.wait_timeout_while(value, short, |_| true);
                        assert!(waited.1 && start.elapsed() >= short);
                        value = waited.0;
                    }
                });
                // Both are the same ones wherever they are.
                let moved = Box::new((signal, lock));
                let (value, _) = moved.0.wait_timeout(moved.1.lock(), Duration::ZERO);
                assert_eq!(*value, 3);
            }
            let signal = Signal::new();
            let lock = OuterLock::of(poisoned());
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
        });
    }
}
