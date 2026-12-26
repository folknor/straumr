use std::{
    fmt,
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
