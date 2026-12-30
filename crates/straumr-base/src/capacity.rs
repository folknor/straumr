//! Try-only admission. Returning a place never wakes a waiter or calls user code.
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// A nonblocking count of work in progress. No admission queue.
#[derive(Debug)]
pub struct Capacity {
    used: AtomicUsize,
    limit: AtomicUsize,
}

/// The limit at the time the request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    pub limit: usize,
}

/// A charge against a borrowed pool or one owned by the worker.
#[derive(Debug)]
#[must_use]
pub struct Permit<T: std::ops::Deref<Target = Capacity>>(T);
impl<T: std::ops::Deref<Target = Capacity>> Drop for Permit<T> {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Release);
    }
}

/// A place shared by several workers until the last one finishes.
pub type Lease = Arc<Permit<&'static Capacity>>;

impl Capacity {
    pub const fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
        }
    }
    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }
    /// Affects subsequent admissions. Existing permits remain valid.
    pub fn set_limit(&self, limit: usize) {
        self.limit.store(limit, Ordering::Relaxed);
    }
    fn charge(&self) -> Result<(), Full> {
        let limit = self.limit();
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < limit).then(|| used + 1)
            })
            .map(drop)
            .map_err(|_| Full { limit })
    }
    pub fn take(&self) -> Result<Permit<&Self>, Full> {
        self.charge()?;
        Ok(Permit(self))
    }
    pub fn take_owned(self: &Arc<Self>) -> Result<Permit<Arc<Self>>, Full> {
        self.charge()?;
        Ok(Permit(Arc::clone(self)))
    }
    pub fn reserve(&'static self) -> Result<Lease, Full> {
        self.take().map(Arc::new)
    }
}

#[test]
fn only_the_last_holder_returns_a_place() {
    static ONE: Capacity = Capacity::new(1);
    let first = ONE.reserve().unwrap();
    let other = Arc::clone(&first);
    drop(first);
    assert_eq!(ONE.take().unwrap_err(), Full { limit: 1 });
    drop(other);
    drop(ONE.take().unwrap());
    let pool = Arc::new(Capacity::new(2));
    let held = pool.take_owned().unwrap();
    pool.set_limit(1);
    assert_eq!(pool.take().unwrap_err(), Full { limit: 1 });
    drop(held);
    drop(pool.take().unwrap());
}
