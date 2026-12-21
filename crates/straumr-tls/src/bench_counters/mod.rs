//! Event counters for the benchmark instruments' evidence arms, compiled
//! only under `straumr_bench_counters`, so a timing build carries none of
//! them. Each site adds once per call, with an amount it accumulated
//! locally, never inside an inner loop; the instrument reads the totals
//! after its workers have finished.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub mod crypto;
pub mod pki;

/// One event total.
pub struct Counter(AtomicU64);

impl Counter {
    /// A counter at zero.
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Adds `n`.
    #[inline]
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }

    /// The total so far.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}
