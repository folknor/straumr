//! Event counters for the benchmark instruments' evidence arms, compiled
//! only under `straumr_bench_counters`, so a timing build carries none of
//! them. Each site adds once per call, with an amount it accumulated
//! locally, never inside an inner loop. The instrument reads [`all`] before
//! and after its window and reports the difference.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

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

/// Calls to `Decoder::feed`.
pub static DECODER_FEEDS: Counter = Counter::new();
/// Bytes those calls were given: with the feeds, the mean read size the
/// driver handed the decoder.
pub static DECODER_FED_BYTES: Counter = Counter::new();
/// Feeds that dropped a consumed prefix with nothing after it, which moves
/// no bytes.
pub static DECODER_ZERO_SURVIVOR_DRAINS: Counter = Counter::new();
/// Feeds that dropped a consumed prefix and moved the bytes after it to the
/// front of the buffer.
pub static DECODER_COMPACTIONS: Counter = Counter::new();
/// The bytes those compactions moved.
pub static DECODER_SURVIVING_BYTES_MOVED: Counter = Counter::new();

/// Reads the blocking driver's stderr worker made.
pub static STDERR_READS: Counter = Counter::new();
/// Of those, the ones that found nothing to read (`WouldBlock`).
pub static STDERR_WOULD_BLOCK: Counter = Counter::new();
/// Waits between reads that ran to their timeout.
pub static STDERR_WAITS_TIMED_OUT: Counter = Counter::new();
/// Waits that returned before their timeout: a notification, or a spurious
/// wake-up, which the condition variable does not tell apart.
pub static STDERR_WAITS_RETURNED: Counter = Counter::new();

/// Counts one `Decoder::feed` of `fed` bytes, given the decoder's buffer
/// length and consumed prefix as the call found them.
#[inline]
pub(crate) fn decoder_feed(start: usize, len: usize, fed: usize) {
    DECODER_FEEDS.add(1);
    DECODER_FED_BYTES.add(fed as u64);
    if start > 0 {
        let survivors = len - start;
        if survivors == 0 {
            DECODER_ZERO_SURVIVOR_DRAINS.add(1);
        } else {
            DECODER_COMPACTIONS.add(1);
            DECODER_SURVIVING_BYTES_MOVED.add(survivors as u64);
        }
    }
}

/// What the stderr worker counted since it last published.
#[derive(Default)]
pub(crate) struct StderrTally {
    pub(crate) reads: u64,
    pub(crate) would_block: u64,
    pub(crate) timed_out: u64,
    pub(crate) returned: u64,
}

impl StderrTally {
    /// Adds the tally to the totals and starts again. The worker calls it
    /// where it is awake anyway, so publishing adds no wake-up.
    pub(crate) fn publish(&mut self) {
        STDERR_READS.add(std::mem::replace(&mut self.reads, 0));
        STDERR_WOULD_BLOCK.add(std::mem::replace(&mut self.would_block, 0));
        STDERR_WAITS_TIMED_OUT.add(std::mem::replace(&mut self.timed_out, 0));
        STDERR_WAITS_RETURNED.add(std::mem::replace(&mut self.returned, 0));
    }
}

impl Drop for StderrTally {
    fn drop(&mut self) {
        self.publish();
    }
}

/// Every counter, by the key the instrument reports it under.
#[must_use]
pub fn all() -> [(&'static str, u64); 9] {
    [
        ("decoder_feeds", DECODER_FEEDS.get()),
        ("decoder_fed_bytes", DECODER_FED_BYTES.get()),
        ("decoder_zero_survivor_drains", DECODER_ZERO_SURVIVOR_DRAINS.get()),
        ("decoder_compactions", DECODER_COMPACTIONS.get()),
        ("decoder_surviving_bytes_moved", DECODER_SURVIVING_BYTES_MOVED.get()),
        ("stderr_reads", STDERR_READS.get()),
        ("stderr_would_block", STDERR_WOULD_BLOCK.get()),
        ("stderr_waits_timed_out", STDERR_WAITS_TIMED_OUT.get()),
        ("stderr_waits_returned", STDERR_WAITS_RETURNED.get()),
    ]
}
