//! Allocation measurements for one test thread or a whole test binary.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

#[derive(Debug, Clone, Copy)]
pub struct Measured {
    pub allocations: usize,
    pub peak_bytes: usize,
    live: usize,
    /// By the power of two that a size reaches.
    sizes: [usize; usize::BITS as usize],
}

impl Default for Measured {
    fn default() -> Self {
        Self {
            allocations: 0,
            peak_bytes: 0,
            live: 0,
            sizes: [0; usize::BITS as usize],
        }
    }
}

impl Measured {
    /// How many allocations could hold `bytes`, which is a power of two.
    pub fn at_least(&self, bytes: usize) -> usize {
        assert!(bytes.is_power_of_two());
        self.sizes[rank(bytes)..].iter().sum()
    }
}

fn rank(bytes: usize) -> usize {
    bytes.checked_ilog2().unwrap_or(0) as usize
}

thread_local! {
    static ACTIVE: Cell<Option<Measured>> = const { Cell::new(None) };
}

/// Install as the global allocator for tests using `measure`.
pub struct Counting;

pub fn measure<T>(work: impl FnOnce() -> T) -> (T, Measured) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ACTIVE.set(None);
        }
    }

    assert!(ACTIVE.get().is_none(), "nested allocation measurement");
    ACTIVE.set(Some(Measured::default()));
    let _reset = Reset;
    // A missing global allocator would make every zero-allocation assertion pass.
    drop(std::hint::black_box(Box::new(0u8)));
    let control = ACTIVE.replace(Some(Measured::default())).unwrap();
    assert_ne!(
        control.allocations, 0,
        "install Counting as global allocator"
    );
    let value = work();
    (value, ACTIVE.get().unwrap())
}

/// The bytes allocated and not yet freed since the measurement under way began.
pub fn live_bytes() -> usize {
    ACTIVE.get().expect("no allocation measurement").live
}

pub fn allocations(work: impl FnOnce()) -> usize {
    measure(work).1.allocations
}

fn record(size: usize, old: usize) {
    let _result = ACTIVE.try_with(|active| {
        if let Some(mut count) = active.get() {
            if size != 0 {
                count.allocations = count.allocations.saturating_add(1);
                let bucket = &mut count.sizes[rank(size)];
                *bucket = bucket.saturating_add(1);
            }
            // A test may free buffers it owned before counting started.
            count.live = count.live.saturating_add(size).saturating_sub(old);
            count.peak_bytes = count.peak_bytes.max(count.live);
            active.set(Some(count));
        }
    });
}

// SAFETY: forward each contract unchanged. The const thread-local has no
// destructor and recording neither allocates nor panics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size(), 0);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size(), 0);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(0, layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size, layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

/// Process-wide accounting. Run one test per binary. Refuse oversized
/// requests only while testing fallible allocation.
pub struct Heap {
    current: AtomicUsize,
    peak: AtomicUsize,
    count: AtomicUsize,
    limit: AtomicUsize,
}

impl Heap {
    pub const fn new() -> Self {
        Self {
            current: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            count: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
        }
    }

    pub fn current(&self) -> usize {
        self.current.load(SeqCst)
    }

    pub fn allocations(&self) -> usize {
        self.count.load(SeqCst)
    }

    pub fn begin(&self) -> usize {
        let base = self.current();
        self.peak.store(base, SeqCst);
        base
    }

    pub fn peak_since(&self, base: usize) -> usize {
        self.peak.load(SeqCst).saturating_sub(base)
    }

    pub fn fail_above(&self, bytes: usize) {
        self.limit.store(bytes, SeqCst);
    }

    fn added(&self, ptr: *mut u8, size: usize, old: usize) {
        if !ptr.is_null() {
            let delta = size.wrapping_sub(old);
            let now = self.current.fetch_add(delta, SeqCst).wrapping_add(delta);
            let _peak = self.peak.fetch_max(now, SeqCst);
            let _count = self.count.fetch_add(1, SeqCst);
        }
    }
}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: refusal returns null without touching the original allocation.
// Only successful calls change the counters. Atomic operations cannot unwind.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > self.limit.load(SeqCst) {
            return core::ptr::null_mut();
        }
        // SAFETY: forwarded unchanged.
        let ptr = unsafe { System.alloc(layout) };
        self.added(ptr, layout.size(), 0);
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) };
        let _old = self.current.fetch_sub(layout.size(), SeqCst);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if size > self.limit.load(SeqCst) {
            return core::ptr::null_mut();
        }
        // SAFETY: forwarded unchanged.
        let result = unsafe { System.realloc(ptr, layout, size) };
        self.added(result, size, layout.size());
        result
    }
}

#[test]
#[should_panic(expected = "install Counting as global allocator")]
fn an_unobserved_allocation_is_not_a_zero_count() {
    // The test-support unit test binary uses the system allocator directly.
    allocations(|| {});
}

#[test]
#[cfg(target_pointer_width = "64")]
fn large_allocations_have_distinct_buckets() {
    let mut measured = Measured::default();
    measured.sizes[rank(1 << 31)] = 1;
    assert_eq!(measured.at_least(1 << 31), 1);
    assert_eq!(measured.at_least(1 << 32), 0);
}
