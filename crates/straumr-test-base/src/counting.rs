//! Allocation measurements for one test thread or a whole test binary.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

#[derive(Debug, Clone, Copy)]
pub struct Measured {
    /// New blocks, as in the bench allocator.
    pub allocations: usize,
    /// Successful resizes, including those in place.
    pub reallocations: usize,
    /// Largest positive net increase above the starting balance.
    pub peak_bytes: usize,
    /// Signed change from successful operations on this thread, regardless of ownership.
    pub net_bytes: i128,
    /// By the power of two that a size reaches.
    sizes: [usize; usize::BITS as usize],
}

impl Default for Measured {
    fn default() -> Self {
        Self {
            allocations: 0,
            reallocations: 0,
            peak_bytes: 0,
            net_bytes: 0,
            sizes: [0; usize::BITS as usize],
        }
    }
}

impl Measured {
    /// Include resizes in budgets so a growing buffer cannot pass a zero-request test.
    pub fn requests(&self) -> usize {
        self.allocations.saturating_add(self.reallocations)
    }

    /// How many requests (including resizes) could hold `bytes`, which is a power of two.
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

/// Net increase for tests that keep all allocations and frees in scope.
/// Use Measured::net_bytes when setup or another thread owns some of the bytes.
pub fn live_bytes() -> usize {
    ACTIVE
        .get()
        .expect("no allocation measurement")
        .net_bytes
        .try_into()
        .expect("negative net allocation balance")
}

pub fn allocation_requests(work: impl FnOnce()) -> usize {
    measure(work).1.requests()
}

fn record(size: usize, old: usize) {
    let _result = ACTIVE.try_with(|active| {
        if let Some(mut count) = active.get() {
            if size != 0 {
                let calls = if old == 0 {
                    &mut count.allocations
                } else {
                    &mut count.reallocations
                };
                *calls = calls.saturating_add(1);
                let bucket = &mut count.sizes[rank(size)];
                *bucket = bucket.saturating_add(1);
            }
            // A test may free buffers it owned before counting started.
            count.net_bytes = count.net_bytes.saturating_add(size as i128 - old as i128);
            count.peak_bytes = count
                .peak_bytes
                .max(usize::try_from(count.net_bytes.max(0)).unwrap_or(usize::MAX));
            active.set(Some(count));
        }
    });
}

fn allocated(result: *mut u8, size: usize, old: usize) -> *mut u8 {
    if !result.is_null() {
        record(size, old);
    }
    result
}

// SAFETY: forward each contract unchanged. The const thread-local has no
// destructor and recording neither allocates nor panics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let result = unsafe { System.alloc(layout) };
        allocated(result, layout.size(), 0)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let result = unsafe { System.alloc_zeroed(layout) };
        allocated(result, layout.size(), 0)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(0, layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let result = unsafe { System.realloc(ptr, layout, size) };
        allocated(result, size, layout.size())
    }
}

/// Process-wide accounting. Run one test per binary. Refuse oversized
/// requests only while testing fallible allocation.
pub struct Heap {
    current: AtomicUsize,
    peak: AtomicUsize,
    allocations: AtomicUsize,
    reallocations: AtomicUsize,
    limit: AtomicUsize,
}

impl Heap {
    pub const fn new() -> Self {
        Self {
            current: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            allocations: AtomicUsize::new(0),
            reallocations: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
        }
    }

    pub fn current(&self) -> usize {
        self.current.load(SeqCst)
    }

    pub fn allocations(&self) -> usize {
        self.allocations.load(SeqCst)
    }

    pub fn reallocations(&self) -> usize {
        self.reallocations.load(SeqCst)
    }

    pub fn requests(&self) -> usize {
        self.allocations().saturating_add(self.reallocations())
    }

    /// Start before spawning workers, while heap activity is quiescent.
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
            let calls = if old == 0 {
                &self.allocations
            } else {
                &self.reallocations
            };
            let _count = calls.fetch_add(1, SeqCst);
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
    // The test-base unit test binary uses the system allocator directly.
    allocation_requests(|| {});
}

#[test]
#[cfg(target_pointer_width = "64")]
fn large_allocations_have_distinct_buckets() {
    let mut measured = Measured::default();
    measured.sizes[rank(1 << 31)] = 1;
    assert_eq!(measured.at_least(1 << 31), 1);
    assert_eq!(measured.at_least(1 << 32), 0);
}

#[test]
fn net_change_includes_frees_from_setup() {
    ACTIVE.set(Some(Measured::default()));
    record(64, 0);
    record(0, 128);
    record(96, 0);
    let measured = ACTIVE.take().unwrap();
    assert_eq!(measured.net_bytes, 32);
    assert_eq!(measured.peak_bytes, 64);
    assert_eq!(measured.allocations, 2);
}

#[test]
fn failed_reallocation_leaves_the_balance_on_the_allocating_thread() {
    ACTIVE.set(Some(Measured::default()));
    record(64, 0);
    assert!(allocated(std::ptr::null_mut(), 128, 64).is_null());
    let freeing = std::thread::spawn(|| {
        ACTIVE.set(Some(Measured::default()));
        record(0, 64);
        ACTIVE.take().unwrap()
    })
    .join()
    .unwrap();
    let allocating = ACTIVE.take().unwrap();
    assert_eq!((allocating.allocations, allocating.net_bytes), (1, 64));
    assert_eq!((freeing.allocations, freeing.net_bytes), (0, -64));
}

#[test]
fn resizing_counts_as_a_request_but_only_the_first_call_makes_a_block() {
    let heap = Heap::new();
    ACTIVE.set(Some(Measured::default()));
    for (size, old) in [(64, 0), (128, 64), (32, 128)] {
        record(size, old);
        heap.added(std::ptr::dangling_mut(), size, old);
    }
    heap.added(std::ptr::null_mut(), 256, 32);
    let measured = ACTIVE.take().unwrap();
    assert_eq!(
        (
            measured.allocations,
            measured.reallocations,
            measured.requests()
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (heap.allocations(), heap.reallocations(), heap.requests()),
        (1, 2, 3)
    );
    assert_eq!(measured.at_least(64), 2);
    assert_eq!((heap.current(), measured.net_bytes), (32, 32));
}
