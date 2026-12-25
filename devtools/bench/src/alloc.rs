//! The allocator of the `allocations` build recipe (brokkr.d/benches.toml),
//! which counts what the whole process allocates in the window.
//!
//! Only the attribute that installs it depends on the recipe, so every build
//! compiles and lints it, and a timing build runs on the system's allocator
//! with nothing in between.

// Not in the workspace's list of known cfgs: nothing outside this file reads it.
#![expect(
    unexpected_cfgs,
    reason = "passed only by the rustflags of the allocations recipe"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether this build counts.
pub const COUNTING: bool = cfg!(straumr_bench_allocations);

#[cfg_attr(straumr_bench_allocations, global_allocator)]
static ALLOCATOR: Counting = Counting::new();

/// Starts a window on the allocations of the process.
pub fn open_window() {
    ALLOCATOR.with(Totals::open);
}

/// What was allocated since [`open_window`]. The window ends here.
pub fn close_window() -> Allocated {
    ALLOCATOR.with(|totals| totals.window())
}

/// What one window allocated, on all threads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allocated {
    /// New blocks. Growing one is no new block.
    pub allocations: u64,
    /// Blocks that got another size, whether or not they moved.
    pub reallocations: u64,
    /// Bytes asked for. A block that gets another size counts again with all of
    /// the new size, since it may have been copied.
    pub bytes: u64,
    /// The most that was live at one moment, above what was live at the start.
    pub peak_bytes: u64,
    /// What was live at the end less what was live at the start. Below zero if
    /// the window freed more of what setup made than it kept.
    pub retained_bytes: i64,
}

/// The counts since the process started, and the window's start. One lock holds
/// them together, so that no reading sees half of an allocation.
struct Totals {
    allocations: u64,
    reallocations: u64,
    bytes: u64,
    /// Below zero only in between, when a block is freed on another thread
    /// before the one that made it has been counted.
    live: i64,
    peak: i64,
    start: Start,
}

#[derive(Clone, Copy)]
struct Start {
    allocations: u64,
    reallocations: u64,
    bytes: u64,
    live: i64,
}

impl Totals {
    const fn new() -> Self {
        Self {
            allocations: 0,
            reallocations: 0,
            bytes: 0,
            live: 0,
            peak: 0,
            start: Start {
                allocations: 0,
                reallocations: 0,
                bytes: 0,
                live: 0,
            },
        }
    }

    fn added(&mut self, size: usize) {
        self.allocations += 1;
        self.bytes += size as u64;
        self.grow(signed(size));
    }

    fn resized(&mut self, old: usize, new: usize) {
        self.reallocations += 1;
        self.bytes += new as u64;
        self.grow(signed(new) - signed(old));
    }

    fn freed(&mut self, size: usize) {
        self.live -= signed(size);
    }

    fn grow(&mut self, by: i64) {
        self.live += by;
        self.peak = self.peak.max(self.live);
    }

    fn open(&mut self) {
        self.peak = self.live;
        self.start = Start {
            allocations: self.allocations,
            reallocations: self.reallocations,
            bytes: self.bytes,
            live: self.live,
        };
    }

    fn window(&self) -> Allocated {
        Allocated {
            allocations: self.allocations - self.start.allocations,
            reallocations: self.reallocations - self.start.reallocations,
            bytes: self.bytes - self.start.bytes,
            peak_bytes: u64::try_from(self.peak - self.start.live).unwrap_or(0),
            retained_bytes: self.live - self.start.live,
        }
    }
}

/// No block is larger than `isize::MAX`, so this does not saturate.
fn signed(size: usize) -> i64 {
    i64::try_from(size).unwrap_or(i64::MAX)
}

/// The system's allocator, counted. The lock is a spin lock because an allocator
/// must not allocate, which a `Mutex` does on some systems. It is held for a
/// few additions and never while the system allocates.
struct Counting {
    locked: AtomicBool,
    totals: UnsafeCell<Totals>,
}

// SAFETY: `totals` is reached only in `with`, by whoever holds `locked`.
unsafe impl Sync for Counting {}

impl Counting {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            totals: UnsafeCell::new(Totals::new()),
        }
    }

    /// `work` must not allocate.
    fn with<T>(&self, work: impl FnOnce(&mut Totals) -> T) -> T {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::thread::yield_now();
        }
        // SAFETY: the lock is held, and nobody else has a reference without it.
        let result = work(unsafe { &mut *self.totals.get() });
        self.locked.store(false, Ordering::Release);
        result
    }
}

// SAFETY: every call goes to the system's allocator unchanged, and so does its
// result. Counting neither allocates nor unwinds.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.with(|totals| totals.added(layout.size()));
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.with(|totals| totals.added(layout.size()));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) };
        self.with(|totals| totals.freed(layout.size()));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let moved = unsafe { System.realloc(ptr, layout, size) };
        if !moved.is_null() {
            self.with(|totals| totals.resized(layout.size(), size));
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An allocator of its own, since the other tests of this binary allocate.
    #[test]
    fn a_window_counts_what_happens_in_it() {
        let heap = Counting::new();
        let layout = |size| Layout::from_size_align(size, 8).unwrap();
        // SAFETY: each block is freed once, with the layout it has by then.
        unsafe {
            let before = heap.alloc(layout(1000));
            let kept = heap.alloc(layout(10));
            heap.with(Totals::open);
            heap.dealloc(before, layout(1000));
            assert_eq!(
                heap.with(|totals| totals.window()),
                Allocated {
                    retained_bytes: -1000,
                    ..Allocated::default()
                }
            );
            let a = heap.alloc_zeroed(layout(1200));
            let a = heap.realloc(a, layout(1200), 1500);
            heap.dealloc(a, layout(1500));
            let window = heap.with(|totals| totals.window());
            assert_eq!(
                window,
                Allocated {
                    allocations: 1,
                    reallocations: 1,
                    bytes: 2700,
                    peak_bytes: 500,
                    retained_bytes: -1000,
                }
            );
            // Another window knows nothing of the last one's peak.
            heap.with(Totals::open);
            assert_eq!(heap.with(|totals| totals.window()), Allocated::default());
            heap.dealloc(kept, layout(10));
        }
    }

    #[test]
    fn threads_are_counted_together() {
        let heap = Counting::new();
        let layout = Layout::from_size_align(16, 8).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..1000 {
                        // SAFETY: freed at once with the same layout.
                        unsafe { heap.dealloc(heap.alloc(layout), layout) };
                    }
                });
            }
        });
        let window = heap.with(|totals| totals.window());
        assert_eq!((window.allocations, window.bytes), (4000, 64_000));
        assert_eq!(window.retained_bytes, 0);
    }
}
