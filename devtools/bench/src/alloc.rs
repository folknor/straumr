//! The allocator of the `allocations` build recipe (brokkr.d/benches.toml),
//! which counts what the whole process allocates in the window.
//!
//! Only the attribute that installs it depends on the recipe, so every build
//! compiles and lints it, and a timing build runs on the system's allocator
//! with nothing in between.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether this build counts.
pub const COUNTING: bool = cfg!(straumr_bench_allocations);

#[cfg_attr(straumr_bench_allocations, global_allocator)]
static ALLOCATOR: Counting = Counting::new();

/// Only the owner may reset the baseline. Dropping it also cancels an
/// unfinished window on an early error.
pub struct Window(&'static Counting);

impl Window {
    pub fn open() -> Self {
        Self::begin(&ALLOCATOR).expect("overlapping allocation windows")
    }

    fn begin(heap: &'static Counting) -> Option<Self> {
        heap.measuring
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let owner = Self(heap);
        heap.with(Totals::open);
        Some(owner)
    }

    /// Repeated readings (server idle) share a baseline. Copy the frozen
    /// buckets after sampling so the copy's storage is outside the reading.
    pub fn sample(&self) -> (Allocated, Sizes) {
        let totals = self.0.with(Totals::close);
        let mut found = Vec::with_capacity(SIZES);
        self.0
            .with(|t| found.extend(t.sizes.iter().filter(|of| of.size > 0).copied()));
        (totals, Sizes(found))
    }

    pub fn close(self) -> (Allocated, Sizes) {
        self.sample()
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.0.measuring.store(false, Ordering::Release);
    }
}

/// Blocks by size, as they were when a window was closed.
pub struct Sizes(Vec<Size>);
impl Sizes {
    /// What the window has made, with those that weigh most first: `SIZE*COUNT`, with commas.
    /// Unclassified sizes and classified sizes beyond the display limit
    /// have separate block counts and never participate in the ranking.
    pub fn made(&self) -> String {
        self.list(|of| of.closed.0)
    }
    /// The same for how many more are live than when it was opened. A count can be negative.
    #[cfg(any(target_os = "linux", test))]
    pub fn live(&self) -> String {
        self.list(|of| of.closed.1)
    }
    fn list(&self, count: impl Fn(&Size) -> i64) -> String {
        let weight = |of: &Size| signed(of.size).saturating_mul(count(of)).unsigned_abs();
        let mut listed: Vec<_> = self
            .0
            .iter()
            .filter(|of| of.size != OTHERS && count(of) != 0)
            .collect();
        listed.sort_by_key(|of| std::cmp::Reverse((weight(of), of.size)));
        let mut entries: Vec<_> = listed
            .iter()
            .take(LISTED)
            .map(|of| format!("{}*{}", of.size, count(of)))
            .collect();
        if listed.len() > LISTED {
            let omitted: i64 = listed.iter().skip(LISTED).map(|of| count(of)).sum();
            entries.push(format!("omitted*{omitted}"));
        }
        if let Some(other) = self.0.iter().find(|of| of.size == OTHERS && count(of) != 0) {
            entries.push(format!("overflow*{}", count(other)));
        }
        entries.join(",")
    }
}

/// Have the system's allocator give back every page that has nothing in it. False if it is
/// none that can be asked.
#[cfg(target_os = "linux")]
pub fn trim() -> bool {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: that of glibc, which any thread may call at any time.
        unsafe extern "C" {
            safe fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        let _gave_any = malloc_trim(0);
        true
    }
    #[cfg(not(target_env = "gnu"))]
    false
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

/// How many sizes there is room for, a power of two, and how many of them are listed.
const SIZES: usize = 1 << 12;
const LISTED: usize = 32;
/// The size of a place that counts all blocks for which there was none.
const OTHERS: usize = usize::MAX;

/// The blocks of one size.
#[derive(Clone, Copy)]
struct Size {
    /// Zero in a place that is free. No block has it.
    size: usize,
    /// Since the window was opened, and how many are live.
    made: i64,
    live: i64,
    /// How many were live when it was opened.
    start: i64,
    /// What was made and what is more, when it was closed.
    closed: (i64, i64),
}
impl Size {
    const NONE: Self = Self {
        size: 0,
        made: 0,
        live: 0,
        start: 0,
        closed: (0, 0),
    };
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
    /// Each size is in the first place that was free from where its hash points.
    sizes: [Size; SIZES],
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
            sizes: [Size::NONE; SIZES],
        }
    }

    /// The place of a size. The last one is for all that came once the others were taken.
    fn of(&mut self, size: usize) -> &mut Size {
        const FEW: usize = 64;
        let hash = size.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (usize::BITS - SIZES.ilog2());
        let places = (0..FEW).map(|step| (hash + step) % (SIZES - 1));
        let place = places
            .into_iter()
            .find(|at| matches!(self.sizes[*at].size, known if known == size || known == 0));
        let (place, size) = place.map_or((SIZES - 1, OTHERS), |place| (place, size));
        let of = &mut self.sizes[place];
        of.size = size;
        of
    }
    fn made(&mut self, size: usize) {
        let of = self.of(size);
        of.made += 1;
        of.live += 1;
    }

    fn added(&mut self, size: usize) {
        self.made(size);
        self.allocations += 1;
        self.bytes += size as u64;
        self.grow(signed(size));
    }

    fn resized(&mut self, old: usize, new: usize) {
        self.of(old).live -= 1;
        self.made(new);
        self.reallocations += 1;
        self.bytes += new as u64;
        self.grow(signed(new) - signed(old));
    }

    fn freed(&mut self, size: usize) {
        self.of(size).live -= 1;
        self.live -= signed(size);
    }

    fn grow(&mut self, by: i64) {
        self.live += by;
        self.peak = self.peak.max(self.live);
    }

    fn open(&mut self) {
        for of in &mut self.sizes {
            (of.made, of.start) = (0, of.live);
        }
        self.peak = self.live;
        self.start = Start {
            allocations: self.allocations,
            reallocations: self.reallocations,
            bytes: self.bytes,
            live: self.live,
        };
    }

    fn close(&mut self) -> Allocated {
        for of in &mut self.sizes {
            of.closed = (of.made, of.live - of.start);
        }
        self.window()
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
    measuring: AtomicBool,
    totals: UnsafeCell<Totals>,
}

// SAFETY: `totals` is reached only in `with`, by whoever holds `locked`.
unsafe impl Sync for Counting {}

impl Counting {
    #[expect(
        clippy::large_unopt_stack_frames,
        reason = "only statics are made with this, at compile time"
    )]
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            measuring: AtomicBool::new(false),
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
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _release = Release(&self.locked);
        // SAFETY: the lock is held, and nobody else has a reference without it.
        work(unsafe { &mut *self.totals.get() })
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

    #[cfg(straumr_bench_allocations)]
    #[test]
    fn installed_allocator_sees_a_known_block() {
        let window = Window::open();
        let block = std::hint::black_box(vec![0u8; 8192]);
        let (result, _) = window.close();
        assert!(result.allocations >= 1 && result.bytes >= 8192);
        drop(block);
    }

    /// An allocator of its own, since the other tests of this binary allocate.
    #[test]
    fn a_window_counts_what_happens_in_it() {
        static HEAP: Counting = Counting::new();
        let heap = &HEAP;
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

    /// Whatever the order, and also those that there is no place for.
    #[test]
    fn blocks_are_counted_by_size() {
        static HEAP: Counting = Counting::new();
        HEAP.with(|totals| totals.added(100));
        let window = Window::begin(&HEAP).unwrap();
        HEAP.with(|totals| {
            totals.added(16);
            totals.added(16);
            totals.resized(16, 4096);
            totals.freed(100);
        });
        let (_, sizes) = window.close();
        assert_eq!(sizes.made(), "4096*1,16*2");
        assert_eq!(sizes.live(), "4096*1,100*-1,16*1");
        let window = Window::begin(&HEAP).unwrap();
        HEAP.with(|totals| {
            for size in 1..=2 * SIZES {
                totals.added(size);
                totals.freed(size);
            }
        });
        let (_, sizes) = window.close();
        let listed = sizes.made();
        assert!(listed.contains("omitted*") && listed.contains("overflow*"));
        assert_eq!(listed.split(',').count(), LISTED + 2);
        let counted: i64 = listed
            .split(',')
            .map(|pair| pair.split_once('*').unwrap().1.parse::<i64>().unwrap())
            .sum();
        assert_eq!(counted, signed(2 * SIZES));
        assert_eq!(sizes.live(), "");
    }

    #[test]
    fn peer_allocation_windows_release_on_unwind() {
        static HEAP: Counting = Counting::new();
        let failed = std::panic::catch_unwind(|| {
            let _window = Window::begin(&HEAP).unwrap();
            assert!(Window::begin(&HEAP).is_none());
            HEAP.with(|_| panic!("private heap"));
        });
        assert!(failed.is_err());
        assert!(Window::begin(&HEAP).is_some());
    }

    #[test]
    fn threads_are_counted_together() {
        static HEAP: Counting = Counting::new();
        let heap = &HEAP;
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
