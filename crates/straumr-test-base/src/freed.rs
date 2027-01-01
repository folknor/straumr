//! Whether memory is given back with something in it that had to be wiped.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering::SeqCst},
};

/// The longest marker, in bytes.
const LONGEST: usize = 64;
const NOTHING: usize = usize::MAX;

type Markers = Vec<Vec<u8>>;
/// Null while nobody looks.
static MARKERS: AtomicPtr<Markers> = AtomicPtr::new(std::ptr::null_mut());
static FOUND: AtomicUsize = AtomicUsize::new(NOTHING);

static ACTIVE: AtomicBool = AtomicBool::new(false);
static READERS: AtomicUsize = AtomicUsize::new(0);

struct Registration;

impl Registration {
    fn acquire() -> Self {
        assert!(
            !ACTIVE.swap(true, SeqCst),
            "overlapping freed-memory searches"
        );
        Self
    }

    fn stop(&self) {
        MARKERS.store(std::ptr::null_mut(), SeqCst);
        // Every reader that saw this registration incremented before the
        // null store in the same total order. Later readers see null.
        while READERS.load(SeqCst) != 0 {
            std::hint::spin_loop();
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.stop();
        ACTIVE.store(false, SeqCst);
    }
}

/// The system's allocator, which looks at every block that is freed while a [`search`]
/// runs, and never hands one out with old bytes in it. It leaves `realloc` as it is by default:
/// an allocation, a copy, and a free of the old block, which is looked at like any other.
///
/// Use this in an isolated test, since it sees the blocks of every thread.
pub struct Freed;

// SAFETY: every call goes to `System` with the same arguments, and the look at a block
// before that only reads it.
unsafe impl GlobalAlloc for Freed {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // What somebody else left in the memory before is not of this block. Also while
        // nobody looks: another thread can free the block during a later search, and the
        // markers of an earlier one can be in it.
        // SAFETY: as the caller promises.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        READERS.fetch_add(1, SeqCst);
        let markers = MARKERS.load(SeqCst);
        if !markers.is_null() {
            // SAFETY: registration waits for this reader before freeing markers.
            // The caller supplied a live allocation of layout.size() bytes.
            // We retain exclusive access until System.dealloc below.
            let found = unsafe { find(&*markers, block, layout.size()) };
            if let Some(index) = found {
                let _first = FOUND.compare_exchange(NOTHING, index, SeqCst, SeqCst);
            }
        }
        READERS.fetch_sub(1, SeqCst);
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(block, layout) }
    }
}

/// Runs `work` and returns the index of a marker that a block had in it as it was freed
/// meanwhile. [`Freed`] has to be the global allocator, which this checks.
///
/// What `work` borrows can have the markers in it, as it is freed only later.
pub fn search(markers: Vec<Vec<u8>>, work: impl FnOnce()) -> Option<usize> {
    assert!(
        straumr_test_wait::child::entered(),
        "a freed-memory search needs an isolated child"
    );
    assert!(!markers.is_empty(), "no markers to search for");
    assert!(
        markers.iter().all(|m| (8..=LONGEST).contains(&m.len())),
        "a marker is too short to be one, or too long to be found"
    );
    // Not one of the caller's, and in no block but this one.
    let control: Vec<u8> = (0u8..32).map(|n| n.wrapping_mul(37) ^ 0xa5).collect();
    let block = Box::new(control.clone());
    // Declare the guard last so even unwinding stops all readers before
    // the marker storage can be destroyed. Verify the allocator separately.
    let controls = vec![control];
    let registration = Registration::acquire();
    FOUND.store(NOTHING, SeqCst);
    MARKERS.store(std::ptr::from_ref(&controls).cast_mut(), SeqCst);
    drop(std::hint::black_box(block));
    registration.stop();
    assert_eq!(
        FOUND.swap(NOTHING, SeqCst),
        0,
        "freed blocks are not looked at"
    );
    MARKERS.store(std::ptr::from_ref(&markers).cast_mut(), SeqCst);
    work();
    registration.stop();
    drop(markers);
    let found = FOUND.load(SeqCst);
    (found != NOTHING).then_some(found)
}

/// # Safety
/// `len` bytes from `block` are allocated. They may never have been written.
unsafe fn find(markers: &Markers, block: *const u8, len: usize) -> Option<usize> {
    // Pieces that overlap, so that a marker is whole in one of them. Nothing here
    // allocates.
    let mut piece = [0u8; 1024];
    let step = piece.len() - (LONGEST - 1);
    let mut at = 0;
    while at < len {
        let n = (len - at).min(piece.len());
        // SAFETY: the `n` bytes from `at` are within the block, and the piece has room.
        unsafe { copy(block.add(at), piece.as_mut_ptr(), n) };
        let found = markers
            .iter()
            .position(|marker| piece[..n].windows(marker.len()).any(|part| part == marker));
        if found.is_some() {
            return found;
        }
        at += step;
    }
    None
}

/// Copies bytes that may never have been written. Rust gives no meaning to a read of
/// those, so the machine does it. To the compiler this could have written anything.
///
/// # Safety
/// `n` is not zero, `from` is allocated for `n` bytes and `to` is writable for as many.
unsafe fn copy(from: *const u8, to: *mut u8, n: usize) {
    // SAFETY: the instructions read and write what the caller allows, and change no
    // registers but those that are named. The direction flag is clear, as the rules of
    // `asm!` say.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!(
            "rep movsb",
            inout("rcx") n => _,
            inout("rsi") from => _,
            inout("rdi") to => _,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!(
            "2:",
            "ldrb {byte:w}, [{from}], #1",
            "strb {byte:w}, [{to}], #1",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            byte = out(reg) _,
            from = inout(reg) from => _,
            to = inout(reg) to => _,
            n = inout(reg) n => _,
            options(nostack),
        );
    }
}
