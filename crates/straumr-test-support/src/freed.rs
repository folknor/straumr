//! Whether memory is given back with something in it that had to be wiped.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst},
};

/// The longest marker, in bytes.
const LONGEST: usize = 64;
const NOTHING: usize = usize::MAX;

type Markers = Vec<Vec<u8>>;
/// Null while nobody looks.
static MARKERS: AtomicPtr<Markers> = AtomicPtr::new(std::ptr::null_mut());
static FOUND: AtomicUsize = AtomicUsize::new(NOTHING);

/// The system's allocator, which looks at every block that is freed while a [`search`]
/// runs, and hands out none meanwhile with old bytes in it. It leaves `realloc` as it is by default: an allocation, a copy, and a free of the
/// old block, which is looked at like any other.
///
/// It is for a test binary with one test, since it sees the blocks of every thread.
pub struct Freed;

// SAFETY: every call goes to `System` with the same arguments, and the look at a block
// before that only reads it.
unsafe impl GlobalAlloc for Freed {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller promises.
        unsafe {
            if MARKERS.load(SeqCst).is_null() {
                System.alloc(layout)
            } else {
                // What somebody else left in the memory before is not of this block.
                System.alloc_zeroed(layout)
            }
        }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let markers = MARKERS.load(SeqCst);
        if !markers.is_null() {
            // SAFETY: `search` leaks the markers, so they are never gone. The block is
            // the caller's to read until it is freed below.
            let found = unsafe { find(&*markers, block, layout.size()) };
            if let Some(index) = found {
                let _first = FOUND.compare_exchange(NOTHING, index, SeqCst, SeqCst);
            }
        }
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
        markers.iter().all(|m| (8..=LONGEST).contains(&m.len())),
        "a marker is too short to be one, or too long to be found"
    );
    // Not one of the caller's, and in no block but this one.
    let control: Vec<u8> = (0u8..32).map(|n| n.wrapping_mul(37) ^ 0xa5).collect();
    let block = Box::new(control.clone());
    let own = markers.len();
    let markers = Box::leak(Box::new(markers));
    markers.push(control);
    FOUND.store(NOTHING, SeqCst);
    MARKERS.store(markers, SeqCst);
    work();
    let found = FOUND.swap(NOTHING, SeqCst);
    drop(block);
    MARKERS.store(std::ptr::null_mut(), SeqCst);
    assert_eq!(FOUND.load(SeqCst), own, "freed blocks are not looked at");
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
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("no way to read a freed block on this architecture");
}
