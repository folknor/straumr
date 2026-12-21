//! A `DATA` reply whose buffer is handed back is decoded into it again, so a
//! transfer that recycles its replies allocates nothing per read. Counted by
//! a per-thread counting allocator.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use straumr_sftp::proto::{Decoder, Message, Reply};

struct Counting;

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn record() {
    let _measuring = MEASURING.try_with(|m| {
        if m.get() {
            let _allocation = ALLOCATIONS.try_with(|a| a.set(a.get() + 1));
        }
    });
}

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged; the counters have no effect on the memory returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations(f: impl FnOnce()) -> usize {
    ALLOCATIONS.with(|a| a.set(0));
    MEASURING.with(|m| m.set(true));
    f();
    MEASURING.with(|m| m.set(false));
    ALLOCATIONS.with(Cell::get)
}

/// A `DATA` reply to request `id`, with its length prefix.
fn data_packet(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![straumr_sftp::proto::kinds::DATA];
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&(u32::try_from(payload.len()).unwrap()).to_be_bytes());
    body.extend_from_slice(payload);
    let mut packet = (u32::try_from(body.len()).unwrap()).to_be_bytes().to_vec();
    packet.extend_from_slice(&body);
    packet
}

fn one(decoder: &mut Decoder, packet: &[u8], len: usize, recycle: bool) {
    decoder.feed(packet);
    let message = decoder.next_message().unwrap();
    let Some(Message::Reply {
        reply: Reply::Data(data),
        ..
    }) = message
    else {
        panic!("not a DATA reply: {message:?}");
    };
    assert!(data.len() == len, "short DATA");
    if recycle {
        decoder.recycle(data);
    }
}

#[test]
fn test_recycled_data_replies_allocate_nothing() {
    let payload = vec![9u8; 64 * 1024];
    let packet = data_packet(7, &payload);
    let mut decoder = Decoder::default();
    for _ in 0..4 {
        one(&mut decoder, &packet, payload.len(), true);
    }
    let n = allocations(|| {
        for _ in 0..1000 {
            one(&mut decoder, &packet, payload.len(), true);
        }
    });
    assert_eq!(n, 0, "1,000 recycled DATA replies allocated {n} times");
    // The counter is live: a reply nobody hands back costs a new buffer.
    let n = allocations(|| one(&mut decoder, &packet, payload.len(), false));
    let n = n + allocations(|| one(&mut decoder, &packet, payload.len(), false));
    assert!(n > 0);
}
