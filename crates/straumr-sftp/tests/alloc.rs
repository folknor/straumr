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

/// Decode a packet that arrives in two parts, cut at `cut`.
fn one(decoder: &mut Decoder, packet: &[u8], cut: usize, payload: &[u8], recycle: bool) {
    let (mut first, mut rest) = packet.split_at(cut);
    let mut message = decoder.next_message(&mut first).unwrap();
    if !rest.is_empty() {
        assert!(message.is_none());
        message = decoder.next_message(&mut rest).unwrap();
    }
    assert!(first.is_empty() && rest.is_empty());
    let Some(Message::Reply {
        reply: Reply::Data(data),
        ..
    }) = message
    else {
        panic!("not a DATA reply: {message:?}");
    };
    assert!(data == payload, "the wrong DATA");
    if recycle {
        decoder.recycle(data);
    }
}

#[test]
fn test_recycled_data_replies_allocate_nothing() {
    // The largest comes first, so the buffers it leaves fit the others.
    let payloads = [64 * 1024, 32 * 1024, 100, 64 * 1024].map(|length| {
        (0..length)
            .map(|at: usize| (at * 31 + length).to_le_bytes()[0])
            .collect::<Vec<u8>>()
    });
    let packets = payloads
        .each_ref()
        .map(|payload| (data_packet(7, payload), payload));
    // Whole, cut after the length prefix, and cut inside the body.
    let cuts = |packet: &[u8]| [packet.len(), 4, 5, packet.len() / 2];
    let mut decoder = Decoder::default();
    let mut round = |recycle| {
        for (packet, payload) in &packets {
            for cut in cuts(packet) {
                one(&mut decoder, packet, cut, payload, recycle);
            }
        }
    };
    round(true);
    let n = allocations(|| {
        for _ in 0..100 {
            round(true);
        }
    });
    assert_eq!(n, 0, "1,600 recycled DATA replies allocated {n} times");
    // The counter is live: a reply nobody hands back costs a new buffer.
    let n = allocations(|| round(false));
    assert!(n > 0);
}

/// The decoder needs room of its own only for a body that arrives in parts.
#[test]
fn a_body_in_one_piece_is_not_joined_first() {
    let large = vec![9; 64 * 1024];
    let packet = data_packet(7, &large);
    // Allocations for the large reply, the first to need more than the room a
    // small one leaves. The buffer it is decoded into is there already.
    let cut_at = |cut| {
        let mut decoder = Decoder::default();
        one(&mut decoder, &data_packet(1, b"small"), 5, b"small", false);
        decoder.recycle(Vec::with_capacity(large.len()));
        allocations(|| one(&mut decoder, &packet, cut, &large, true))
    };
    assert_eq!(cut_at(packet.len()), 0, "whole");
    assert_eq!(cut_at(4), 0, "the length prefix on its own");
    assert!(cut_at(5) > 0, "a cut body has to be joined");
}
