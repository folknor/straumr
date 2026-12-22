//! Allocation proofs for the record path, with a counting global allocator.
//!
//! `Connection::pop_into` and `recv_into` hand the engine's buffer and the
//! caller's back and forth, so a connection that reuses one buffer each way
//! seals and opens records without allocating. The counters are per thread,
//! so allocations made by the harness on other threads are not counted.
mod support;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};
use straumr_tls::tls::{
    ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion::*, ServerConfig,
    ServerPolicy,
};

struct Counting;

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn record() {
    let _measurement = MEASURING.try_with(|m| {
        if m.get() {
            let _try_with_result = ALLOCATIONS.try_with(|a| a.set(a.get() + 1));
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

fn pair(version: straumr_tls::tls::ProtocolVersion) -> (Connection, Connection) {
    let (key, cert, _, roots) = support::identity("p256");
    let server = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
    )
    .build()
    .unwrap();
    let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
        .roots(roots)
        .server_name("localhost")
        .build()
        .unwrap();
    let mut c = Connection::client(&client).unwrap();
    let mut s = Connection::server(&server);
    while !(c.is_handshake_complete() && s.is_handshake_complete()) {
        let a = c.pop().unwrap();
        if !a.is_empty() {
            s.feed(&a).unwrap();
        }
        let b = s.pop().unwrap();
        if !b.is_empty() {
            c.feed(&b).unwrap();
        }
        assert!(!a.is_empty() || !b.is_empty(), "handshake stalled");
    }
    // Whatever follows the handshake, so the rounds below carry only data.
    for _ in 0..2 {
        let b = s.pop().unwrap();
        if !b.is_empty() {
            c.feed(&b).unwrap();
        }
        let a = c.pop().unwrap();
        if !a.is_empty() {
            s.feed(&a).unwrap();
        }
    }
    assert!(c.recv().unwrap().is_empty() && s.recv().unwrap().is_empty());
    (c, s)
}

/// One record each way through reused buffers, checking the bytes.
fn round(
    c: &mut Connection,
    s: &mut Connection,
    data: &[u8],
    wire: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) {
    one_way(c, s, data, wire, plain);
    one_way(s, c, data, wire, plain);
}

fn one_way(
    from: &mut Connection,
    to: &mut Connection,
    data: &[u8],
    wire: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) {
    from.send(data).unwrap();
    wire.clear();
    let n = from.pop_into(wire).unwrap();
    assert!(n > data.len() && n == wire.len(), "no record popped");
    assert!(to.feed(wire).unwrap() == wire.len(), "record not taken");
    plain.clear();
    assert!(to.recv_into(plain).unwrap() == data.len(), "short read");
    assert!(plain[..] == *data, "wrong plaintext");
}

#[test]
fn test_reused_record_buffers_allocate_nothing() {
    let data = vec![7u8; 16 * 1024];
    for version in [TLSv1_2, TLSv1_3] {
        let (mut c, mut s) = pair(version);
        let (mut wire, mut plain) = (Vec::new(), Vec::new());
        for _ in 0..8 {
            round(&mut c, &mut s, &data, &mut wire, &mut plain);
        }
        let n = allocations(|| {
            for _ in 0..1000 {
                round(&mut c, &mut s, &data, &mut wire, &mut plain);
            }
        });
        assert_eq!(n, 0, "{version:?}: 1,000 record rounds allocated {n} times");
        // The counter is live: the owned `pop` and `recv` allocate.
        // The first owned round takes the buffers the engine holds; the
        // second finds none.
        let n = allocations(|| {
            for _ in 0..2 {
                c.send(&data).unwrap();
                let w = c.pop().unwrap();
                s.feed(&w).unwrap();
                assert_eq!(s.recv().unwrap().len(), data.len());
            }
        });
        assert!(n > 0, "{version:?}: the counter saw nothing");
    }
}
