//! Allocation proofs for the record path, with a counting global allocator.
//!
//! `Connection::pop_into` and `recv_into` hand the engine's buffer and the
//! caller's back and forth, so a connection that reuses one buffer each way
//! seals and opens records without allocating. The counters are per thread,
//! so allocations made by the harness on other threads are not counted.
mod support;

use straumr_tls::tls::{
    ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion::*, ServerConfig,
    ServerPolicy, Trust,
};

use straumr_test_support::{Counting, allocations, measure};

#[global_allocator]
static GLOBAL: Counting = Counting;

fn pair(version: straumr_tls::tls::ProtocolVersion) -> (Connection, Connection) {
    let (key, cert, _, roots) = support::identity("p256");
    let server = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
    )
    .build()
    .unwrap();
    let client = ClientConfig::builder(
        ClientPolicy::public().versions(&[version]),
        Trust::roots(roots).unwrap(),
    )
    .server_name("localhost")
    .build()
    .unwrap();
    let mut c = Connection::client(&client).unwrap();
    let mut s = Connection::server(&server);
    while !(c.is_handshake_complete() && s.is_handshake_complete()) {
        let a = c.pop();
        if !a.is_empty() {
            s.feed(&a).unwrap();
        }
        let b = s.pop();
        if !b.is_empty() {
            c.feed(&b).unwrap();
        }
        assert!(!a.is_empty() || !b.is_empty(), "handshake stalled");
    }
    // Whatever follows the handshake, so the rounds below carry only data.
    for _ in 0..2 {
        let b = s.pop();
        if !b.is_empty() {
            c.feed(&b).unwrap();
        }
        let a = c.pop();
        if !a.is_empty() {
            s.feed(&a).unwrap();
        }
    }
    assert!(c.recv().is_empty() && s.recv().is_empty());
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
    let n = from.pop_into(wire);
    assert!(n > data.len() && n == wire.len(), "no record popped");
    assert!(to.feed(wire).unwrap() == wire.len(), "record not taken");
    plain.clear();
    assert!(to.recv_into(plain) == data.len(), "short read");
    assert!(plain[..] == *data, "wrong plaintext");
}

/// What a client that authenticates nothing can make a server keep: the hello that takes the
/// most of it on the wire and never ends, one byte to a record, behind all the alerts that
/// may precede one, with all but the end of a last record.
#[test]
fn test_an_endless_hello_is_kept_without_its_records() {
    const HELLO: usize = 64 * 1024;
    let mut wire = [21, 3, 1, 0, 2, 1, 90].repeat(1024);
    let mut hello = vec![0; HELLO - 1];
    hello[..4].copy_from_slice(&[1, 0, 0xff, 0xfc]);
    for byte in hello {
        wire.extend([22, 3, 1, 0, 1, byte]);
    }
    wire.extend([22, 3, 1, 0x40, 0]);
    wire.resize(wire.len() + 16383, 0);

    let (key, cert, _, _) = support::identity("p256");
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let policy = ServerPolicy::public().versions(versions);
        let config = ServerConfig::builder(policy, identity.clone());
        let config = config.build().unwrap();
        // As a driver reads, and all of it at once.
        for size in [16 * 1024, wire.len()] {
            let (_, held) = measure(|| {
                let mut server = Connection::server(&config);
                for part in wire.chunks(size) {
                    assert_eq!(server.feed(part), Ok(part.len()));
                }
                assert_eq!(server.pending_output(), 0);
            });
            let held = held.peak_bytes;
            assert!(held < 3 * HELLO, "{versions:?} by {size}: {held}");
        }
    }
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
                let w = c.pop();
                s.feed(&w).unwrap();
                assert_eq!(s.recv().len(), data.len());
            }
        });
        assert!(n > 0, "{version:?}: the counter saw nothing");
    }
}
