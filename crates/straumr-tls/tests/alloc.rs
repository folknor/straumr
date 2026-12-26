//! Allocation proofs for the record path, with a counting global allocator.
//!
//! `Connection::pop_into` and `recv_into` hand the engine's buffer and the
//! caller's back and forth, so a connection that reuses one buffer each way
//! seals and opens records without allocating. The counters are per thread,
//! so allocations made by the harness on other threads are not counted.
mod support;

use straumr_tls::tls::{
    ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion, ProtocolVersion::*,
    ServerConfig, ServerPolicy, Trust,
};

use straumr_test_support::{Counting, allocations, live_bytes, measure};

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

/// A long hello leaves no buffer of its size with a server that is connected. The length comes
/// from the ALPN names, of which a server without any of its own keeps none.
#[test]
fn test_a_long_hello_leaves_nothing_behind() {
    let (key, cert, _, roots) = support::identity("p256");
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    let long: Vec<Vec<u8>> = (0..195)
        .map(|n| format!("{n:0>250}").into_bytes())
        .collect();
    let held = |ours: &[ProtocolVersion], version, names: &[Vec<u8>]| {
        let policy = ServerPolicy::public().versions(ours);
        let server = ServerConfig::builder(policy, identity.clone());
        let server = server.build().unwrap();
        let policy = ClientPolicy::public().versions(&[version]);
        let client = ClientConfig::builder(policy, Trust::roots(roots.clone()).unwrap())
            .server_name("localhost")
            .alpn(names.to_vec())
            .build()
            .unwrap();
        let mut hello = 0;
        let (held, _) = measure(|| {
            let mut c = Connection::client(&client).unwrap();
            let mut s = Connection::server(&server);
            // In small records, so that the buffer for those stays small.
            for record in small_records(&c.pop()) {
                hello += record.len();
                s.feed(&record).unwrap();
            }
            while !(c.is_handshake_complete() && s.is_handshake_complete()) {
                let b = s.pop();
                c.feed(&b).unwrap();
                let a = c.pop();
                s.feed(&a).unwrap();
                assert!(!a.is_empty() || !b.is_empty(), "handshake stalled");
            }
            drop(s.pop());
            let before = live_bytes();
            drop(s);
            before - live_bytes()
        });
        (hello, held)
    };
    for version in [TLSv1_2, TLSv1_3] {
        for ours in [&[version][..], &[TLSv1_2, TLSv1_3]] {
            let (short, usual) = held(ours, version, &[]);
            let (long, after) = held(ours, version, &long);
            assert!(short < 4096 && long > 48 * 1024, "{short}, {long}");
            assert!(
                after < usual + 1024,
                "{version:?} of {ours:?}: {after} bytes instead of {usual}"
            );
        }
    }
}

/// The plaintext records of `wire`, cut into some of at most 512 bytes.
fn small_records(mut wire: &[u8]) -> Vec<Vec<u8>> {
    let mut cut = Vec::new();
    while let [kind, major, minor, high, low, rest @ ..] = wire {
        let (body, next) = rest.split_at(usize::from(u16::from_be_bytes([*high, *low])));
        for part in body.chunks(512) {
            let [high, low] = u16::try_from(part.len()).unwrap().to_be_bytes();
            cut.push([&[*kind, *major, *minor, high, low], part].concat());
        }
        wire = next;
    }
    cut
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
