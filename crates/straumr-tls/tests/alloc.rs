//! Allocation proofs for the record path, with a counting global allocator.
//!
//! A connection holds room for bytes only while it has some that wait: one buffer for each time it is
//! fed, and none in between. `Connection::pop_into` and `recv_into` trade the other two with their
//! caller, so one that reuses a buffer each way seals and collects records without allocating. A
//! `TlsStream` hands in none and keeps none. The counters are per thread,
//! so allocations made by the harness on other threads are not counted.

use std::cell::RefCell;
use std::io::{self, ErrorKind, Read, Write};
use std::rc::Rc;
use std::sync::LazyLock;
use straumr_pki::RootCertStore;
use straumr_tls::{
    tls::ProtocolVersion::*,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
};

use straumr_tls::TlsStream;

use straumr_test_base::{Counting, allocation_requests, live_bytes, measure};

#[global_allocator]
static GLOBAL: Counting = Counting;

fn pair(version: straumr_tls::tls::ProtocolVersion) -> (Connection, Connection) {
    let (key, cert, _, roots) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
        straumr_crypto::ec::CurveId::P256,
    ));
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

/// One record through reused buffers, checking the bytes. How often sealing, feeding and
/// collecting it allocated.
fn one_way(
    from: &mut Connection,
    to: &mut Connection,
    data: &[u8],
    wire: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) -> [usize; 3] {
    let sealing = allocation_requests(|| {
        from.send(data).unwrap();
        wire.clear();
        let n = from.pop_into(wire);
        assert!(n > data.len() && n == wire.len(), "no record popped");
    });
    let feeding = allocation_requests(|| {
        assert!(to.feed(wire).unwrap() == wire.len(), "record not taken");
    });
    let collecting = allocation_requests(|| {
        plain.clear();
        assert!(to.recv_into(plain) == data.len(), "short read");
    });
    assert!(plain[..] == *data, "wrong plaintext");
    [sealing, feeding, collecting]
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

    let (key, cert, _, _) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
        straumr_crypto::ec::CurveId::P256,
    ));
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let policy = ServerPolicy::public().versions(versions);
        let config = ServerConfig::builder(policy, identity.clone());
        let config = config.build().unwrap();
        // The longest record, as a driver reads, less, and all of it at once.
        for size in [5 + 16 * 1024 + 256, 16 * 1024, wire.len()] {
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
    let (key, cert, _, roots) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
        straumr_crypto::ec::CurveId::P256,
    ));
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

/// With reused buffers of the caller, a complete record in one feed costs the one that it waits
/// in, and nothing else.
#[test]
fn test_reused_buffers_leave_one_allocation_for_a_record() {
    let data = vec![7u8; 16 * 1024];
    for version in [TLSv1_2, TLSv1_3] {
        let (mut c, mut s) = pair(version);
        let (mut wire, mut plain) = (Vec::new(), Vec::new());
        for _ in 0..8 {
            one_way(&mut c, &mut s, &data, &mut wire, &mut plain);
            one_way(&mut s, &mut c, &data, &mut wire, &mut plain);
        }
        for round in 0..1000 {
            let there = one_way(&mut c, &mut s, &data, &mut wire, &mut plain);
            let back = one_way(&mut s, &mut c, &data, &mut wire, &mut plain);
            assert_eq!([there, back], [[0, 1, 0]; 2], "{version:?}, round {round}");
        }
    }
}

/// The part of a hello that has come is kept once, also if it ends with a record.
#[test]
fn test_a_hello_between_two_records_is_kept_once() {
    const PART: usize = 16 * 1024;
    let mut wire = vec![22, 3, 1, 0x40, 0, 1, 0, 0xff, 0xfc];
    wire.resize(5 + PART, 0);
    let (key, cert, _, _) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
        straumr_crypto::ec::CurveId::P256,
    ));
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let policy = ServerPolicy::public().versions(versions);
        let config = ServerConfig::builder(policy, identity.clone());
        let config = config.build().unwrap();
        let (held, _) = measure(|| {
            let mut server = Connection::server(&config);
            let new = live_bytes();
            server.feed(&wire).unwrap();
            let held = live_bytes() - new;
            drop(server);
            held
        });
        assert!((PART..PART + 1024).contains(&held), "{versions:?}: {held}");
    }
}

/// The mixed client used to keep an extra copy of every wire byte
/// for a possible TLS 1.2 answer. Only reassembly should grow.
#[test]
fn test_a_partial_server_hello_is_kept_once() {
    const PART: usize = 16 * 1024;
    let mut wire = vec![22, 3, 3, 0x40, 0, 2, 0, 0xff, 0xfc];
    wire.resize(5 + PART, 0);
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let policy = ClientPolicy::public().versions(versions);
        let config =
            ClientConfig::builder(policy, Trust::dangerously_accept_invalid_certificates())
                .server_name("opening.example")
                .build()
                .unwrap();
        let (held, _) = measure(|| {
            let mut client = Connection::client(&config).unwrap();
            drop(client.pop());
            let new = live_bytes();
            client.feed(&wire).unwrap();
            live_bytes() - new
        });
        assert!((PART..PART + 1024).contains(&held), "{versions:?}: {held}");
    }
}

/// The other end of a stream, with what is under way to the stream.
struct Far {
    peer: Connection,
    inbox: Vec<u8>,
    /// How much it still takes.
    room: usize,
    /// Every flush finds no room.
    stuck: bool,
}

#[derive(Clone)]
struct Line(Rc<RefCell<Far>>);

impl Line {
    fn to(peer: Connection) -> Self {
        Self(Rc::new(RefCell::new(Far {
            peer,
            inbox: Vec::new(),
            room: usize::MAX,
            stuck: false,
        })))
    }

    fn say(&self, data: &[u8]) {
        self.0.borrow_mut().peer.send(data).unwrap();
    }

    /// Everything the peer has got.
    fn heard(&self) -> usize {
        self.0.borrow_mut().peer.recv().len()
    }
}

impl Read for Line {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let far = &mut *self.0.borrow_mut();
        far.peer.pop_into(&mut far.inbox);
        if far.inbox.is_empty() {
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = out.len().min(far.inbox.len());
        out[..n].copy_from_slice(&far.inbox[..n]);
        far.inbox.drain(..n);
        Ok(n)
    }
}

impl Write for Line {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let far = &mut *self.0.borrow_mut();
        let n = data.len().min(far.room);
        if n == 0 {
            return Err(ErrorKind::WouldBlock.into());
        }
        far.room -= n;
        far.peer.feed(&data[..n]).map_err(io::Error::other)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.0.borrow().stuck {
            return Err(ErrorKind::WouldBlock.into());
        }
        Ok(())
    }
}

/// How much is freed with an open stream that `history` happened to. It is a client or the server,
/// whose chain has `extra` certificates behind its own. What is under way is not counted.
fn held(kind: Kind<'_>, history: impl FnOnce(&mut TlsStream<Line>, &Line)) -> usize {
    held_after(kind, |mut stream, line| {
        history(&mut stream, line);
        stream
    })
}

/// The version, whether the stream is the client, and the `extra` certificates.
type Kind<'a> = (ProtocolVersion, bool, &'a [Vec<u8>]);

fn held_after(
    (version, client, extra): Kind<'_>,
    history: impl FnOnce(TlsStream<Line>, &Line) -> TlsStream<Line>,
) -> usize {
    // One for all, since the length of a certificate is not always the same.
    static IDENTITY: LazyLock<(SigningKey, Vec<u8>, RootCertStore)> = LazyLock::new(|| {
        let (key, cert, _, roots) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
            straumr_crypto::ec::CurveId::P256,
        ));
        (key, cert.to_der().to_vec(), roots)
    });
    let (key, leaf, roots) = &*IDENTITY;
    let chain = core::iter::once(leaf).chain(extra).cloned().collect();
    let identity = Identity::new(chain, key.clone()).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public(), identity);
    let server = server.build().unwrap();
    let policy = ClientPolicy::public().versions(&[version]);
    let config = ClientConfig::builder(policy, Trust::roots(roots.clone()).unwrap());
    let config = config.server_name("localhost").build().unwrap();
    let (held, _) = measure(|| {
        let (c, s) = (
            Connection::client(&config).unwrap(),
            Connection::server(&server),
        );
        let (near, far) = if client { (c, s) } else { (s, c) };
        let line = Line::to(far);
        let stream = TlsStream::new(line.clone(), near).unwrap();
        let stream = history(stream, &line);
        let before = live_bytes();
        drop(stream);
        before - live_bytes()
    });
    held
}

const FULL: usize = 16 * 1024;

/// A stream that nothing waits in holds the same whatever went through it.
#[test]
fn test_a_stream_with_nothing_under_way_holds_no_buffers() {
    fn sent(stream: &mut TlsStream<Line>, line: &Line) {
        stream.write_all(&[7; FULL]).unwrap();
        assert_eq!(line.heard(), FULL);
    }
    fn received(stream: &mut TlsStream<Line>, line: &Line) {
        line.say(&[7; FULL]);
        stream.read_exact(&mut [0; FULL]).unwrap();
    }
    for version in [TLSv1_2, TLSv1_3] {
        for client in [true, false] {
            let kind = (version, client, &[][..]);
            let new = held(kind, |_, _| {});
            assert!(new < 5 * 1024, "{kind:?}: {new}");
            type History = fn(&mut TlsStream<Line>, &Line);
            let histories: [(&str, History); 7] = [
                ("sent", sent),
                ("received", received),
                ("both", |stream, line| {
                    sent(stream, line);
                    received(stream, line);
                }),
                ("read for nothing", |stream, line| {
                    received(stream, line);
                    let nothing = stream.read(&mut [0]).unwrap_err();
                    assert_eq!(nothing.kind(), ErrorKind::WouldBlock);
                }),
                // The transport has all of the record, and what is owed is only the flush.
                ("flush owed", |stream, line| {
                    line.0.borrow_mut().stuck = true;
                    sent(stream, line);
                    assert!(stream.output_owed());
                }),
                ("sent in two parts", |stream, line| {
                    line.0.borrow_mut().room = 10_000;
                    assert_eq!(stream.write(&[7; FULL]).unwrap(), FULL);
                    assert!(stream.output_owed());
                    line.0.borrow_mut().room = usize::MAX;
                    stream.flush().unwrap();
                    assert_eq!(line.heard(), FULL);
                }),
                ("received in two parts", |stream, line| {
                    line.say(&[7; FULL]);
                    stream.read_exact(&mut [0; 10_000]).unwrap();
                    stream.read_exact(&mut [0; FULL - 10_000]).unwrap();
                }),
            ];
            for (name, history) in histories {
                assert_eq!(held(kind, history), new, "{kind:?}: {name}");
            }
        }
    }
}

/// What waits is kept until its last byte is taken.
#[test]
fn test_a_stream_holds_what_is_under_way() {
    for version in [TLSv1_2, TLSv1_3] {
        let kind = (version, true, &[][..]);
        let new = held(kind, |_, _| {});
        let unread = held(kind, |stream, line| {
            line.say(&[7; FULL]);
            stream.read_exact(&mut [0; FULL - 1]).unwrap();
        });
        assert_eq!(unread, new + FULL, "{version:?}");
        let unsent = held(kind, |stream, line| {
            line.0.borrow_mut().room = 10_000;
            assert_eq!(stream.write(&[7; FULL]).unwrap(), FULL);
        });
        assert!(
            (new + FULL..new + FULL + 64).contains(&unsent),
            "{version:?}: {unsent}"
        );
    }
}

/// An earlier driver of a session can leave room in the engine, which a stream lets go of.
#[test]
fn test_a_stream_keeps_no_room_of_an_earlier_driver() {
    for version in [TLSv1_2, TLSv1_3] {
        let kind = (version, true, &[][..]);
        let new = held(kind, |_, _| {});
        let adopted = held_after(kind, |stream, _| {
            let (line, mut conn, rest) = stream.into_parts().unwrap();
            assert!(rest.is_empty());
            let before = live_bytes();
            assert_eq!(conn.pop_into(&mut Vec::with_capacity(FULL)), 0);
            assert_eq!(conn.recv_into(&mut Vec::with_capacity(FULL)), 0);
            assert_eq!(live_bytes(), before + 2 * FULL);
            let mut stream = TlsStream::new(line, conn).unwrap();
            let nothing = stream.read(&mut [0]).unwrap_err();
            assert_eq!(nothing.kind(), ErrorKind::WouldBlock);
            stream
        });
        assert_eq!(adopted, new, "{version:?}");
    }
}

/// The chain of a server costs its client each byte once, and the server none.
#[test]
fn test_a_chain_is_held_once_by_whoever_received_it() {
    let extra: Vec<Vec<u8>> = (0..8)
        .map(|_| {
            straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
                straumr_crypto::ec::CurveId::P384,
            ))
            .1
            .to_der()
            .to_vec()
        })
        .collect();
    let bytes: usize = extra.iter().map(Vec::len).sum();
    for version in [TLSv1_2, TLSv1_3] {
        let more = |client| {
            let alone = held((version, client, &[]), |_, _| {});
            held((version, client, &extra), |_, _| {}) - alone
        };
        let (client, server) = (more(true), more(false));
        // Two lists have an entry of a few words for each certificate.
        assert!(
            (bytes..bytes + extra.len() * 128).contains(&client),
            "{version:?}: {client} for {bytes}"
        );
        assert_eq!(server, 0, "{version:?}");
    }
}

#[test]
fn x509_document_budget_rejects_before_allocating() {
    use straumr_pki::x509::{
        Certificate, CertificateInspection, CertificateRevocationList, CertificationRequest,
        OcspResponse, ParseBudget,
    };
    let budget = ParseBudget {
        bytes: 1,
        records: 1,
    };
    let pem = " ".repeat(131);
    macro_rules! check {
        ($ty:ty) => {{
            let der = vec![0x30, 0];
            assert_eq!(
                allocation_requests(|| {
                    assert!(<$ty>::from_der_with_budget(der, budget).is_err());
                    assert!(<$ty>::from_pem_with_budget(&pem, budget).is_err());
                }),
                0
            );
        }};
    }
    check!(CertificateRevocationList);
    check!(OcspResponse);

    // The others have one limit for everybody.
    let most = ParseBudget::STANDARD.bytes;
    let pem = " ".repeat(2 * most + 129);
    macro_rules! fixed {
        ($ty:ty) => {{
            let der = vec![0; most + 1];
            assert_eq!(
                allocation_requests(|| {
                    assert!(<$ty>::from_der(der).is_err());
                    assert!(<$ty>::from_pem(&pem).is_err());
                }),
                0
            );
        }};
    }
    fixed!(Certificate);
    fixed!(CertificateInspection);
    fixed!(CertificationRequest);
}
