use super::*;
use crate::{blocking::listener::Fate, clock::system};
use std::net::TcpListener;
use straumr_base::time::{Reading, Timeout};
use straumr_test_base::Connection as Ends;
use straumr_tls::tls::Connection;

const DRAIN: Duration = Duration::from_secs(60);

/// The socket of a client that keeps what comes over the wire.
struct Tap(TcpStream, Vec<u8>);
impl Read for Tap {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}
impl Write for Tap {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// As an application gets it, and its client.
fn accepted(version: straumr_tls::tls::ProtocolVersion) -> (Stream, TlsStream<Tap>) {
    accepted_over(Ends::tcp(), version)
}
fn accepted_over(
    ends: Ends,
    version: straumr_tls::tls::ProtocolVersion,
) -> (Stream, TlsStream<Tap>) {
    use straumr_pki::RootCertStore;
    use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
    let identity = crate::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let policy = ClientPolicy::public().versions(&[version]);
    let client = ClientConfig::builder(policy, Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let acceptor = crate::tls::Acceptor::new(identity).unwrap();
    let Ends { near, far, .. } = ends;
    let connecting = std::thread::spawn(move || {
        let tap = Tap(far, Vec::new());
        TlsStream::new(tap, Connection::client(&client).unwrap()).unwrap()
    });
    let stream = acceptor.accept(near, DRAIN).unwrap();
    (stream, connecting.join().unwrap())
}

/// Both Close frames are through when TLS tries to send close_notify.
/// Only an abort from the system means that the peer has left.
#[test]
fn a_socket_abort_during_tls_goodbye_reaches_websocket_shutdown() {
    use straumr_ws::{Connection, blocking::WebSocket};
    for (failure, departed) in [
        (straumr_test_host::socket_abort(), true),
        (ErrorKind::ConnectionAborted.into(), false),
        (ErrorKind::TimedOut.into(), false),
    ] {
        let (stream, _peer) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
        let close = [0x88, 0x80, 0, 0, 0, 0];
        let mut ws = WebSocket::from_upgraded(stream, &close, Connection::server());
        ws.finish().unwrap();
        ws.get_mut().channel.tls.get_mut().fail_send = Some(failure);
        let result = ws.shutdown();
        assert!(ws.get_ref().channel.tls.get_ref().fail_send.is_none());
        if departed {
            result.unwrap();
        } else {
            let Err(straumr_ws::Error::Io(error)) = result else {
                panic!("{result:?}");
            };
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
        }
    }
}

#[test]
fn paced_channel_returns_the_remainder_of_the_wire_block() {
    use crate::{blocking::Stream as _, exchange::BLOCK};
    let (mut server, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
    let clock = system();
    let mut pace = Paced(Pace::new(Timeout::After(DRAIN)));
    pace.0.watch(true, straumr_base::time::now(clock.as_ref()));
    assert!(!pace.0.moved(BLOCK - 2));
    let bounds = blocking::Bounds::new(
        &clock,
        Deadline::Never,
        straumr_base::time::Remaining::For(DRAIN),
    );
    // Drain any post-handshake tickets before measuring one application record.
    server.write_all(b"ready").unwrap();
    let mut ready = [0; 5];
    client.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"ready");
    let before = client.get_mut().1.len();
    assert_eq!(
        server.channel.write_paced(b"x", bounds, &mut pace).unwrap(),
        1
    );
    assert!(server.channel.tls.get_ref().pace.is_none());
    let mut plain = [0];
    client.read_exact(&mut plain).unwrap();
    assert_eq!(&plain, b"x");
    let sent = client.get_mut().1.len() - before;
    assert!((3..BLOCK).contains(&sent));
    assert!(!pace.0.moved(BLOCK - (sent - 2) - 1));
    assert!(pace.0.moved(1));
}

/// The client takes nothing until the server has tried to close more than once. Over TCP there
/// can be room for the goodbye by then, and the rest has to hold all the same.
#[test]
fn a_goodbye_without_room_is_said_once_behind_all_that_was_taken() {
    use straumr_test_wait::{patience, watched};
    let said_once = |ends: Ends| {
        let held = ends.room == straumr_test_base::Room::UntilRead;
        let version = straumr_tls::tls::ProtocolVersion::TLSv1_3;
        let (mut stream, mut client) = accepted_over(ends, version);
        stream.set_write_timeout(Timeout::After(Duration::ZERO));
        let mut sent = 0;
        let full = loop {
            match stream.write(&[7; 1 << 14]) {
                Ok(n) => sent += n,
                Err(error) => break error,
            }
        };
        assert_eq!(full.kind(), ErrorKind::WouldBlock);
        let mut closed = false;
        for timeout in [Duration::ZERO, Duration::from_millis(20), Duration::ZERO] {
            stream.set_write_timeout(Timeout::After(timeout));
            match stream.close() {
                Ok(()) => closed = true,
                Err(error) => assert!(!closed && error.kind() == ErrorKind::WouldBlock),
            }
            assert!(!(held && closed), "there is room");
        }
        assert!(stream.write(b"late").is_err());
        stream.set_write_timeout(Timeout::Off);
        let reading = std::thread::spawn(move || {
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            let tap = client.get_mut();
            assert_eq!(tap.read(&mut [0]).unwrap(), 0, "the socket has no end");
            (got, std::mem::take(&mut tap.1))
        });
        stream.close().unwrap();
        stream.close().unwrap();
        let (got, wire) = reading.join().unwrap();
        assert!(got.len() == sent && got.iter().all(|b| *b == 7));
        // An alert of TLS 1.3 is the only record of that length: two bytes, the type and a tag.
        let (mut rest, mut goodbyes) = (&wire[..], 0);
        while let [_, _, _, high, low, tail @ ..] = rest {
            let len = usize::from(u16::from_be_bytes([*high, *low]));
            goodbyes += usize::from(len == 2 + 1 + 16);
            rest = &tail[len..];
        }
        assert_eq!(goodbyes, 1);
    };
    watched(patience() * 2, move || Ends::each().for_each(said_once));
}

/// Something that is no socket stands in for one that fails.
#[cfg(unix)]
fn no_socket() -> Arc<TcpStream> {
    let null = std::fs::File::open("/dev/null").unwrap();
    Arc::new(std::os::fd::OwnedFd::from(null).into())
}

#[cfg(unix)]
#[test]
fn a_socket_that_cannot_be_shut_is_told_again() {
    let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
    assert!(matches!(
        stream.channel.at_once(TlsStream::try_close),
        Call::Done(())
    ));
    let wire = stream.channel.tls.get_mut();
    let socket = std::mem::replace(&mut wire.socket, no_socket());
    let failed = stream.close().unwrap_err().raw_os_error();
    assert_eq!(failed, Some(rustix::io::Errno::NOTSOCK.raw_os_error()));
    // Also to a driver, and although it would work now.
    stream.channel.tls.get_mut().socket = socket;
    assert_eq!(stream.close().unwrap_err().raw_os_error(), failed);
    let again = blocking::Stream::finish_writing(
        &mut stream,
        straumr_base::time::Remaining::For(DRAIN).into(),
    )
    .unwrap_err();
    assert_eq!(again.raw_os_error(), failed);
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
}

#[cfg(unix)]
#[test]
fn a_goodbye_that_fails_for_good_still_ends_the_socket() {
    let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
    let wire = stream.channel.tls.get_mut();
    let socket = std::mem::replace(&mut wire.socket, no_socket());
    // TLS has taken it, and says at the next call what has become of it.
    assert_eq!(stream.write(b"lost").unwrap(), 4);
    stream.channel.tls.get_mut().socket = socket;
    for _ in 0..2 {
        let error = stream.close().unwrap_err();
        let failed = straumr_tls::transport_error(&error).unwrap().raw_os_error();
        assert_eq!(failed, Some(rustix::io::Errno::NOTSOCK.raw_os_error()));
    }
    let cut = client.read(&mut [0]).unwrap_err();
    assert_eq!(cut.kind(), ErrorKind::UnexpectedEof);
}

/// Before TLS 1.3 it is owed an answer.
#[test]
fn a_read_that_finds_the_end_answers_it() {
    let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_2);
    client.write_all(b"all").unwrap();
    client.close().unwrap();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"all");
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    stream.close().unwrap();
    assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
}

use crate::blocking::listener::Registration;
fn wire(registration: Registration) -> (TcpStream, Wire) {
    wire_to(registration, |address| TcpStream::connect(address).unwrap())
}
fn wire_to<P>(
    registration: Registration,
    connect: impl FnOnce(std::net::SocketAddr) -> P,
) -> (P, Wire) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = connect(listener.local_addr().unwrap());
    let socket = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
    let socket = Arc::new(socket.release());
    // Woken as a TLS connection is.
    let identity = crate::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
    let acceptor = crate::tls::Acceptor::new(identity).unwrap();
    let inbound = blocking::source::Inbound::Tls(Arc::clone(&socket), acceptor);
    let wire = Wire {
        fail_read: None,
        fail_send: None,
        opening: None,
        clock: system(),
        socket,
        slot: Some(Arc::new(Slot::register(&inbound, registration, system()))),
        read_end: Deadline::Never,
        write_end: Deadline::Never,
        pace: None,
        slice: None,
        probe: None,
        restless: false,
        closing: false,
        outlet: Outlet::Socket,
    };
    (peer, wire)
}
fn soon() -> Deadline {
    Deadline::after(Reading::system(), Duration::from_millis(250))
}
/// Write until the peer's buffers are full and more.
fn fill(wire: &mut Wire) -> ErrorKind {
    loop {
        if let Err(error) = wire.write(&[0; 1 << 16]) {
            return error.kind();
        }
    }
}

#[test]
fn only_the_wires_own_wait_expires_the_handshake() {
    let (_peer, mut wire) = wire(Registration::Claimed);
    let end = Deadline::At(Reading::system());
    wire.read_end = end;
    wire.write_end = end;
    for read in [true, false] {
        let opening = Arc::new(std::sync::OnceLock::new());
        wire.opening = Some(Arc::clone(&opening));
        let error = if read {
            wire.read(&mut [0])
        } else {
            wire.write(b"x")
        }
        .unwrap_err();
        assert_eq!(
            error.kind(),
            if read {
                ErrorKind::WouldBlock
            } else {
                ErrorKind::TimedOut
            }
        );
        assert!(matches!(
            opening.get(),
            Some(Halt::Budget(Budget::Handshake))
        ));
    }
    wire.opening = Some(Arc::new(std::sync::OnceLock::new()));
    let other = io::Error::new(ErrorKind::TimedOut, "transport timeout");
    assert_eq!(
        wire.bridge(Halt::from(other)).to_string(),
        "transport timeout"
    );
    assert!(wire.opening.as_ref().unwrap().get().is_none());
}

/// Its reset has come before the shutdown. What could not be written is no such end.
#[test]
fn a_peer_that_is_gone_is_reported_to_the_closer() {
    use straumr_test_host::Peer;
    use straumr_test_wait::{eventually, patience};
    let (peer, mut wire) = wire_to(Registration::Claimed, |address| {
        Peer::connect_to_reset(address, patience())
    });
    drop(peer);
    eventually("the reset", || match wire.socket.peek(&mut [0]) {
        Err(error) if error.kind() == ErrorKind::WouldBlock => false,
        said => {
            assert_eq!(said.unwrap_err().kind(), ErrorKind::ConnectionReset);
            true
        }
    });
    #[cfg(unix)]
    {
        let refused = wire.socket.shutdown(std::net::Shutdown::Write).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::NotConnected);
        assert_eq!(wire.shut().unwrap_err().kind(), ErrorKind::NotConnected);
    }
    // Windows may say nothing of it, or what has become of the connection, which its callers
    // take for a client that has left.
    #[cfg(not(unix))]
    if let Err(error) = wire.shut() {
        let gone = [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::NotConnected,
        ];
        assert!(gone.contains(&error.kind()), "{error:?}");
    }
    assert!(wire.write(b"x").is_err());
}

#[test]
fn a_read_goes_on_after_its_time_but_a_record_does_not() {
    let (mut peer, mut wire) = wire(Registration::Claimed);
    wire.read_end = soon();
    let mut buf = [0; 4];
    let error = wire.read(&mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    // Output has its own time, although that of the read is over.
    assert_eq!(wire.write(b"out").unwrap(), 3);
    peer.write_all(b"in").unwrap();
    wire.read_end = Deadline::Never;
    assert_eq!(wire.read(&mut buf).unwrap(), 2);

    wire.write_end = soon();
    let error = loop {
        if let Err(error) = wire.write(&[0; 1 << 16]) {
            break error;
        }
    };
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(
        crate::exchange::Exchange::after_read(
            crate::failure::Failed::wire(error),
            &crate::ServerConn::new()
        )
        .is_err()
    );
}

/// The slice of a read ends by the system's time, and the read itself by that of a clock
/// that tells nobody of it.
#[test]
fn a_read_on_a_clock_that_stands_still_comes_back() {
    const HOUR: Duration = Duration::from_secs(3600);
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let (_peer, mut wire) = wire(Registration::Claimed);
        let clock = straumr_test_support::HandClock::new();
        wire.clock = clock.handle();
        wire.slot = None;
        wire.read_end = Deadline::after(clock.time(), HOUR);
        wire.slice = Some(Instant::now() + Duration::from_millis(20));
        let read = wire.read(&mut [0]).unwrap_err();
        assert_eq!(read.kind(), ErrorKind::WouldBlock);
        assert!(
            !wire
                .read_end
                .passed(clock.time())
                .expect("one server clock")
        );

        wire.slice = None;
        let read = std::thread::scope(|scope| {
            let reading = scope.spawn(|| wire.read(&mut [0]).unwrap_err());
            // Asked before each wait, so it is not the first one that ends it.
            let asked = clock.readings().count();
            straumr_test_wait::eventually("more waits", || clock.readings().count() > asked + 4);
            clock.slip(HOUR);
            reading.join().unwrap()
        });
        assert_eq!(read.kind(), ErrorKind::WouldBlock);
    });
}

/// The peer takes nothing and there is no limit to that, or one that ends
/// after everything that is to be noticed.
#[test]
fn a_stop_ends_the_wait_for_output_unless_that_is_the_goodbye() {
    use ErrorKind::{ConnectionAborted, TimedOut};
    // Where a stop ends nothing this does.
    const WRITE_TIME: Duration = Duration::from_secs(2);
    for (fate, head, closing, expected) in [
        (Fate::Stopped, true, false, ConnectionAborted),
        (Fate::Stopped, true, true, TimedOut),
        (Fate::Stopped, false, false, TimedOut),
        (Fate::Evicted, true, false, ConnectionAborted),
        (Fate::Evicted, true, true, ConnectionAborted),
        (Fate::Forced, true, true, ConnectionAborted),
        (Fate::Forced, false, false, ConnectionAborted),
    ] {
        let at = format!("{fate:?} head={head} closing={closing}");
        let (_peer, mut wire) = wire(if head {
            Registration::Head
        } else {
            Registration::Claimed
        });
        wire.closing = closing;
        wire.write_end = Deadline::after(Reading::system(), WRITE_TIME);
        let slot = Arc::clone(wire.slot.as_ref().unwrap());
        let end = std::thread::scope(|scope| {
            let writing = scope.spawn(|| fill(&mut wire));
            // There is no room by then and it waits for some. It ends the same if not.
            // real-time: nothing tells when it does.
            std::thread::sleep(Duration::from_millis(100));
            slot.meet(fate);
            writing.join().unwrap()
        });
        // The system may be the first to say so once both sides are shut.
        assert!(
            end == expected || (matches!(fate, Fate::Forced) && end == ErrorKind::BrokenPipe),
            "{at}: {end:?}"
        );
    }
}

/// A look at the client waits for no room, whatever there is to answer. The
/// end comes at once, and an answer that a client still wants goes out once
/// there is room. Over TCP it may have gone out before.
#[cfg(feature = "web")]
#[test]
fn a_look_does_not_wait_for_a_client_that_takes_nothing() {
    use straumr_pki::RootCertStore;
    use straumr_tls::tls::{ClientConfig, ClientPolicy, ProtocolVersion, Trust};
    /// What each look is given, and is not to wait for.
    const LOOK_TIME: Duration = Duration::from_secs(10);
    let versions = [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3];
    let cases = versions.map(|version| Ends::each().map(move |ends| (version, ends)));
    for (version, Ends { near, far, room }) in cases.into_iter().flatten() {
        let held = room == straumr_test_base::Room::UntilRead;
        let at = format!("{version:?} held={held}");
        let identity = crate::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let client = ClientConfig::builder(
            ClientPolicy::public().versions(&[version]),
            Trust::roots(roots).unwrap(),
        )
        .server_name("localhost")
        .build()
        .unwrap();
        let acceptor = crate::tls::Acceptor::new(identity).unwrap();
        let connecting = std::thread::spawn(move || {
            TlsStream::new(far, Connection::client(&client).unwrap()).unwrap()
        });
        let socket = blocking::Socket::new(near).unwrap();
        let mut stream = Channel::accept(
            acceptor.connection(crate::HttpProtocol::Http1),
            Arc::new(socket.release()),
            None,
            Deadline::after(Reading::system(), LOOK_TIME),
            system(),
        )
        .unwrap();
        let mut peer = connecting.join().unwrap();
        let ends = version == ProtocolVersion::TLSv1_2;
        if ends {
            peer.close().unwrap();
        } else {
            peer.request_key_update().unwrap();
            peer.flush().unwrap();
        }
        // There is something to answer once the look begins.
        straumr_test_base::arrived("a record", &stream.socket, |data| match data {
            [_, _, _, high, low, rest @ ..] => {
                rest.len() >= usize::from(u16::from_be_bytes([*high, *low]))
            }
            _ => false,
        });
        straumr_test_base::fill(&stream.socket);
        peer.get_ref().set_nonblocking(true).unwrap();
        let start = Instant::now();
        let mut buf = [0; 9];
        // Until it has heard the end or the update, whatever became of the answer.
        while ends || stream.tls.connection().peer_key_updates() == 0 {
            assert!(start.elapsed() < LOOK_TIME / 2, "{at}: not heard");
            let read = stream.try_read(
                &mut buf,
                straumr_base::time::Remaining::For(LOOK_TIME).into(),
                &mut { crate::tuning::PROBE_READS },
            );
            if ends && read.as_ref().is_ok_and(Option::is_some) {
                assert_eq!(read.unwrap(), Some(0));
                break;
            }
            assert_eq!(read.unwrap(), None);
            // real-time: the pause between two looks, which have to be quick by the same time.
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(start.elapsed() < LOOK_TIME / 2, "it waits");
        assert!(stream.tls.output_owed() || !held, "{at}: there is no room");
        if ends {
            continue;
        }
        let seen = stream.tls.connection();
        assert_eq!((seen.peer_key_updates(), seen.sent_key_updates()), (1, 1));
        assert!(stream.offer().unwrap() || !held, "{at}: there is no room");
        // It has not failed either then.
        while stream.offer().unwrap() {
            assert!(start.elapsed() < LOOK_TIME, "it never goes out");
            let mut tcp: &TcpStream = peer.get_ref();
            let _read = tcp.read(&mut [0; 1 << 16]);
        }
    }
}

/// Whichever of the two clocks stands still, or is far from the other.
#[test]
fn a_stream_goes_by_the_clock_of_whoever_drives_it() {
    use straumr_pki::RootCertStore;
    use straumr_test_support::HandClock;
    use straumr_test_wait::{eventually, patience, watched};
    use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
    const HOUR: Duration = Duration::from_secs(3600);
    const SHORT: Duration = Duration::from_millis(20);
    watched(patience(), || {
        let identity = crate::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
            .server_name("localhost")
            .build()
            .unwrap();
        let acceptor = crate::tls::Acceptor::new(identity).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hand = HandClock::at(Instant::now() + HOUR);
        for (own, drivers, end) in [
            (
                hand.handle(),
                system(),
                Deadline::after(Reading::system(), SHORT),
            ),
            (system(), hand.handle(), Deadline::after(hand.time(), HOUR)),
        ] {
            let client = client.clone();
            let connecting = std::thread::spawn(move || {
                let tcp = TcpStream::connect(addr).unwrap();
                TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap()
            });
            let socket = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
            let mut stream = Channel::accept(
                acceptor.connection(crate::HttpProtocol::Http1),
                Arc::new(socket.release()),
                None,
                Deadline::Never,
                own,
            )
            .unwrap();
            let _peer = connecting.join().unwrap();
            let read = std::thread::scope(|scope| {
                let reading = scope.spawn(|| {
                    blocking::Stream::read_within(
                        &mut stream,
                        &mut [0],
                        straumr_base::time::MAX_WAIT,
                        blocking::Bounds::new(
                            &drivers,
                            end,
                            straumr_base::time::Remaining::For(HOUR * 9),
                        ),
                    )
                });
                if !straumr_base::time::keeps_system_time(&*drivers) {
                    let asked = hand.readings().count();
                    eventually("more waits", || hand.readings().count() > asked + 4);
                    assert!(!reading.is_finished(), "by the system's time");
                    hand.slip(HOUR);
                }
                reading.join().unwrap()
            });
            assert_eq!(read.unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    });
}

/// What has room goes out after an eviction, and nothing is waited for: a
/// peer that takes a little now and then would hold the place for ever.
#[test]
fn an_evicted_peer_gets_what_it_takes_at_once() {
    let (_peer, mut wire) = wire(Registration::Head);
    wire.closing = true;
    wire.write_end = Deadline::after(Reading::system(), Duration::from_secs(5));
    let slot = Arc::clone(wire.slot.as_ref().unwrap());
    slot.meet(Fate::Evicted);
    assert_eq!(wire.write(b"goodbye").unwrap(), 7);
    assert_eq!(fill(&mut wire), ErrorKind::ConnectionAborted);
    // Best of a few, since any one of them may be held up.
    let quickest = (0..5).map(|_| {
        let start = Instant::now();
        assert_eq!(fill(&mut wire), ErrorKind::ConnectionAborted);
        start.elapsed()
    });
    assert!(quickest.min().unwrap() < endpoint::SAMPLE / 2);
}

#[test]
fn a_connection_cut_off_did_not_lose_its_peer() {
    for (fate, drain) in [(Fate::Forced, DRAIN), (Fate::Stopped, Duration::ZERO)] {
        for head in [false, true] {
            let (_peer, mut wire) = wire(if head {
                Registration::Head
            } else {
                Registration::Claimed
            });
            wire.closing = true;
            let slot = wire.slot.as_ref().unwrap();
            slot.set_drain(Timeout::After(drain));
            slot.meet(fate);
            let expected = match fate {
                Fate::Forced => crate::Cancelled::Forced,
                _ => crate::Cancelled::DrainExpired,
            };
            // Both directions stop before touching the socket, even with room.
            for read in [false, true] {
                let reason = Arc::new(std::sync::OnceLock::new());
                wire.opening = Some(Arc::clone(&reason));
                let error = if read {
                    wire.read(&mut [0; 4])
                } else {
                    wire.write(b"late")
                }
                .unwrap_err();
                assert_eq!(error.kind(), expected.kind());
                assert!(matches!(reason.get(), Some(Halt::Over(actual)) if *actual == expected));
            }
        }
    }
}

/// The TLS stream may keep it to itself, so the outbox hears of it here.
#[cfg(feature = "web")]
#[test]
fn a_record_not_sent_in_time_fails_the_outbox() {
    use crate::{
        blocking::{outbox::Outbox, park::Poller},
        threads::Threads,
    };
    let (_peer, mut wire) = wire(Registration::Claimed);
    let (poller, watcher) = Poller::start(
        straumr_host::BlockingClock::system(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let outbox = Outbox::new(
        (
            Endpoint::Tcp(Arc::clone(&wire.socket)),
            crate::test_key(1, 0),
        ),
        &poller,
        straumr_host::BlockingClock::system(),
        crate::life::Limits::listener(
            crate::admission::Hall::detached(),
            Deadline::Never,
            system(),
        ),
        (1, Timeout::After(DRAIN)),
    );
    wire.outlet = Outlet::Queue(Arc::clone(&outbox));
    // No call of a session goes on, so it waits for the socket itself. Each write has its own
    // time, or that of one could be over before it gets there.
    let error = loop {
        wire.write_end = soon();
        if let Err(error) = wire.write(&[0; 1 << 16]) {
            break error;
        }
    };
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(matches!(outbox.check(), Err(Halt::Budget(Budget::Write))));
    drop(watcher);
}

/// The server ends the socket when the output of a parked session has
/// failed. That is not the peer cutting its records short.
#[cfg(feature = "web")]
#[test]
fn a_failed_queue_is_not_taken_for_the_end_of_the_peer() {
    use crate::{
        blocking::{outbox::Outbox, park::Poller},
        threads::Threads,
    };
    let (_peer, mut wire) = wire(Registration::Claimed);
    let (poller, watcher) = Poller::start(
        straumr_host::BlockingClock::system(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let outbox = Outbox::new(
        (
            Endpoint::Tcp(Arc::clone(&wire.socket)),
            crate::test_key(1, 0),
        ),
        &poller,
        straumr_host::BlockingClock::system(),
        crate::life::Limits::listener(
            crate::admission::Hall::detached(),
            Deadline::Never,
            system(),
        ),
        (1, Timeout::After(DRAIN)),
    );
    wire.outlet = Outlet::Queue(Arc::clone(&outbox));
    drop(outbox.fail(Halt::Budget(Budget::Write)));
    for probe in [None, Some(1)] {
        wire.probe = probe;
        let error = wire.read(&mut [0; 4]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut, "{error:?}");
    }
    drop(watcher);
}

/// The end of what a head reader reads is its own server's doing then,
/// and that of anybody else the peer's.
#[test]
fn a_stop_is_not_taken_for_the_end_of_the_peer() {
    for head in [true, false] {
        let (peer, mut wire) = wire(if head {
            Registration::Head
        } else {
            Registration::Claimed
        });
        let slot = Arc::clone(wire.slot.as_ref().unwrap());
        slot.meet(Fate::Stopped);
        assert!(wire.remaining().is_ok());
        if !head {
            peer.shutdown(std::net::Shutdown::Write).unwrap();
        }
        for probe in [None, Some(1)] {
            wire.probe = probe;
            let result = wire.read(&mut [0; 4]).map_err(|error| error.kind());
            let expected = if head {
                // Nothing shuts the read side there.
                let quiet = cfg!(windows) && probe.is_some();
                Err(if quiet {
                    ErrorKind::WouldBlock
                } else {
                    ErrorKind::ConnectionAborted
                })
            } else {
                Ok(0)
            };
            assert_eq!(result, expected, "{probe:?}");
        }
    }
}

/// A record begins in one block and ends in the next. The time of that begins as the first is
/// out, and what has gone of it then counts towards the one after.
#[test]
fn each_block_of_a_record_has_its_own_time() {
    let block = crate::BLOCK;
    let clock = straumr_test_support::HandClock::new();
    let (mut stream, _client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
    let wire = stream.channel.tls.get_mut();
    wire.clock = clock.handle();
    let after = |time| Deadline::At(clock.time() + time);
    let mut pace = Pace::new(Timeout::After(DRAIN));
    pace.watch(true, clock.time());
    wire.write_end = pace.end();
    wire.pace = Some((pace, Deadline::Never));
    let first = after(DRAIN);
    wire.write_all(&[7; 200]).unwrap();
    assert_eq!(wire.write_end, first);
    clock.slip(DRAIN * 3 / 4);
    wire.write_all(&vec![7; block]).unwrap();
    let second = after(DRAIN);
    assert_eq!(wire.write_end, second);
    // Of this one 200 bytes are out already, so a piece that is one byte short changes nothing.
    clock.slip(DRAIN / 2);
    wire.write_all(&vec![7; block - 201]).unwrap();
    assert_eq!(wire.write_end, second);
    clock.slip(DRAIN / 2);
    let late = wire.write(&[7]).unwrap_err();
    assert_eq!(late.kind(), ErrorKind::TimedOut);
    // Whatever the pace says, the connection has its own end.
    let mut pace = Pace::new(Timeout::Off);
    pace.watch(true, clock.time());
    let end = after(DRAIN);
    wire.write_end = end;
    wire.pace = Some((pace, end));
    wire.write_all(&vec![7; block]).unwrap();
    assert_eq!(wire.write_end, end);
}

#[test]
fn a_driver_panic_stands_even_after_a_recall() {
    use crate::failure::{FailureCause, stands};
    struct Panics;
    impl Read for Panics {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("unexpected read")
        }
    }
    impl Write for Panics {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("unexpected write")
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("flush")
        }
    }

    let (_server, client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
    let mut stream = client.try_map_transport(|_| Ok(Panics)).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stream.flush()));
    assert_eq!(panic.unwrap_err().downcast_ref(), Some(&"flush"));
    let check = |error: io::Error| {
        assert_eq!(FailureCause::wire(&error), FailureCause::Internal);
        assert!(stands(&Halt::from(error)));
    };
    check(stream.flush().unwrap_err());
    #[cfg(feature = "web")]
    {
        let kept = crate::failure::Kept::new(stream.flush().unwrap_err());
        check(kept.told());
        check(kept.into_cause().into_io());
    }
}

#[cfg(feature = "web")]
impl Channel {
    pub(crate) fn abort_next_read(&mut self) {
        self.tls.get_mut().fail_read = Some(straumr_test_host::socket_abort());
    }
}

#[test]
fn a_socket_abort_after_tls_took_plaintext_keeps_its_code() {
    let (mut stream, _peer) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
    let abort = straumr_test_host::socket_abort();
    let code = abort.raw_os_error().unwrap();
    stream.channel.tls.get_mut().fail_send = Some(abort);
    assert_eq!(stream.write(b"x").unwrap(), 1);
    assert_eq!(stream.flush().unwrap_err().raw_os_error(), Some(code));
    assert_eq!(stream.write(b"y").unwrap_err().raw_os_error(), Some(code));
    assert_eq!(stream.close().unwrap_err().raw_os_error(), Some(code));
}
