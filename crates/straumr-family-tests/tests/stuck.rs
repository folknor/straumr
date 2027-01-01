//! A blocking WebSocket over TLS whose peer sends and takes nothing. What the peer
//! says is still heard, and is no silence, through one TLS stream and through two. And
//! once the peer takes something, a read sends the rest.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_base::time::Timeout;
use straumr_host::socket::TimedSocket;
use straumr_test_host::Peer;
use straumr_test_support::HandClock;
use straumr_test_tls::ServerCertificate;
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, ServerConfig, ServerPolicy, Trust},
};
use straumr_ws::{ClientHandshake, Keepalive, Message, blocking::WebSocket};

const IDLE: Duration = Duration::from_secs(60);
const WRITE: Duration = Duration::from_millis(50);
const BLOCK: usize = 60_000;

fn configs() -> (straumr_tls::tls::ClientTarget, ServerConfig) {
    let client = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("localhost")
    .build()
    .unwrap();
    let identity = ServerCertificate::loopback(&[]).identity();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    (client, server)
}

fn sockets() -> (TimedSocket, Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = Peer::accept(&listener, straumr_test_support::patience());
    (TimedSocket::new(client).unwrap(), server)
}

/// Does `work` and shuts `socket` down if that takes too long. The client has no read
/// timeout, so a wrong wait would be for ever.
fn guarded(socket: TcpStream, work: impl FnOnce()) {
    let shut = move || socket.shutdown(std::net::Shutdown::Both).unwrap();
    straumr_test_support::guarded(shut, work);
}

/// Waits until `socket` has input. What a peer has sent can come later: with an earlier
/// small segment unacknowledged its system holds the next one back, for as long as this
/// side's puts off the acknowledgement. Nobody but the caller reads meanwhile.
fn arrived(socket: &TcpStream) {
    straumr_test_support::arrived("input", socket, |_| true);
}

/// One TLS session over what is already there.
fn secured<C, P>(client: C, server: P) -> (TlsStream<C>, TlsStream<P>)
where
    C: Read + Write,
    P: Read + Write + Send + 'static,
{
    let (client_config, server_config) = configs();
    let server =
        thread::spawn(move || TlsStream::new(server, Connection::server(&server_config)).unwrap());
    let client = TlsStream::new(client, Connection::client(&client_config).unwrap()).unwrap();
    (
        client,
        straumr_test_support::joined("server", straumr_test_support::patience(), server),
    )
}

/// Sends blocks until the peer has no room for more, and says how many. A message whose
/// sending timed out is accepted. The system can find more room a little later, and that
/// is over once nothing has moved for a while.
fn fill<C: straumr_host::stream::BoundedIo>(ws: &mut WebSocket<C>) -> usize {
    let block = vec![7; BLOCK];
    let (mut sent, mut stuck) = (0, 0);
    while stuck < 5 {
        let gone = if stuck == 0 {
            sent += 1;
            ws.send_binary(&block)
        } else {
            ws.flush()
        };
        stuck = if gone.is_ok() { 0 } else { stuck + 1 };
    }
    sent
}

/// `client` has a write timeout and none for its reads, so a wait for input that never
/// comes would be for ever. `patience` sets one where silence is expected. `nudge` has the
/// TLS next to the socket ask for new keys. `socket` is that of the client.
fn talk<C, P>(
    socket: &TcpStream,
    client: C,
    server: P,
    patience: impl Fn(&mut C, Timeout),
    nudge: impl FnOnce(&mut P),
) where
    C: straumr_host::stream::BoundedIo,
    P: Read + Write + Send + 'static,
{
    let clock = HandClock::new();
    let connection = ClientHandshake::try_new().unwrap().connection().unwrap();
    let mut ws = WebSocket::from_upgraded_with_clock(client, &[], connection, clock.handle());
    ws.set_keepalive(Keepalive::new().with_idle_timeout(IDLE));
    let mut peer = WebSocket::from_upgraded(
        straumr_ws::blocking::Untimed(server),
        &[],
        straumr_ws::Connection::server(),
    );

    let sent = fill(&mut ws);
    patience(ws.get_mut(), WRITE.into());
    assert!(ws.read().unwrap_err().is_timeout(), "nothing has come");
    nudge(peer.get_mut());
    assert!(ws.read().unwrap_err().is_timeout(), "no message has come");
    patience(ws.get_mut(), Timeout::Off);
    for text in ["one", "two"] {
        peer.send_text(text).unwrap();
        arrived(socket);
        // Nobody has looked for so long.
        clock.advance(IDLE * 2);
        assert_eq!(ws.read().unwrap(), Message::text(text));
    }
    // From here on the peer says nothing until it has every message, and nobody
    // flushes: the read alone gets the rest out.
    let reader = thread::spawn(move || {
        // real-time: the read has to find no room first, and nothing tells of that.
        thread::sleep(WRITE * 2);
        for _ in 0..sent {
            assert_eq!(peer.read().unwrap(), Message::Binary(vec![7; BLOCK]));
        }
        peer.send_text("all of it").unwrap();
        assert!(peer.read().unwrap().is_close());
    });
    assert_eq!(ws.read().unwrap(), Message::text("all of it"));
    while let Err(error) = ws.finish() {
        assert!(error.is_timeout(), "{error}");
    }
    straumr_test_support::joined("reader", straumr_test_support::patience(), reader);
}

#[test]
fn a_peer_that_takes_nothing_is_heard_over_a_socket() {
    let (mut client, server) = sockets();
    client.set_write_timeout(Timeout::After(WRITE));
    let socket = client.get_ref().try_clone().unwrap();
    let seen = socket.try_clone().unwrap();
    guarded(socket, || {
        talk(&seen, client, server, TimedSocket::set_read_timeout, |_| ());
    });
}

/// Both ends are in the middle of a message, and both only read.
#[test]
fn two_ends_that_are_stuck_get_each_other_going() {
    let (mut client, mut server) = sockets();
    client.set_write_timeout(Timeout::After(WRITE));
    server.set_write_timeout(Timeout::After(WRITE));
    let socket = client.get_ref().try_clone().unwrap();
    guarded(socket, || {
        let (client, server) = secured(client, server);
        let connection = ClientHandshake::try_new().unwrap().connection().unwrap();
        let mut near = WebSocket::from_upgraded(client, &[], connection);
        let mut far = WebSocket::from_upgraded(
            straumr_ws::blocking::Untimed(server),
            &[],
            straumr_ws::Connection::server(),
        );
        let (to_far, to_near) = (fill(&mut near), fill(&mut far));
        let other = thread::spawn(move || {
            for _ in 0..to_far {
                assert_eq!(far.read().unwrap(), Message::Binary(vec![7; BLOCK]));
            }
            while let Err(error) = far.finish() {
                assert!(error.is_timeout(), "{error}");
            }
        });
        for _ in 0..to_near {
            assert_eq!(near.read().unwrap(), Message::Binary(vec![7; BLOCK]));
        }
        assert!(near.read().unwrap().is_close());
        straumr_test_support::joined("other", straumr_test_support::patience(), other);
    });
}

#[test]
fn a_peer_that_takes_nothing_is_heard_over_tls() {
    let (mut client, server) = sockets();
    client.set_write_timeout(Timeout::After(WRITE));
    let socket = client.get_ref().try_clone().unwrap();
    let seen = socket.try_clone().unwrap();
    guarded(socket, || {
        let (client, server) = secured(client, server);
        let patience = |tls: &mut TlsStream<TimedSocket>, time| {
            tls.get_mut().set_read_timeout(time);
        };
        talk(&seen, client, server, patience, |tls| {
            tls.request_key_update().unwrap();
            arrived(&seen);
        });
    });
}

/// As to an origin through an https proxy.
#[test]
fn a_peer_that_takes_nothing_is_heard_over_tls_within_tls() {
    let (mut client, server) = sockets();
    client.set_write_timeout(Timeout::After(WRITE));
    let socket = client.get_ref().try_clone().unwrap();
    let seen = socket.try_clone().unwrap();
    guarded(socket, || {
        let (client, server) = secured(client, server);
        let (client, server) = secured(client, server);
        let patience = |tls: &mut TlsStream<TlsStream<TimedSocket>>, time| {
            tls.get_mut().get_mut().set_read_timeout(time);
        };
        talk(&seen, client, server, patience, |tls| {
            tls.get_mut().request_key_update().unwrap();
            arrived(&seen);
        });
    });
}
