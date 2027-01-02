//! What a session does with a stream it has taken over from the blocking server, above all a
//! WebSocket with timers of its own. No timeout is set on the stream unless a test says so.
#![cfg(feature = "web")]
use std::{
    io::{ErrorKind, Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
    thread,
    time::Duration,
};
use straumr_server::{
    BodyLimit, Method,
    web::{
        App, Reply, Upgraded,
        blocking::{Server, Stream},
    },
};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, Connection, ConnectionOptions, Endpoint, Error, Keepalive,
    Message, NonZeroDuration, Transport, WsError,
    blocking::{self, TimedSocket, WebSocket},
};

use crate::support;
use support::{BEYOND, Running};

const SHORT: Duration = Duration::from_millis(50);
const BLOCK: usize = 1 << 18;

/// Sends messages until one of them ends in an error, to a peer that reads nothing. The system
/// takes some of them, however many. How many there are with the last one, which is not out yet
/// and which nobody has to send again.
fn flood(ws: &mut WebSocket<impl straumr_host::stream::BoundedIo>) -> (usize, Error) {
    let block = vec![7; BLOCK];
    let mut sent = 1;
    loop {
        match ws.send_binary(&block) {
            Ok(()) => sent += 1,
            Err(error) => return (sent, error),
        }
    }
}

/// A server whose sessions tell when they are done.
struct Sessions {
    running: Running,
    tls: Option<Client>,
    /// Told by every session that has come to its end, which one that panics has not.
    done: Receiver<()>,
}
#[cfg(feature = "tls")]
type Client = straumr_tls::tls::ClientTarget;
#[cfg(not(feature = "tls"))]
type Client = std::convert::Infallible;

impl Sessions {
    /// `session` has each connection from its upgrade on.
    fn start(
        tls: bool,
        session: impl Fn(WebSocket<Stream>, Connection) + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(tls, |_| {}, session)
    }

    fn start_with(
        tls: bool,
        set: impl FnOnce(&mut Server),
        session: impl Fn(WebSocket<Stream>, Connection) + Send + Sync + 'static,
    ) -> Self {
        let session = Arc::new(session);
        let (tell, done) = mpsc::channel();
        let mut server = Server::new(App::default());
        set(&mut server);
        let clock = server.config.transport.clocks.clock().clone();
        let app = Arc::get_mut(&mut server.app).unwrap();
        app.routes.add(
            Method::GET,
            "/ws",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |req| {
                let upgrade = AcceptPolicy::new()
                    .with_endpoint(Endpoint::Known(if tls {
                        Transport::Tls
                    } else {
                        Transport::Plain
                    }))
                    .upgrade(&req.http1().unwrap(), req.info().connection.id)
                    .unwrap();
                let (session, tell) = (Arc::clone(&session), tell.clone());
                let clock = straumr_host::BlockingClock::new(clock.clone()).unwrap();
                Reply::takeover(upgrade.into_parts().0, move |up: Upgraded<Stream>| {
                    let ws = WebSocket::from_upgraded_with_clock(
                        up.stream,
                        &up.leftover,
                        Connection::server(),
                        clock,
                    );
                    session(ws, Connection::server());
                    tell.send(()).unwrap();
                    Ok(())
                })
            }),
        );
        let (listener, addr) = support::loopback();
        let (server, tls) = with_security(server, listener, tls);
        Self {
            running: crate::serving(addr, server),
            tls,
            done,
        }
    }

    fn connect(
        &self,
    ) -> WebSocket<blocking::Untimed<Box<dyn straumr_host::stream::Punctual + Send>>> {
        let socket = self.running.connect().into_timed();
        let stream = secured(socket, self.tls.as_ref());
        let handshake = ClientHandshake::template();
        let end = straumr_base::time::Cutoff::after(
            straumr_host::SystemClock::shared().clone(),
            straumr_base::time::Timeout::Off,
        );
        blocking::connect_until(
            blocking::Untimed(stream),
            straumr_ws::Destination::new("localhost", "/ws").unwrap(),
            &handshake,
            &end,
        )
        .unwrap()
        .0
    }

    /// Behind its one session.
    fn finish(self) {
        next(&self.done);
        self.running.finish();
    }
}

#[cfg(feature = "tls")]
fn trusting(identity: &straumr_server::tls::Identity) -> Client {
    let config = support::trusting(straumr_tls::tls::ClientPolicy::public(), identity);
    config.build().unwrap()
}
#[cfg(feature = "tls")]
fn with_security(server: Server, listener: TcpListener, tls: bool) -> (Server, Option<Client>) {
    use straumr_server::tls::{Acceptor, Identity};
    if !tls {
        return (server.tcp(listener), None);
    }
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let client = trusting(&identity);
    let acceptor = Acceptor::new(identity).unwrap();
    (server.tls(listener, acceptor), Some(client))
}
#[cfg(not(feature = "tls"))]
fn with_security(server: Server, listener: TcpListener, _: bool) -> (Server, Option<Client>) {
    (server.tcp(listener), None)
}

#[cfg(feature = "tls")]
fn secured(
    socket: TimedSocket,
    tls: Option<&Client>,
) -> Box<dyn straumr_host::stream::Punctual + Send> {
    use straumr_tls::{TlsStream, tls::Connection};
    match tls {
        Some(config) => {
            Box::new(TlsStream::new(socket, Connection::client(config).unwrap()).unwrap())
        }
        None => Box::new(socket),
    }
}
#[cfg(not(feature = "tls"))]
fn secured(
    socket: TimedSocket,
    _: Option<&Client>,
) -> Box<dyn straumr_host::stream::Punctual + Send> {
    Box::new(socket)
}

fn kinds() -> impl Iterator<Item = bool> {
    [false, true]
        .into_iter()
        .take(if cfg!(feature = "tls") { 2 } else { 1 })
}

fn next<T>(heard: &Receiver<T>) -> T {
    heard
        .recv_timeout(patience())
        .expect("the session is stuck")
}

/// The only thing that is set is the keepalive.
#[test]
fn a_keepalive_runs_while_a_session_waits() {
    for tls in kinds() {
        let (ended, end) = mpsc::channel();
        let clock = HandClock::new();
        let (ready, turns) = mpsc::channel();
        let set =
            |server: &mut Server| server.config.transport.clocks.monotonic = Some(clock.handle());
        let server = Sessions::start_with(tls, set, move |mut ws, _| {
            ws.set_keepalive(
                Keepalive::new()
                    .with_ping_interval(NonZeroDuration::new(SHORT).unwrap())
                    .with_idle_timeout(SHORT * 20),
            );
            loop {
                ready.send(()).unwrap();
                match ws.read() {
                    Ok(Message::Pong(_)) => {}
                    other => break ended.send(other).unwrap(),
                }
            }
        });
        let mut client = server.connect();
        // Each is answered, so there is another.
        for _ in 0..3 {
            next(&turns);
            clock.advance(SHORT);
            assert!(matches!(client.read(), Ok(Message::Ping(_))));
        }
        // From here on nobody answers. Let the third Pong arrive first.
        next(&turns);
        clock.advance(SHORT * 20);
        assert!(matches!(
            next(&end),
            Err(Error::Protocol(WsError::IdleTimeout))
        ));
        drop(client);
        server.finish();
    }
}

/// The peer reads nothing, and says nothing before it has all of a message.
#[test]
fn a_session_goes_on_with_output_that_was_cut() {
    for tls in kinds() {
        let (cut, was_cut) = mpsc::channel();
        let server = Sessions::start(tls, move |mut ws, _| {
            ws.get_mut()
                .try_set_write_timeout(straumr_base::time::Timeout::After(SHORT))
                .unwrap();
            let (sent, error) = flood(&mut ws);
            assert!(error.is_timeout() && ws.connection().is_open(), "{error:?}");
            cut.send(sent).unwrap();
            assert_eq!(ws.read().unwrap(), Message::text("all of it"));
            ws.get_mut()
                .try_set_write_timeout(straumr_base::time::Timeout::Off)
                .unwrap();
            ws.send_text("so it is").unwrap();
            ws.shutdown().unwrap();
        });
        let mut client = server.connect();
        for _ in 0..next(&was_cut) {
            assert_eq!(client.read().unwrap(), Message::Binary(vec![7; BLOCK]));
        }
        client.send_text("all of it").unwrap();
        assert_eq!(client.read().unwrap(), Message::text("so it is"));
        assert!(client.read().unwrap().is_close());
        // A TLS stream says so only of a goodbye.
        assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
        client
            .get_mut()
            .0
            .say_goodbye(straumr_host::stream::Confirmation::Wait)
            .unwrap();
        drop(client);
        server.finish();
    }
}

/// The write timeout of the connection, which is not that of the stream.
#[test]
fn a_write_timeout_of_the_connection_ends_a_send() {
    for tls in kinds() {
        let (ended, end) = mpsc::channel();
        let server = Sessions::start(tls, move |ws, _| {
            let conn = ConnectionOptions::new().with_write_timeout(SHORT).server();
            let mut ws = WebSocket::from_upgraded(ws.into_inner(), &[], conn);
            ws.get_mut()
                .try_set_write_timeout(straumr_base::time::Timeout::Off)
                .unwrap();
            ended.send(flood(&mut ws).1).unwrap();
        });
        let client = server.connect();
        assert!(matches!(next(&end), Error::Protocol(WsError::WriteTimeout)));
        drop(client);
        server.finish();
    }
}

/// Once, whether the session waits for input alone or for room as well, and the idle time that
/// is over by then counts only after a look.
#[test]
fn a_stop_is_told_wherever_a_session_reads() {
    for tls in kinds() {
        for stuck in [false, true] {
            let (tell, told) = mpsc::channel();
            let (says, said) = mpsc::channel();
            let server = Sessions::start(tls, move |mut ws, _| {
                let mut sent = 0;
                if stuck {
                    ws.get_mut()
                        .try_set_write_timeout(straumr_base::time::Timeout::After(SHORT))
                        .unwrap();
                    let (all, error) = flood(&mut ws);
                    assert!(error.is_timeout());
                    sent = all;
                }
                says.send(sent).unwrap();
                tell.send(true).unwrap();
                let Err(Error::Io(error)) = ws.read() else {
                    panic!("no word of the stop")
                };
                let recalled = matches!(
                    straumr_host::stream::after_read(&error),
                    straumr_host::stream::AfterRead::Recalled
                );
                tell.send(recalled).unwrap();
                // The client takes what is left, in its own time.
                ws.get_mut()
                    .try_set_write_timeout(straumr_base::time::Timeout::Off)
                    .unwrap();
                assert_eq!(ws.read().unwrap(), Message::text("one more"));
                ws.shutdown().unwrap();
                tell.send(true).unwrap();
            });
            let mut client = server.connect();
            assert!(next(&told));
            // real-time: it is most likely in its read by then, and hears the same if not.
            thread::sleep(SHORT);
            server.running.stop();
            assert!(next(&told), "tls={tls} stuck={stuck}");
            client.send_text("one more").unwrap();
            for _ in 0..next(&said) {
                assert!(client.read().unwrap().is_data());
            }
            assert!(client.read().unwrap().is_close());
            // The server ends first. A client that is gone by then answers that with a reset.
            assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
            client
                .get_mut()
                .0
                .say_goodbye(straumr_host::stream::Confirmation::Wait)
                .unwrap();
            drop(client);
            assert!(next(&told));
            server.finish();
        }
    }
}

/// The end of the connection is no timer of the WebSocket and no timeout of the stream, also
/// where the session waits for input and for room at once.
#[test]
fn the_time_of_the_connection_ends_a_read_whose_output_is_stuck() {
    use straumr_server::Cancelled;
    for tls in kinds() {
        let clock = HandClock::new();
        let (stuck, late) = mpsc::channel();
        let (ended, end) = mpsc::channel();
        let limit = |server: &mut Server| {
            server.config.transport.connection_timeout = straumr_base::time::Timeout::After(BEYOND);
            server.config.transport.clocks.monotonic = Some(clock.handle());
        };
        let server = Sessions::start_with(tls, limit, move |mut ws, _| {
            ws.get_mut()
                .try_set_write_timeout(straumr_base::time::Timeout::After(SHORT))
                .unwrap();
            assert!(flood(&mut ws).1.is_timeout());
            stuck.send(()).unwrap();
            ended.send(ws.read().unwrap_err()).unwrap();
        });
        let client = server.connect();
        eventually("a write that ran out of time", || {
            clock.advance(SHORT);
            late.try_recv().is_ok()
        });
        clock.advance(BEYOND);
        let Error::Io(error) = next(&end) else {
            panic!("another end")
        };
        let reason = error.get_ref().and_then(|e| e.downcast_ref());
        assert_eq!(
            reason,
            Some(&Cancelled::ConnectionDeadline),
            "tls={tls}: {error:?}"
        );
        drop(client);
        server.finish();
    }
}

/// It drops its socket as soon as it has the Close of the server, which may be before the server
/// has ended the stream or after that, and its system answers what still comes with a reset.
#[test]
fn a_departing_client_can_reset_the_socket_or_truncate_tls() {
    for tls in kinds() {
        for client_first in [false, true] {
            for _ in 0..8 {
                let (ended, end) = mpsc::channel();
                let server = Sessions::start(tls, move |mut ws, _| {
                    if client_first {
                        assert!(ws.read().unwrap().is_close());
                    }
                    ended.send(ws.shutdown()).unwrap();
                });
                let mut client = server.connect();
                if client_first {
                    client.close(straumr_ws::CloseCode::NORMAL).unwrap();
                }
                assert!(client.read().unwrap().is_close());
                drop(client);
                if let Err(error) = next(&end) {
                    // A reset can race a TLS EOF. Only the latter is truncation.
                    assert!(
                        tls && matches!(error, Error::Io(ref e) if e.kind() == ErrorKind::UnexpectedEof),
                        "{error:?}"
                    );
                    #[cfg(feature = "tls")]
                    if let Error::Io(e) = error {
                        assert_eq!(
                            straumr_tls::tls::Error::of(&e),
                            Some(&straumr_tls::tls::Error::Truncated)
                        );
                    }
                }
                server.finish();
            }
        }
    }
}

/// The stream of `tls::Acceptor::accept`, without any server around it.
#[cfg(feature = "tls")]
#[test]
fn a_websocket_over_an_accepted_tls_stream_keeps_its_timers() {
    use crate::bind::Loopback;
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::{TlsStream, tls::Connection as Tls};
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let config = trusting(&identity);
    let acceptor = Acceptor::new(identity).unwrap();
    for case in ["silence", "write"] {
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let (ended, end) = mpsc::channel();
        let acceptor = acceptor.clone();
        let session = thread::spawn(move || {
            let mut stream = acceptor
                .accept(listener.accept().unwrap().0, patience())
                .unwrap();
            stream.set_read_timeout(straumr_base::time::Timeout::Off);
            stream.set_write_timeout(straumr_base::time::Timeout::Off);
            let conn = Connection::server();
            let told = match case {
                "silence" => {
                    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
                    ws.set_keepalive(Keepalive::new().with_idle_timeout(SHORT));
                    ws.read().map(drop)
                }
                _ => {
                    let conn = ConnectionOptions::new().with_write_timeout(SHORT).server();
                    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
                    Err(flood(&mut ws).1)
                }
            };
            ended.send(told).unwrap();
        });
        let socket = straumr_test_host::Peer::loopback(addr).into_timed();
        let client = TlsStream::new(socket, Tls::client(&config).unwrap()).unwrap();
        let told = next(&end);
        let Err(Error::Protocol(error)) = &told else {
            panic!("{case}: {told:?}")
        };
        assert!(
            matches!(
                (case, error),
                ("silence", WsError::IdleTimeout) | ("write", WsError::WriteTimeout)
            ),
            "{case}: {error:?}"
        );
        drop(client);
        straumr_test_wait::joined("session", patience(), session);
    }
}

/// Zero is a look that does not wait, and it takes what is there.
#[test]
fn a_stream_with_no_time_takes_what_is_there() {
    for tls in kinds() {
        let server = Sessions::start(tls, |ws, _| {
            let mut stream = ws.into_inner();
            stream.set_read_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
            stream
                .try_set_write_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
                .unwrap();
            assert_eq!(stream.read(&mut []).unwrap(), 0);
            stream.write_all(b"\x81\x02go").unwrap();
            let mut got = Vec::new();
            while got.len() < 8 {
                let mut buf = [0; 8];
                match stream.read(&mut buf) {
                    Ok(n) => {
                        assert!(n > 0, "the client gave up");
                        got.extend_from_slice(&buf[..n]);
                    }
                    Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
                }
                thread::yield_now();
            }
            stream.close().unwrap();
        });
        let mut client = server.connect();
        assert_eq!(client.read().unwrap(), Message::text("go"));
        client.send_text("ok").unwrap();
        assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
        drop(client);
        server.finish();
    }
}

/// Its own TLS lies between, and the word of the stop comes through that as it is.
#[cfg(feature = "tls")]
#[test]
fn a_stop_is_told_through_a_tls_of_the_session() {
    use straumr_tls::{
        TlsStream,
        tls::{Connection, ServerConfig, ServerPolicy},
    };
    let own = straumr_server::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
    let client = trusting(&own);
    let config = ServerConfig::builder(ServerPolicy::public(), own)
        .build()
        .unwrap();
    let (tell, told) = mpsc::channel();
    let server = Sessions::start(false, move |ws, _| {
        let mut tls = TlsStream::new(ws.into_inner(), Connection::server(&config)).unwrap();
        tell.send(true).unwrap();
        let error = tls.read(&mut [0]).unwrap_err();
        let recalled = matches!(
            straumr_host::stream::after_read(&error),
            straumr_host::stream::AfterRead::Recalled
        );
        tell.send(recalled).unwrap();
        let mut byte = [0];
        tls.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
    });
    let ws = server.connect();
    let mut peer = TlsStream::new(ws.into_inner(), Connection::client(&client).unwrap()).unwrap();
    assert!(next(&told));
    // real-time: as in the test above.
    thread::sleep(SHORT);
    server.running.stop();
    assert!(next(&told));
    peer.write_all(b"x").unwrap();
    server.finish();
}
