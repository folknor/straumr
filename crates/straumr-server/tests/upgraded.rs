//! What a session does with a stream it has taken over from the blocking server, above all a
//! WebSocket with timers of its own. No timeout is set on the stream unless a test says so.
#![cfg(feature = "web")]
#[cfg(feature = "tls")]
use std::time::Instant;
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
use straumr_test_support::{HandClock, eventually, patience};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, Connection, Deadline, Endpoint, Error, Keepalive, Message,
    NonZeroDuration, Transport, WsError,
    blocking::{self, TimedSocket, WebSocket},
};

mod support;
use support::{BEYOND, Running};

const SHORT: Duration = Duration::from_millis(50);
/// More than the system keeps for a peer that takes nothing.
const FLOOD: usize = 16 << 20;

/// A server whose sessions tell when they are done.
struct Sessions {
    running: Running,
    tls: Option<Client>,
    /// Told by every session that has come to its end, which one that panics has not.
    done: Receiver<()>,
}
#[cfg(feature = "tls")]
type Client = straumr_tls::tls::ClientConfig;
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
        let mut app = App::default();
        app.blocking_route(Method::GET, "/ws", BodyLimit(0), move |req| {
            let upgrade = AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(if tls {
                    Transport::Tls
                } else {
                    Transport::Plain
                }))
                .upgrade(&req.head.view(), req.info.id)
                .unwrap();
            let (session, tell) = (Arc::clone(&session), tell.clone());
            Reply::takeover(upgrade.into_parts().0, move |up: Upgraded<Stream>| {
                let ws = WebSocket::from_upgraded(up.stream, &up.leftover, Connection::server());
                session(ws, Connection::server());
                tell.send(()).unwrap();
                Ok(())
            })
        });
        let (listener, addr) = support::loopback();
        let mut server = Server::new(app);
        set(&mut server);
        let (server, tls) = with_security(server, listener, tls);
        Self {
            running: Running::serving(addr, server),
            tls,
            done,
        }
    }

    fn connect(&self) -> WebSocket<Box<dyn support::Stream>> {
        let socket = self.running.connect().into_timed();
        let stream = secured(socket, self.tls.as_ref());
        let handshake = ClientHandshake::try_new().unwrap();
        let end = Deadline::NEVER;
        blocking::connect_over(stream, "localhost", "/ws", &handshake, end)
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
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let client = trusting(&identity);
    let acceptor = Acceptor::new(identity).unwrap();
    (server.tls(listener, acceptor), Some(client))
}
#[cfg(not(feature = "tls"))]
fn with_security(server: Server, listener: TcpListener, _: bool) -> (Server, Option<Client>) {
    (server.tcp(listener), None)
}

#[cfg(feature = "tls")]
fn secured(socket: TimedSocket, tls: Option<&Client>) -> Box<dyn support::Stream> {
    use straumr_tls::{TlsStream, tls::Connection};
    match tls {
        Some(config) => {
            Box::new(TlsStream::new(socket, Connection::client(config).unwrap()).unwrap())
        }
        None => Box::new(socket),
    }
}
#[cfg(not(feature = "tls"))]
fn secured(socket: TimedSocket, _: Option<&Client>) -> Box<dyn support::Stream> {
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
        let server = Sessions::start(tls, move |mut ws, _| {
            ws.set_keepalive(
                Keepalive::new()
                    .with_ping_interval(NonZeroDuration::new(SHORT).unwrap())
                    .with_idle_timeout(SHORT * 20),
            );
            loop {
                match ws.read() {
                    Ok(Message::Pong(_)) => {}
                    other => break ended.send(other).unwrap(),
                }
            }
        });
        let mut client = server.connect();
        // Each is answered, so there is another.
        for _ in 0..3 {
            assert!(matches!(client.read(), Ok(Message::Ping(_))));
        }
        // From here on nobody answers.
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
            ws.get_mut().set_write_timeout(SHORT);
            let error = ws.send_binary(&vec![7; FLOOD]).unwrap_err();
            assert!(error.is_timeout() && ws.connection().is_open(), "{error:?}");
            cut.send(()).unwrap();
            assert_eq!(ws.read().unwrap(), Message::text("all of it"));
            ws.send_text("so it is").unwrap();
            ws.shutdown_with(Stream::close).unwrap();
        });
        let mut client = server.connect();
        next(&was_cut);
        let Message::Binary(got) = client.read().unwrap() else {
            panic!("another message")
        };
        assert!(got.len() == FLOOD && got.iter().all(|b| *b == 7));
        client.send_text("all of it").unwrap();
        assert_eq!(client.read().unwrap(), Message::text("so it is"));
        assert!(client.read().unwrap().is_close());
        // A TLS stream says so only of a goodbye.
        assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
        drop(client);
        server.finish();
    }
}

/// The write timeout of the connection, which is not that of the stream.
#[test]
fn a_write_timeout_of_the_connection_ends_a_send() {
    for tls in kinds() {
        let (ended, end) = mpsc::channel();
        let server = Sessions::start(tls, move |ws, conn| {
            let mut ws =
                WebSocket::from_upgraded(ws.into_inner(), &[], conn.with_write_timeout(SHORT));
            ws.get_mut().set_write_timeout(Duration::MAX);
            ended.send(ws.send_binary(&vec![7; FLOOD])).unwrap();
        });
        let client = server.connect();
        assert!(matches!(
            next(&end),
            Err(Error::Protocol(WsError::WriteTimeout))
        ));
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
            let server = Sessions::start(tls, move |mut ws, _| {
                if stuck {
                    ws.get_mut().set_write_timeout(SHORT);
                    assert!(ws.send_binary(&vec![7; FLOOD]).unwrap_err().is_timeout());
                }
                tell.send(true).unwrap();
                let Err(Error::Io(error)) = ws.read() else {
                    panic!("no word of the stop")
                };
                tell.send(straumr_time::is_recalled(&error)).unwrap();
                assert_eq!(ws.read().unwrap(), Message::text("one more"));
                ws.shutdown_with(Stream::close).unwrap();
                tell.send(true).unwrap();
            });
            let mut client = server.connect();
            assert!(next(&told));
            // real-time: it is most likely in its read by then, and hears the same if not.
            thread::sleep(SHORT);
            server.running.stop();
            assert!(next(&told), "tls={tls} stuck={stuck}");
            client.send_text("one more").unwrap();
            if stuck {
                assert!(client.read().unwrap().is_data());
            }
            assert!(client.read().unwrap().is_close());
            // The server ends first. A client that is gone by then answers that with a reset.
            assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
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
            server.config.transport.connection_timeout = BEYOND;
            server.config.transport.clocks.monotonic = Some(clock.handle());
        };
        let server = Sessions::start_with(tls, limit, move |mut ws, _| {
            ws.get_mut().set_write_timeout(SHORT);
            assert!(ws.send_binary(&vec![7; FLOOD]).unwrap_err().is_timeout());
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
fn a_client_that_leaves_behind_the_close_is_no_failure() {
    for tls in kinds() {
        for client_first in [false, true] {
            for _ in 0..8 {
                let (ended, end) = mpsc::channel();
                let server = Sessions::start(tls, move |mut ws, _| {
                    if client_first {
                        assert!(ws.read().unwrap().is_close());
                    }
                    ended.send(ws.shutdown_with(Stream::close)).unwrap();
                });
                let mut client = server.connect();
                if client_first {
                    client.close(straumr_ws::CloseCode::NORMAL, "").unwrap();
                }
                assert!(client.read().unwrap().is_close());
                drop(client);
                next(&end).unwrap();
                server.finish();
            }
        }
    }
}

/// What came of a goodbye for which there was no room.
#[cfg(feature = "tls")]
struct Goodbye {
    /// What the stream itself said of its end.
    closed: Result<(), ErrorKind>,
    told: Result<(), Error>,
}

#[cfg(feature = "tls")]
const CLOSE_TIME: Duration = Duration::from_secs(2);

#[cfg(feature = "tls")]
std::thread_local! {
    /// How often a goodbye that this thread says has asked for the time, while it does.
    static ASKED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Once a goodbye has asked for the time so often that it has to be waiting, all of
/// [`CLOSE_TIME`] is over at once.
#[cfg(feature = "tls")]
fn impatient() -> Arc<HandClock> {
    const TURNS: usize = 20;
    HandClock::asked(|clock| {
        let Some(asked) = ASKED.get() else { return };
        ASKED.set(Some(asked + 1));
        if asked == TURNS {
            clock.advance(CLOSE_TIME);
        }
    })
}

/// Writes until the system has refused to take any more for a whole second.
#[cfg(feature = "tls")]
fn fill(stream: &mut impl Write) {
    const QUIET: Duration = Duration::from_secs(1);
    let start = Instant::now();
    let mut taken = start;
    while taken.elapsed() < QUIET {
        // Whoever waits for the session has all of it.
        assert!(start.elapsed() < patience() / 2, "it never fills");
        match stream.write(&[7; 1 << 14]) {
            Ok(n) => {
                assert!(n > 0);
                taken = Instant::now();
            }
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
                // real-time: the system hands on bytes by its own.
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

/// The client has sent its Close and takes nothing, so not even the `close_notify` gets out. No
/// timeout of the stream ends the wait for that. The stream goes by `clock`.
#[cfg(feature = "tls")]
fn ends_without_room<S: Read + Write>(
    stream: S,
    leftover: &[u8],
    clock: &Arc<HandClock>,
    set_write_timeout: fn(&mut S, Duration),
    close: fn(&mut S) -> std::io::Result<()>,
) -> Goodbye {
    let conn = Connection::server();
    let mut ws = WebSocket::from_upgraded_with_clock(stream, leftover, conn, clock.handle());
    ws.set_keepalive(Keepalive::new().with_close_timeout(CLOSE_TIME));
    let mut closed = None;
    let told = ws.shutdown_with(|stream| {
        assert!(closed.is_none(), "it was tried again");
        set_write_timeout(stream, Duration::ZERO);
        fill(stream);
        set_write_timeout(stream, Duration::MAX);
        ASKED.set(Some(0));
        let result = close(stream);
        ASKED.set(None);
        closed = Some(result.as_ref().map_err(std::io::Error::kind).copied());
        if result.is_ok() {
            // Nor does the client end the stream, and nobody else would move the time.
            clock.advance(CLOSE_TIME);
        }
        result
    });
    Goodbye {
        closed: closed.expect("it says goodbye"),
        told,
    }
}

/// The system of the client can still find room for a goodbye after it has refused for long, as that
/// of Windows does. Then the goodbye has to be there, and the test is made again. `attempt`
/// gives what the client can still read.
#[cfg(feature = "tls")]
fn until_there_is_no_room<R: Read>(attempt: impl Fn() -> (Goodbye, R)) {
    for _ in 0..5 {
        let (goodbye, mut client) = attempt();
        match (goodbye.closed, goodbye.told) {
            (Err(ErrorKind::WouldBlock), Err(Error::Protocol(WsError::CloseTimeout))) => return,
            // Only a `close_notify` makes that the end.
            (Ok(()), Ok(())) => {
                std::io::copy(&mut client, &mut std::io::sink()).unwrap();
            }
            (closed, told) => panic!("{closed:?}, {told:?}"),
        }
    }
    panic!("there was room each time");
}

#[cfg(feature = "tls")]
#[test]
fn the_close_timeout_ends_a_goodbye_without_room() {
    until_there_is_no_room(|| {
        let clock = impatient();
        let (ended, end) = mpsc::channel();
        let its = Arc::clone(&clock);
        let limit = |server: &mut Server| {
            server.config.transport.clocks.monotonic = Some(clock.handle());
        };
        let server = Sessions::start_with(true, limit, move |ws, _| {
            let stream = ws.into_inner();
            let goodbye =
                ends_without_room(stream, &[], &its, Stream::set_write_timeout, Stream::close);
            ended.send(goodbye).unwrap();
        });
        let mut client = server.connect();
        client.close(straumr_ws::CloseCode::NORMAL, "").unwrap();
        let goodbye = next(&end);
        server.finish();
        // The bytes behind the Close are no WebSocket's.
        (goodbye, client.into_inner())
    });
}

/// The stream of `tls::Acceptor::accept`, without any server around it.
#[cfg(feature = "tls")]
#[test]
fn a_websocket_over_an_accepted_tls_stream_keeps_its_timers() {
    use straumr_server::tls::{Acceptor, Identity, Stream};
    use straumr_tls::{TlsStream, tls::Connection as Tls};
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let config = trusting(&identity);
    let acceptor = Acceptor::new(identity).unwrap();
    for case in ["silence", "write"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (ended, end) = mpsc::channel();
        let acceptor = acceptor.clone();
        let session = thread::spawn(move || {
            let mut stream = acceptor
                .accept(listener.accept().unwrap().0, patience())
                .unwrap();
            stream.set_read_timeout(Duration::MAX);
            stream.set_write_timeout(Duration::MAX);
            let conn = Connection::server();
            let told = match case {
                "silence" => {
                    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
                    ws.set_keepalive(Keepalive::new().with_idle_timeout(SHORT));
                    ws.read().map(drop)
                }
                _ => {
                    let conn = conn.with_write_timeout(SHORT);
                    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
                    ws.send_binary(&vec![7; FLOOD])
                }
            };
            ended.send(told).unwrap();
        });
        let socket = straumr_test_support::Peer::connect(addr, patience()).into_timed();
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
        session.join().unwrap();
    }
    until_there_is_no_room(|| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (ended, end) = mpsc::channel();
        let acceptor = acceptor.clone();
        let session = thread::spawn(move || {
            let clock = impatient();
            let socket = listener.accept().unwrap().0;
            let accepted = acceptor.accept_with_clock(socket, patience(), clock.handle());
            // The client's Close.
            let close = [0x88, 0x80, 0, 0, 0, 0];
            let set = Stream::set_write_timeout;
            let goodbye = ends_without_room(accepted.unwrap(), &close, &clock, set, Stream::close);
            ended.send(goodbye).unwrap();
        });
        let socket = straumr_test_support::Peer::connect(addr, patience()).into_timed();
        let client = TlsStream::new(socket, Tls::client(&config).unwrap()).unwrap();
        let goodbye = next(&end);
        session.join().unwrap();
        (goodbye, client)
    });
}

/// Zero is a look that does not wait, and it takes what is there.
#[test]
fn a_stream_with_no_time_takes_what_is_there() {
    for tls in kinds() {
        let server = Sessions::start(tls, |ws, _| {
            let mut stream = ws.into_inner();
            stream.set_read_timeout(Duration::ZERO);
            stream.set_write_timeout(Duration::ZERO);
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
                    Err(error) => assert_eq!(error.kind(), ErrorKind::TimedOut),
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
        tls::{Connection, Identity, ServerConfig, ServerPolicy},
    };
    let own = straumr_server::tls::Identity::self_signed(&["localhost"]).unwrap();
    let client = trusting(&own);
    let config = ServerConfig::builder(ServerPolicy::public(), Identity::from(own))
        .build()
        .unwrap();
    let (tell, told) = mpsc::channel();
    let server = Sessions::start(false, move |ws, _| {
        let mut tls = TlsStream::new(ws.into_inner(), Connection::server(&config)).unwrap();
        tell.send(true).unwrap();
        let error = tls.read(&mut [0]).unwrap_err();
        tell.send(straumr_time::is_recalled(&error)).unwrap();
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
