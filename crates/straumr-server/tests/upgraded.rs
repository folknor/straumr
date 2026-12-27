//! What a session does with a stream it has taken over from the blocking server, above all a
//! WebSocket with timers of its own. No timeout is set on the stream unless a test says so.
#![cfg(feature = "web")]
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use straumr_server::{
    BodyLimit, Method,
    blocking::ShutdownHandle,
    web::{
        App, Reply, Upgraded,
        blocking::{Server, Stream},
    },
};
use straumr_test_support::{Peer, patience};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, Connection, Deadline, Endpoint, Error, Keepalive, Message,
    NonZeroDuration, Transport, WsError,
    blocking::{self, TimedSocket, WebSocket},
};

const SHORT: Duration = Duration::from_millis(50);
/// More than the system keeps for a peer that takes nothing.
const FLOOD: usize = 16 << 20;

trait Socket: Read + Write + Send {}
impl<S: Read + Write + Send> Socket for S {}

struct Running {
    addr: SocketAddr,
    stop: ShutdownHandle,
    join: JoinHandle<io::Result<usize>>,
    tls: Option<Client>,
    /// Told by every session that has come to its end, which one that panics has not.
    done: Receiver<()>,
}
#[cfg(feature = "tls")]
type Client = straumr_tls::tls::ClientConfig;
#[cfg(not(feature = "tls"))]
type Client = std::convert::Infallible;

impl Running {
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
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = Server::new(app);
        set(&mut server);
        let (server, tls) = with_security(server, listener, tls);
        let stop = server.shutdown_handle();
        let join = thread::spawn(move || server.serve());
        Self {
            addr,
            stop,
            join,
            tls,
            done,
        }
    }

    fn connect(&self) -> WebSocket<Box<dyn Socket>> {
        let socket = Peer::connect(self.addr, patience()).into_timed();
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
        self.stop.shutdown();
        assert_eq!(self.join.join().unwrap().unwrap(), 0);
    }
}

#[cfg(feature = "tls")]
fn with_security(server: Server, listener: TcpListener, tls: bool) -> (Server, Option<Client>) {
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::tls::{ClientConfig, ClientPolicy, RootCertStore, Trust};
    if !tls {
        return (server.tcp(listener), None);
    }
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    (server.tls(listener, acceptor), Some(client))
}
#[cfg(not(feature = "tls"))]
fn with_security(server: Server, listener: TcpListener, _: bool) -> (Server, Option<Client>) {
    (server.tcp(listener), None)
}

#[cfg(feature = "tls")]
fn secured(socket: TimedSocket, tls: Option<&Client>) -> Box<dyn Socket> {
    use straumr_tls::{TlsStream, tls::Connection};
    match tls {
        Some(config) => {
            Box::new(TlsStream::new(socket, Connection::client(config).unwrap()).unwrap())
        }
        None => Box::new(socket),
    }
}
#[cfg(not(feature = "tls"))]
fn secured(socket: TimedSocket, _: Option<&Client>) -> Box<dyn Socket> {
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
        let server = Running::start(tls, move |mut ws, _| {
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
        let server = Running::start(tls, move |mut ws, _| {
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
        let server = Running::start(tls, move |ws, conn| {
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
            let server = Running::start(tls, move |mut ws, _| {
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
            // It is most likely in its read by then, and hears the same if not.
            thread::sleep(SHORT);
            server.stop.shutdown();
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
        let (ended, end) = mpsc::channel();
        let limit = |server: &mut Server| {
            server.config.transport.connection_timeout = Some(SHORT * 20);
        };
        let server = Running::start_with(tls, limit, move |mut ws, _| {
            ws.get_mut().set_write_timeout(SHORT);
            assert!(ws.send_binary(&vec![7; FLOOD]).unwrap_err().is_timeout());
            ended.send(ws.read().unwrap_err()).unwrap();
        });
        let client = server.connect();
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
                let server = Running::start(tls, move |mut ws, _| {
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

/// The Closes are through, and then the client takes nothing: not even the `close_notify` gets
/// out. No timeout of the stream ends the wait for that.
#[cfg(feature = "tls")]
fn ends_without_room<S: Read + Write>(
    ws: &mut WebSocket<S>,
    set_write_timeout: fn(&mut S, Duration),
    close: fn(&mut S) -> io::Result<()>,
) -> Result<(), Error> {
    ws.set_keepalive(Keepalive::new().with_close_timeout(SHORT * 40));
    let mut filled = false;
    ws.shutdown_with(|stream| {
        if !filled {
            // The system of the client may take more for a moment.
            set_write_timeout(stream, SHORT * 6);
            while stream.write(&[7; 1 << 14]).is_ok() {}
            set_write_timeout(stream, Duration::MAX);
            filled = true;
        }
        close(stream)
    })
}

#[cfg(feature = "tls")]
#[test]
fn the_close_timeout_ends_a_goodbye_without_room() {
    let (ended, end) = mpsc::channel();
    let server = Running::start(true, move |mut ws, _| {
        let told = ends_without_room(&mut ws, Stream::set_write_timeout, Stream::close);
        ended.send(told).unwrap();
    });
    let mut client = server.connect();
    client.close(straumr_ws::CloseCode::NORMAL, "").unwrap();
    assert!(matches!(
        next(&end),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    drop(client);
    server.finish();
}

/// The stream of `tls::Acceptor::accept`, without any server around it.
#[cfg(feature = "tls")]
#[test]
fn a_websocket_over_an_accepted_tls_stream_keeps_its_timers() {
    use straumr_server::tls::{Acceptor, Identity, Stream};
    use straumr_tls::{
        TlsStream,
        tls::{ClientConfig, ClientPolicy, Connection as Tls, RootCertStore, Trust},
    };
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let config = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    for case in ["silence", "write", "goodbye"] {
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
                "write" => {
                    let conn = conn.with_write_timeout(SHORT);
                    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
                    ws.send_binary(&vec![7; FLOOD])
                }
                _ => {
                    // The client's Close.
                    let close = [0x88, 0x80, 0, 0, 0, 0];
                    let mut ws = WebSocket::from_upgraded(stream, &close, conn);
                    ends_without_room(&mut ws, Stream::set_write_timeout, Stream::close)
                }
            };
            ended.send(told).unwrap();
        });
        let socket = Peer::connect(addr, patience()).into_timed();
        let client = TlsStream::new(socket, Tls::client(&config).unwrap()).unwrap();
        let told = next(&end);
        let Err(Error::Protocol(error)) = &told else {
            panic!("{case}: {told:?}")
        };
        assert!(
            matches!(
                (case, error),
                ("silence", WsError::IdleTimeout)
                    | ("write", WsError::WriteTimeout)
                    | ("goodbye", WsError::CloseTimeout)
            ),
            "{case}: {error:?}"
        );
        drop(client);
        session.join().unwrap();
    }
}

/// Zero is a look that does not wait, and it takes what is there.
#[test]
fn a_stream_with_no_time_takes_what_is_there() {
    for tls in kinds() {
        let server = Running::start(tls, |ws, _| {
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
        tls::{
            ClientConfig, ClientPolicy, Connection, Identity, RootCertStore, ServerConfig,
            ServerPolicy, Trust,
        },
    };
    let own = straumr_server::tls::Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&own.certificate_pem()).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let config = ServerConfig::builder(ServerPolicy::public(), Identity::from(own))
        .build()
        .unwrap();
    let (tell, told) = mpsc::channel();
    let server = Running::start(false, move |ws, _| {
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
    thread::sleep(SHORT);
    server.stop.shutdown();
    assert!(next(&told));
    peer.write_all(b"x").unwrap();
    server.finish();
}
