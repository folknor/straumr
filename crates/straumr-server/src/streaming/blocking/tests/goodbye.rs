//! A WebSocket whose client has sent its Close and takes nothing. If there is no room for the
//! goodbye of its stream, no timeout of the stream ends the wait for that. The close timeout of the
//! WebSocket does.
use super::*;
use crate::tls::{Acceptor, Identity};
use std::cell::Cell;
use straumr_base::time::Timeout;
use straumr_pki::RootCertStore;
use straumr_test_base::Connection as Ends;
use straumr_test_wait::{patience, watched};
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection as Tls, Trust},
};
use straumr_ws::{Connection, Error, Keepalive, WsError, blocking::WebSocket};

const CLOSE_TIME: Duration = Duration::from_secs(2);
/// The client's Close.
const CLOSE: [u8; 6] = [0x88, 0x80, 0, 0, 0, 0];

struct Goodbye {
    /// What the stream itself said of its end.
    closed: Result<(), ErrorKind>,
    told: Result<(), Error>,
}
impl Goodbye {
    /// `close` ends the stream, with the time of `clock`.
    fn say<S: straumr_host::stream::BoundedIo>(
        stream: S,
        clock: &Arc<HandClock>,
        close: impl Fn(&mut S) -> io::Result<()>,
    ) -> Self {
        let mut ws = WebSocket::from_upgraded_with_clock(
            stream,
            &CLOSE,
            Connection::server(),
            straumr_host::BlockingClock::new(clock.handle()).unwrap(),
        );
        ws.set_keepalive(Keepalive::new().with_close_timeout(CLOSE_TIME));
        let mut closed = None;
        let told = ws.shutdown_with(|stream, _| {
            assert!(closed.is_none(), "it was tried again");
            let result = close(stream);
            closed = Some(result.as_ref().map_err(io::Error::kind).copied());
            if result.is_ok() {
                // Nor does the client end the stream, and nobody else would move the time.
                clock.advance(CLOSE_TIME);
            }
            result
        });
        Self {
            closed: closed.expect("it says goodbye"),
            told,
        }
    }

    /// Whether it had no room, and the close timeout has ended it. Otherwise it is out.
    #[track_caller]
    fn was_stuck(self) -> bool {
        match (self.closed, self.told) {
            (Err(ErrorKind::WouldBlock), Err(Error::Protocol(WsError::CloseTimeout))) => true,
            (Ok(()), Ok(())) => false,
            (closed, told) => panic!("{closed:?}, {told:?}"),
        }
    }
}

/// It is input that this one waits for: a client that says nothing is quiet on every system for as
/// long as a test wants, and one that reads nothing may still find room. The wait is the same.
struct Stuck {
    socket: endpoint::Endpoint,
    waits: TransportWaits,
    clock: Arc<HandClock>,
    tries: Cell<usize>,
}
impl Stuck {
    const TRIES: usize = 3;

    fn close(&self) -> io::Result<()> {
        let clock = self.clock.handle();
        let call = Taken {
            waits: &self.waits,
            socket: self.socket.clone(),
            slice: crate::clock::look(&*clock).capped(straumr_base::time::MAX_WAIT),
            clock,
        };
        let attempt = || {
            self.tries.set(self.tries.get() + 1);
            if self.tries.get() == Self::TRIES {
                self.clock.advance(CLOSE_TIME);
            }
            Ok(Attempt::Later(endpoint::READABLE))
        };
        call.write(Timeout::Off, || Ok(Deadline::Never), attempt)
    }
}
impl straumr_host::stream::BoundedIo for Stuck {
    fn bounded(&self) -> bool {
        true
    }
}
impl Read for Stuck {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("the Close is there already")
    }
}
impl Write for Stuck {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_close_timeout_ends_the_wait_of_a_stream() {
    watched(patience(), || {
        let Ends { near, far, .. } = Ends::tcp();
        near.set_nonblocking(true).unwrap();
        let clock = HandClock::new();
        let stream = Stuck {
            socket: endpoint::Endpoint::Tcp(Arc::new(near)),
            waits: TransportWaits::default(),
            clock: Arc::clone(&clock),
            tries: Cell::new(0),
        };
        let goodbye = Goodbye::say(stream, &clock, |stream| {
            let closed = stream.close();
            // Behind the end there may be one more.
            assert!((Stuck::TRIES..=Stuck::TRIES + 1).contains(&stream.tries.get()));
            closed
        });
        assert!(goodbye.was_stuck());
        drop(far);
    });
}

/// Over TCP there can be room for the goodbye after all, and then it has to be there.
fn without_room<S: straumr_host::stream::BoundedIo>(
    accept: fn(&Acceptor, std::net::TcpStream, &Arc<HandClock>) -> S,
    set_write_timeout: fn(&mut S, Timeout, bool),
    close: fn(&mut S) -> io::Result<()>,
) {
    let (acceptor, client) = identities();
    for Ends { near, far, room } in Ends::each() {
        let held = room == straumr_test_base::Room::UntilRead;
        let client = Tls::client(&client).unwrap();
        let connecting = thread::spawn(move || TlsStream::new(far, client).unwrap());
        let clock = HandClock::new();
        let stream = accept(&acceptor, near, &clock);
        let mut client = connecting.join().unwrap();
        let goodbye = Goodbye::say(stream, &clock, |stream| {
            set_write_timeout(stream, Timeout::After(Duration::ZERO), held);
            let full = io::copy(&mut io::repeat(7), stream).unwrap_err();
            assert_eq!(full.kind(), ErrorKind::WouldBlock);
            // A blocked write need not mean a blocked goodbye. Try the goodbye
            // itself without waiting. Only WouldBlock leaves it to be resumed.
            match close(stream) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                done => return done,
            }
            set_write_timeout(stream, Timeout::Off, held);
            thread::scope(|scope| {
                scope.spawn(|| {
                    // The deadline also holds if the thread resumes later.
                    // real-time: give the resumed close a poll with time left.
                    thread::sleep(endpoint::SAMPLE);
                    clock.advance(CLOSE_TIME);
                });
                close(stream)
            })
        });
        if !goodbye.was_stuck() {
            assert!(!held, "there is room");
            // Only a `close_notify` makes that the end.
            io::copy(&mut client, &mut io::sink()).unwrap();
        }
    }
}

/// The stream of `tls::Acceptor::accept`, without any server around it.
#[test]
fn the_close_timeout_ends_a_goodbye_without_room() {
    use crate::tls::Stream;
    watched(patience() * 2, || {
        without_room(
            |acceptor, socket, clock| {
                let accepted = acceptor.accept_with_clock(socket, patience(), clock.handle());
                accepted.unwrap()
            },
            |stream, timeout, _| stream.set_write_timeout(timeout),
            Stream::close,
        );
    });
}

/// That of a session which has taken over from the server.
#[test]
fn the_close_timeout_ends_a_goodbye_of_a_session_without_room() {
    watched(patience() * 2, || {
        without_room(
            takeover,
            |stream, timeout, held| {
                if held {
                    // The held pair is Unix in a TcpStream for the TLS fixture.
                    // Only the application timer exists on a Unix socket.
                    stream.pace.set_timeout(timeout);
                } else {
                    stream.try_set_write_timeout(timeout).unwrap();
                }
            },
            Stream::close,
        );
    });
}

fn identities() -> (Acceptor, straumr_tls::tls::ClientTarget) {
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    (acceptor, client)
}

fn takeover(acceptor: &Acceptor, socket: std::net::TcpStream, clock: &Arc<HandClock>) -> Stream {
    socket.set_nonblocking(true).unwrap();
    let inbound = Inbound::Tls(Arc::new(socket), acceptor.clone());
    let unopened = Unopened::register(
        inbound,
        crate::blocking::listener::Registration::Claimed,
        clock.handle(),
    );
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(clock.handle());
    let admission = crate::Admission::default();
    let life = crate::life::Life::attached(&config.transport, clock.time(), unopened.slot());
    let link = Link::open(unopened, admission, life, &config);
    let (link, _) = link.map_err(Failed::into_error).unwrap();
    Stream::new(
        link,
        crate::tuning::StreamTimeouts {
            read: Timeout::Off,
            write: Timeout::Off,
        },
    )
}

#[test]
fn a_socket_abort_reading_after_close_reaches_websocket_shutdown() {
    let (acceptor, client) = identities();
    let Ends { near, far, .. } = Ends::tcp();
    let client = Tls::client(&client).unwrap();
    let connecting = thread::spawn(move || TlsStream::new(far, client).unwrap());
    let stream = takeover(&acceptor, near, &HandClock::new());
    let mut ws = WebSocket::from_upgraded(stream, &CLOSE, Connection::server());
    ws.finish().unwrap();
    let _peer = connecting.join().unwrap();
    let Transport::Tls(channel, _) = &ws.get_ref().link.stream else {
        panic!("expected TLS")
    };
    channel.borrow_mut().abort_next_read();
    ws.shutdown().unwrap();
}
