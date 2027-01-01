//! What a WebSocket still hears of a peer that nothing can be sent to any more, over sockets whose
//! two directions end apart. The peer answers after a write has failed, or it says nothing.
#![cfg(unix)]

use std::{
    io::{self, ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::mpsc,
    thread,
    time::Instant,
};
use straumr_host::stream::{BoundedIo, LAST_ANSWER_TIME};
use straumr_test_wait::{patience, watched};
use straumr_tls::{TlsStream, tls::Connection as Session};
use straumr_ws::{
    ClientHandshake, CloseCode, Connection, Error, Message,
    blocking::{self, TimedSocket, WebSocket},
};

use straumr_test_tls::{Loopback, unverified_loopback};

const CLOSE: &[u8] = &[0x88, 2, 0x03, 0xF0];
const REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";

fn went(error: &Error) -> bool {
    matches!(error, Error::Io(e) if e.kind() == ErrorKind::BrokenPipe)
}

/// Every write of this end fails from here on, and what the peer says still comes. On Linux the
/// same comes of a peer that shuts its reading down. On macOS that tells the writer nothing, and
/// what it sends is dropped.
fn mute(near: &TimedSocket<UnixStream>) {
    near.shutdown(Shutdown::Write).unwrap();
}

fn pair() -> (TimedSocket<UnixStream>, UnixStream) {
    let (near, far) = UnixStream::pair().unwrap();
    (TimedSocket::new(near).unwrap(), far)
}

/// Below TLS so even the write made inside a read can release the peer.
struct Observed {
    socket: TimedSocket<UnixStream>,
    failed: Option<mpsc::Sender<Instant>>,
    allow_read: bool,
    bounded: bool,
}

impl Read for Observed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(self.allow_read, "unexpected wait for a last answer");
        self.socket.read(buf)
    }
}

impl Write for Observed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = self.socket.write(buf);
        if let Err(error) = &result
            && error.kind() == ErrorKind::BrokenPipe
            && let Some(failed) = self.failed.take()
        {
            failed.send(Instant::now()).map_err(io::Error::other)?;
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl BoundedIo for Observed {
    fn bounded(&self) -> bool {
        self.bounded && self.socket.bounded()
    }
}

/// Keep the peer open until the verdict, including when it says nothing.
fn judge<S, W>(near: S, mut far: W, reading: Option<mpsc::Receiver<Instant>>, answers: bool)
where
    S: BoundedIo + Send + 'static,
    W: Write + Send + 'static,
{
    watched(patience() + LAST_ANSWER_TIME, move || {
        let connection = Connection::try_client().unwrap();
        let mut ws = WebSocket::from_upgraded(near, &[], connection);
        if reading.is_none() {
            assert!(went(&ws.send_text("x").unwrap_err()));
        }
        let peer = thread::spawn(move || {
            let loss = reading.map(|failed| failed.recv().unwrap());
            if answers {
                far.write_all(CLOSE).unwrap();
                far.flush().unwrap();
            }
            (loss, far)
        });
        let start = Instant::now();
        if answers {
            let Message::Close(Some(close)) = ws.read().unwrap() else {
                panic!("no Close")
            };
            assert_eq!(close.code(), CloseCode::POLICY_VIOLATION);
        }
        assert!(went(&ws.read().unwrap_err()));
        let end = Instant::now();
        assert!(matches!(ws.read(), Err(Error::Closed)));
        drop(ws);
        let (loss, _open) = straumr_test_wait::joined("the peer", patience(), peer);
        if !answers {
            assert!(end.duration_since(loss.unwrap_or(start)) >= LAST_ANSWER_TIME);
        }
    });
}

#[test]
fn a_blocking_receive_hears_a_late_close() {
    for answers in [true, false] {
        let (near, far) = pair();
        mute(&near);
        judge(near, far, None, answers);
    }
}

#[test]
fn a_blocking_receive_hears_a_late_close_through_tls() {
    for reading in [true, false] {
        for answers in [true, false] {
            let (socket, far) = pair();
            let (go, failed) = mpsc::channel();
            let near = Observed {
                socket,
                failed: reading.then_some(go),
                allow_read: true,
                bounded: true,
            };
            let Loopback { server, client } = unverified_loopback();
            let far = thread::spawn(move || TlsStream::new(far, Session::server(&server)).unwrap());
            let near = TlsStream::new(near, Session::client(&client).unwrap()).unwrap();
            let mut far = straumr_test_wait::joined("the far", patience(), far);
            mute(&near.get_ref().socket);
            if reading {
                far.request_key_update().unwrap();
                far.flush().unwrap();
            }
            judge(near, far, reading.then_some(failed), answers);
        }
    }
}

/// Whoever only ends the connection waits for nothing, and nor does a stream that could wait for
/// ever.
#[test]
fn nobody_else_waits_for_an_answer() {
    for bounded in [true, false] {
        let (socket, far) = pair();
        mute(&socket);
        let near = Observed {
            socket,
            failed: None,
            allow_read: false,
            bounded,
        };
        let connection = Connection::try_client().unwrap();
        let mut ws = WebSocket::from_upgraded(near, &[], connection);

        assert!(went(&ws.send_text("x").unwrap_err()));
        watched(patience(), move || {
            let ended = if bounded {
                ws.finish()
            } else {
                ws.read().map(drop)
            };
            assert!(went(&ended.unwrap_err()));
        });
        drop(far);
    }
}

#[test]
fn a_blocking_opening_hears_a_queued_refusal_or_waits_out_silence() {
    for answers in [true, false] {
        let (near, mut far) = pair();
        mute(&near);
        if answers {
            far.write_all(REFUSAL).unwrap();
        }
        watched(patience() + LAST_ANSWER_TIME, move || {
            let handshake = ClientHandshake::template();
            let start = Instant::now();
            let error = blocking::connect_with(
                near,
                straumr_ws::Destination::new("a.example", "/").unwrap(),
                &handshake,
            )
            .unwrap_err();
            if answers {
                assert!(
                    matches!(&error, Error::Refused(reply) if reply.status() == 503),
                    "{error:?}"
                );
            } else {
                assert!(went(&error), "{error:?}");
                assert!(start.elapsed() >= LAST_ANSWER_TIME);
            }
        });
        drop(far);
    }
}

/// A dialled stream lets us see the read alarm inside `connect_until`.
/// With no overall deadline, only a failed write can arm it.
#[cfg(feature = "dial")]
#[test]
fn a_blocking_opening_hears_a_late_refusal() {
    use std::net::TcpListener;
    use straumr_test_support::HandClock;
    use straumr_ws::Dialer;

    watched(patience() + LAST_ANSWER_TIME, || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let socket = TimedSocket::new(listener.accept().unwrap().0).unwrap();
            blocking::accept(socket).unwrap().into_inner()
        });
        let clock = HandClock::new();
        let dialer = Dialer::new().with_clock(clock.handle());
        let handshake = ClientHandshake::template();
        let (ws, _) = blocking::dial(&url, &handshake, &dialer).unwrap();
        let mut near = ws.into_inner();
        let mut far = straumr_test_wait::joined("the peer", patience(), peer);
        near.shutdown(straumr_host::stream::Confirmation::Wait)
            .unwrap();
        let before = clock.mark();
        let peer = thread::spawn(move || {
            clock.sleep_after(Some(before)).unwrap();
            assert!(
                matches!(&clock.pending()[..], [end] if (*end - clock.time()).unwrap() <= LAST_ANSWER_TIME)
            );
            far.write_all(REFUSAL).unwrap();
            far
        });
        let handshake = ClientHandshake::template();
        let error = blocking::connect_until(
            near,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &straumr_base::time::Cutoff::after(
                std::sync::Arc::clone(straumr_host::SystemClock::shared()),
                straumr_base::time::Timeout::Off,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(&error, Error::Refused(reply) if reply.status() == 503),
            "{error:?}"
        );
        drop(straumr_test_wait::joined("the peer", patience(), peer));
    });
}
