//! What a WebSocket still hears of a peer that nothing can be sent to any more, over sockets whose
//! two directions end apart. The peer says why only a while after a write has failed, or it says nothing.
#![cfg(unix)]

use std::{
    io::{ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};
use straumr_test_support::{patience, watched};
use straumr_time::{BoundedIo, LAST_ANSWER_TIME};
use straumr_tls::{TlsStream, tls::Connection as Session};
use straumr_ws::{
    ClientHandshake, CloseCode, Connection, Error, Message,
    blocking::{self, TimedSocket, WebSocket},
};

#[path = "support/tls.rs"]
mod tls;

const CLOSE: &[u8] = &[0x88, 2, 0x03, 0xF0];
/// Well within the time that there is, and long after the write.
const LATER: Duration = Duration::from_millis(200);

/// A wait of [`LAST_ANSWER_TIME`] may take less than this, which leaves room for a busy machine.
const OVER: Duration = Duration::from_secs(4);

/// How this end finds out that it can send nothing.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Finds {
    Writing,
    /// TLS has to answer the peer in the middle of a read.
    Reading,
}

fn went(error: &Error) -> bool {
    matches!(error, Error::Io(e) if e.kind() == ErrorKind::BrokenPipe)
}

/// The failure was told when the time was up.
fn in_time(start: Instant) {
    let took = start.elapsed();
    assert!((LAST_ANSWER_TIME..OVER).contains(&took), "{took:?}");
}

/// Says it after a while. The thread returns the socket, so whoever judges first and joins it
/// then, without a panic there, knows that nothing ended because the peer has closed.
fn say<W: Write + Send + 'static>(mut far: W, what: &'static [u8]) -> thread::JoinHandle<W> {
    thread::spawn(move || {
        // real-time: the other end waits by the time of the system.
        thread::sleep(LATER);
        far.write_all(what).unwrap();
        far.flush().unwrap();
        far
    })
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

fn secured() -> (TlsStream<TimedSocket<UnixStream>>, TlsStream<UnixStream>) {
    let (near, far) = pair();
    let (server, client) = tls::configs();
    let far = thread::spawn(move || TlsStream::new(far, Session::server(&server)).unwrap());
    let near = TlsStream::new(near, Session::client(&client).unwrap()).unwrap();
    (near, far.join().unwrap())
}

/// The Close that comes late is told, then the failure. Without one the failure comes once the
/// time is up.
fn judge<S: Read + Write + BoundedIo + Send + 'static>(near: S, finds: Finds, answers: bool) {
    let connection = Connection::try_client().unwrap();
    let mut ws = WebSocket::from_upgraded(near, &[], connection).with_bounded_reads();
    let start = Instant::now();
    if finds == Finds::Writing {
        assert!(went(&ws.send_text("x").unwrap_err()));
    }
    watched(patience(), move || {
        if answers {
            let Message::Close(Some(close)) = ws.read().unwrap() else {
                panic!("no Close")
            };
            assert_eq!(close.code, CloseCode::POLICY_VIOLATION);
            assert!(start.elapsed() < LAST_ANSWER_TIME * 2);
        }
        assert!(went(&ws.read().unwrap_err()));
        assert!(matches!(ws.read(), Err(Error::Closed)));
        if !answers {
            in_time(start);
        }
    });
}

#[test]
fn a_blocking_receive_hears_a_late_close() {
    for answers in [true, false] {
        let said = if answers { CLOSE } else { b"" };
        let (near, far) = pair();
        mute(&near);
        let far = say(far, said);
        judge(near, Finds::Writing, answers);
        drop(far.join().unwrap());
    }
}

#[test]
fn a_blocking_receive_hears_a_late_close_through_tls() {
    for finds in [Finds::Writing, Finds::Reading] {
        for answers in [true, false] {
            let said = if answers { CLOSE } else { b"" };
            let (near, mut far) = secured();
            mute(near.get_ref());
            if finds == Finds::Reading {
                far.request_key_update().unwrap();
                far.flush().unwrap();
            }
            let far = say(far, said);
            judge(near, finds, answers);
            drop(far.join().unwrap());
        }
    }
}

/// Whoever only ends the connection waits for nothing, and nor does a stream that could wait for
/// ever.
#[test]
fn nobody_else_waits_for_an_answer() {
    for bounded in [true, false] {
        let (near, far) = pair();
        mute(&near);
        let connection = Connection::try_client().unwrap();
        let mut ws = WebSocket::from_upgraded(near, &[], connection);
        if bounded {
            ws = ws.with_bounded_reads();
        }
        assert!(went(&ws.send_text("x").unwrap_err()));
        watched(patience(), move || {
            let start = Instant::now();
            let ended = if bounded {
                ws.finish()
            } else {
                ws.read().map(drop)
            };
            assert!(went(&ended.unwrap_err()));
            assert!(start.elapsed() < LAST_ANSWER_TIME);
        });
        drop(far);
    }
}

#[test]
fn a_blocking_opening_hears_a_late_refusal() {
    const REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
    for answers in [true, false] {
        let (near, far) = pair();
        mute(&near);
        let far = say(far, if answers { REFUSAL } else { b"" });
        let start = Instant::now();
        let error = watched(patience(), move || {
            let handshake = ClientHandshake::try_new().unwrap();
            blocking::connect_with(near, "a.example", "/", &handshake).unwrap_err()
        });
        if answers {
            assert!(
                matches!(&error, Error::Refused(reply) if reply.status() == 503),
                "{error:?}"
            );
        } else {
            assert!(went(&error), "{error:?}");
            in_time(start);
        }
        drop(far.join().unwrap());
    }
}
