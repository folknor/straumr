//! What is reported when the time for a closing handshake runs out.

use std::{
    io::{self, Read, Write},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use straumr_test_events::process_events;
use straumr_test_support::HandClock;
use straumr_ws::telemetry::Event;
use straumr_ws::{Connection, Keepalive, Moment, Role, State, blocking, tokio as asynchronous};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How far the answer to the peer's Close gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    Nothing,
    /// The stream takes it and never says that it is out.
    UpToTheFlush,
    Everything,
}

/// The stream to a peer that has sent its Close and stays without a word.
struct Silent(Room);

impl Read for Silent {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}
impl Write for Silent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.0 {
            Room::Nothing => Err(io::ErrorKind::WouldBlock.into()),
            _ => Ok(bytes.len()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self.0 {
            Room::Everything => Ok(()),
            _ => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
impl AsyncRead for Silent {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for Silent {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.0 {
            Room::Nothing => Poll::Pending,
            _ => Poll::Ready(Ok(bytes.len())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {
            Room::Everything => Poll::Ready(Ok(())),
            _ => Poll::Pending,
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// How often a timeout was reported since the last call.
fn reported() -> usize {
    process_events::drain().len()
}

/// One end of a connection, and the Close of its peer.
fn end(role: Role) -> (Connection, &'static [u8]) {
    match role {
        Role::Server => (Connection::server(), &[0x88, 0x80, 0, 0, 0, 0]),
        Role::Client => (Connection::try_client().unwrap(), &[0x88, 0]),
    }
}

fn polled<F: Future>(work: F) -> Poll<F::Output> {
    pin!(work).poll(&mut Context::from_waker(Waker::noop()))
}

/// Report acceptance and flushing independently, as both drivers do.
fn engine(role: Role, room: Room) {
    let (mut conn, close) = end(role);
    assert_eq!(conn.feed(close), close.len());
    assert!(conn.poll().is_ok());
    assert_eq!(conn.state(), State::Closed);
    if room != Room::Nothing {
        let n = conn.output().len();
        conn.advance_output(n).unwrap();
    }
    if room == Room::Everything {
        conn.output_flushed();
    }
    let limit = u64::try_from(Keepalive::DEFAULT_CLOSE_TIMEOUT.as_millis()).unwrap();
    conn.on_time(Moment::ZERO).unwrap();
    assert_eq!(reported(), 0, "{role:?} {room:?}");
    for late in [limit, limit + 1, 2 * limit] {
        conn.on_time(Moment::from_millis(late)).unwrap();
    }
    assert!(conn.should_close_transport());
}

fn blocking_driver(role: Role, room: Room) {
    let (conn, close) = end(role);
    let hand = HandClock::new();
    let mut ws = blocking::WebSocket::from_upgraded_with_clock(
        blocking::Untimed(Silent(room)),
        close,
        conn,
        straumr_host::BlockingClock::new(hand.handle()).unwrap(),
    );
    let first = ws.read();
    assert_eq!(first.is_ok(), room == Room::Everything, "{first:?}");
    assert_eq!(reported(), 0, "{role:?} {room:?}");
    hand.advance(Keepalive::DEFAULT_CLOSE_TIMEOUT);
    for _ in 0..4 {
        drop(ws.read());
    }
    ws.finish().unwrap();
}

fn tokio_driver(role: Role, room: Room) {
    let (conn, close) = end(role);
    let hand = HandClock::new();
    let mut ws =
        asynchronous::WebSocket::from_upgraded_with_clock(Silent(room), close, conn, hand.handle());
    let first = polled(ws.recv());
    assert_eq!(first.is_ready(), room == Room::Everything, "{first:?}");
    // For room for the answer, or for the end of the stream.
    assert!(polled(ws.finish()).is_pending(), "{role:?} {room:?}");
    assert_eq!(reported(), 0, "{role:?} {room:?}");
    hand.advance(Keepalive::DEFAULT_CLOSE_TIMEOUT);
    for _ in 0..4 {
        assert!(polled(ws.recv()).is_ready(), "{role:?} {room:?}");
    }
    assert!(
        matches!(polled(ws.finish()), Poll::Ready(Ok(()))),
        "{role:?} {room:?}"
    );
}

// Output that nobody took, or of which nobody said that it is out, is given up with
// one report. A peer that has everything and only leaves its end open is none.
straumr_test_wait::isolated_test!(
    a_close_timeout_is_reported_once_and_only_for_abandoned_output,
    run_a_close_timeout_is_reported_once_and_only_for_abandoned_output
);

fn run_a_close_timeout_is_reported_once_and_only_for_abandoned_output() {
    let _capture =
        process_events::filtered(|event| matches!(event.get(), Some(Event::WsCloseTimeout { .. })));
    for role in [Role::Server, Role::Client] {
        for room in [Room::Nothing, Room::UpToTheFlush, Room::Everything] {
            let expected = usize::from(room != Room::Everything);
            engine(role, room);
            assert_eq!(reported(), expected, "engine, {role:?} {room:?}");
            blocking_driver(role, room);
            assert_eq!(reported(), expected, "blocking, {role:?} {room:?}");
            tokio_driver(role, room);
            assert_eq!(reported(), expected, "Tokio, {role:?} {room:?}");
        }
    }
}
