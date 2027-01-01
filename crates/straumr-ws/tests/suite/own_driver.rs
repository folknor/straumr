//! A driver that is not one of this crate, over a wire in memory. It has what the public engine
//! gives anybody, and so shows that this is enough: openings, messages both ways, the closing
//! handshake, and the end of a stream that fails. A connection goes from it to a driver of the
//! crate with all that it knows.

use std::{collections::VecDeque, io, time::Duration};

use straumr_ws::{
    AcceptPolicy, ClientHandshake, ClientOpening, CloseCode, Connection, ConnectionOptions,
    Destination, Error, Event, Fed, IoOperation, Keepalive, Limits, Message, Moment, OutputLoss,
    Role, ServerOpening, State, TransportAction, TransportFailure, WsError,
    blocking::{Untimed, WebSocket},
};

/// One direction of the wire, which carries so many bytes at a time.
#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
    ended: bool,
}

struct End {
    conn: Connection,
    /// Of each write and each read.
    step: usize,
    got: Vec<Message>,
    error: Option<WsError>,
}

impl End {
    fn new(conn: Connection, leftover: &[u8], step: usize) -> Self {
        let mut end = Self {
            conn,
            step,
            got: Vec::new(),
            error: None,
        };
        end.conn.feed_all(leftover);
        end.events();
        end
    }

    fn events(&mut self) {
        loop {
            match self.conn.poll() {
                Ok(Event::NeedInput | Event::Closed) => return,
                Ok(event) => self.got.extend(event.to_message().unwrap()),
                Err(error) => self.error = Some(error),
            }
        }
    }

    /// One operation on the wire. Whether there was anything to do.
    fn turn(&mut self, now: Moment, to: &mut Pipe, from: &mut Pipe) -> bool {
        self.conn.at(now);
        match self.conn.transport_action() {
            TransportAction::Write => {
                let output = self.conn.output();
                let n = output.len().min(self.step);
                to.bytes.extend(&output[..n]);
                self.conn.advance_output(n).unwrap();
            }
            TransportAction::Flush => self.conn.output_flushed(),
            TransportAction::Shutdown => {
                to.ended = true;
                self.conn.shutdown_complete();
            }
            TransportAction::Read => {
                let n = from.bytes.len().min(self.step);
                if n == 0 && !from.ended {
                    return false;
                }
                let read: Vec<u8> = from.bytes.drain(..n).collect();
                if read.is_empty() {
                    self.conn.feed_eof();
                }
                let room = self.conn.read_buf();
                let direct = read.len().min(room.len());
                room[..direct].copy_from_slice(&read[..direct]);
                self.conn.commit(direct).unwrap();
                self.conn.feed_all(&read[direct..]);
                self.events();
            }
            TransportAction::Drop => return false,
        }
        true
    }
}

fn options() -> ConnectionOptions {
    ConnectionOptions::new()
        .with_limits(Limits::new().with_max_message(1 << 12))
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(9)))
}

/// Both ends behind an opening whose heads are cut every `step` bytes.
fn opened(step: usize) -> (End, End) {
    let client = ClientHandshake::with_nonce([7; 16])
        .with_protocols(&["chat"])
        .unwrap()
        .with_connection(options());
    let mut client = ClientOpening::new(client, Destination::new("a", "/b").unwrap()).unwrap();
    let mut server = ServerOpening::new();
    let mut pieces = client.request().chunks(step);
    let requested = loop {
        match server.feed(pieces.next().unwrap()).unwrap() {
            Fed::More(more) => server = more,
            Fed::Done(requested) => break requested,
        }
    };
    assert!(pieces.next().is_none());
    assert_eq!(requested.handshake().target(), "/b");
    let policy = AcceptPolicy::new()
        .with_protocols(&["chat"])
        .unwrap()
        .with_connection(options());
    let accepted = requested.accept(&policy).unwrap();
    let mut server = End::new(accepted.connection, accepted.leftover, step);
    // It says something before the client has read all of the answer.
    server.conn.send_text("welcome").unwrap();
    let mut pipe = Pipe::default();
    while server.conn.pending() {
        server.turn(Moment::ZERO, &mut pipe, &mut Pipe::default());
    }
    let wire = [&accepted.response[..], pipe.bytes.make_contiguous()].concat();
    let mut pieces = wire.chunks(step);
    let opened = loop {
        match client.feed(pieces.next().unwrap()).unwrap() {
            Fed::More(more) => client = more,
            Fed::Done(opened) => break opened,
        }
    };
    assert_eq!(opened.protocol.as_deref(), Some("chat"));
    let rest: Vec<u8> = [opened.leftover]
        .into_iter()
        .chain(pieces)
        .flatten()
        .copied()
        .collect();
    (End::new(opened.connection, &rest, step), server)
}

#[test]
fn it_opens_talks_and_ends_by_the_public_engine_alone() {
    for step in [1, 3, 64, 10_000] {
        let (mut client, mut server) = opened(step);
        assert_eq!(client.got, [Message::text("welcome")]);
        assert_eq!(
            (client.conn.role(), server.conn.role()),
            (Role::Client, Role::Server)
        );
        assert_eq!(client.conn.limits(), server.conn.limits());
        client
            .conn
            .send_text_fragment("a", straumr_ws::frame::Finality::More)
            .unwrap();
        client.conn.send_ping(b"there?").unwrap();
        client
            .conn
            .send_text_fragment("b", straumr_ws::frame::Finality::Last)
            .unwrap();
        client.conn.send(vec![7; 300]).unwrap();
        server.conn.send("and back").unwrap();
        client.conn.close(CloseCode::NORMAL).unwrap();
        let (mut up, mut down) = (Pipe::default(), Pipe::default());
        loop {
            let moved = client.turn(Moment::ZERO, &mut up, &mut down);
            if !server.turn(Moment::ZERO, &mut down, &mut up) && !moved {
                break;
            }
        }
        assert_eq!(server.got.len(), 4, "{:?}", server.got);
        assert_eq!(server.got[1], Message::text("ab"));
        assert_eq!(server.got[2], Message::Binary(vec![7; 300]));
        assert!(server.got[3].is_close());
        assert_eq!(client.got[1], Message::text("and back"));
        assert!(client.got.last().unwrap().is_close());
        for end in [&client, &server] {
            assert_eq!(end.error, None);
            assert!(end.conn.handshake_done());
            assert_eq!(end.conn.transport_action(), TransportAction::Drop);
        }
        assert!(up.ended && down.ended);
    }
}

#[test]
fn its_timers_are_those_of_the_engine() {
    let (_, mut server) = opened(64);
    let deadline = server.conn.next_deadline().unwrap();
    assert_eq!(deadline, Moment::from_millis(9_000));
    assert_eq!(server.conn.on_time(deadline), Err(WsError::IdleTimeout));
    assert_eq!(server.conn.state(), State::Closed);
    assert!(
        server.conn.pending(),
        "the Close of the failure is to go out"
    );
}

/// Nothing goes in or out.
struct Unused;
impl io::Read for Unused {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("it is known to be lost")
    }
}
impl io::Write for Unused {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("it is known to be lost")
    }
    fn flush(&mut self) -> io::Result<()> {
        panic!("it is known to be lost")
    }
}

/// A connection behind a failed write, which has something to read all the same.
fn lost() -> (Connection, straumr_base::Shared<io::Error>) {
    let (mut client, mut server) = opened(64);
    client.conn.send_text("last words").unwrap();
    server.conn.send_text("unheard").unwrap();
    let failure = TransportFailure::new(
        IoOperation::Write,
        io::Error::new(io::ErrorKind::BrokenPipe, "the peer is gone"),
    );
    let cause = failure.source.clone();
    server.conn.abandon(OutputLoss::Write(failure));
    assert!(!server.conn.pending());
    // Input goes on.
    let wire = client.conn.output().to_vec();
    server.conn.feed_all(&wire);
    server.events();
    assert_eq!(server.got, [Message::text("last words")]);
    (server.conn, cause)
}

#[track_caller]
fn same(error: &Error, cause: &straumr_base::Shared<io::Error>) {
    let Error::Io(failure) = error else {
        panic!("{error:?}")
    };
    assert_eq!(failure.operation, IoOperation::Write);
    assert!(
        straumr_base::Shared::ptr_eq(&failure.source, cause),
        "another error"
    );
    assert_eq!(error.interruption(), None);
}

#[test]
fn a_loss_goes_along_to_the_driver_that_takes_over() {
    let (conn, cause) = lost();
    assert!(
        matches!(conn.write_failure(), Some(OutputLoss::Write(kept)) if straumr_base::Shared::ptr_eq(&kept.source, &cause))
    );
    let mut ws = WebSocket::from_upgraded(Untimed(Unused), &[], conn);
    for _ in 0..2 {
        same(&ws.send_text("more").unwrap_err(), &cause);
    }
    same(&ws.read().unwrap_err(), &cause);
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_loss_goes_along_to_both_halves() {
    use straumr_ws::tokio::WebSocket;
    for sends_first in [false, true] {
        let (conn, cause) = lost();
        // The time for an answer is over at once.
        let (stream, peer) = tokio::io::duplex(64);
        drop(peer);
        let ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
        let (mut recv, mut send) = ws.split();
        if sends_first {
            same(&send.send("more").await.unwrap_err(), &cause);
        }
        same(&recv.recv().await.unwrap().unwrap_err(), &cause);
        same(&send.send("more").await.unwrap_err(), &cause);
        assert!(recv.recv().await.is_none());
    }
}
