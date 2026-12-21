//! The blocking driver where a stream does not behave like a happy socket:
//! deadlines of its own, writes that fail, reads cut anywhere, a slow
//! caller, a peer that misbehaves.

mod common;

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

use common::{client_frame, close_payload, raw, server_frame};
use straumr_ws::{
    ClientHandshake, CloseCode, Connection, Error, Keepalive, Limits, Message, WsError, WsUrl,
    blocking::{self, WebSocket},
};

/// A stream that plays a script of reads and takes writes as told.
#[derive(Default)]
struct Script {
    reads: VecDeque<io::Result<Vec<u8>>>,
    written: Vec<u8>,
    /// How much each write takes; then, what every later one returns.
    writes: VecDeque<usize>,
    then: Option<io::ErrorKind>,
}

impl Script {
    fn reads(pieces: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            reads: pieces.into_iter().map(Ok).collect(),
            ..Self::default()
        }
    }
}

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.reads.pop_front() {
            None => Ok(0),
            Some(Err(e)) => Err(e),
            Some(Ok(mut bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                if n < bytes.len() {
                    self.reads.push_front(Ok(bytes.split_off(n)));
                }
                Ok(n)
            }
        }
    }
}

impl Write for Script {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = match (self.writes.pop_front(), self.then) {
            (Some(n), _) => n.min(bytes.len()),
            (None, Some(kind)) => return Err(kind.into()),
            (None, None) => bytes.len(),
        };
        self.written.extend_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn server(stream: Script) -> WebSocket<Script> {
    WebSocket::from_upgraded(stream, &[], Connection::server())
}

#[test]
fn test_blocking_every_cut_of_a_transcript() {
    let wire = [
        client_frame(0x1, true, "κόσμε".as_bytes()),
        client_frame(0x9, true, b"ping"),
        client_frame(0x2, false, &[1, 2, 3]),
        client_frame(0x0, true, &[4]),
        client_frame(0x8, true, &close_payload(1000, "bye")),
    ]
    .concat();
    for cut in 0..=wire.len() {
        for timeouts in [false, true] {
            let mut script = Script::default();
            for piece in [&wire[..cut], &wire[cut..]] {
                if !piece.is_empty() {
                    script.reads.push_back(Ok(piece.to_vec()));
                }
                if timeouts {
                    script
                        .reads
                        .push_back(Err(io::ErrorKind::WouldBlock.into()));
                }
            }
            let mut ws = server(script);
            let mut got = Vec::new();
            loop {
                match ws.read() {
                    Ok(m) => got.push(m),
                    Err(e) if e.is_timeout() => {}
                    Err(Error::Closed) => break,
                    Err(e) => panic!("cut {cut}: {e}"),
                }
            }
            assert_eq!(
                got,
                [
                    Message::text("κόσμε"),
                    Message::Ping(b"ping".to_vec()),
                    Message::Binary(vec![1, 2, 3, 4]),
                    Message::Close(Some((CloseCode::NORMAL, "bye".into()))),
                ],
                "cut {cut}"
            );
            assert_eq!(
                ws.get_ref().written,
                [
                    server_frame(0xA, true, b"ping"),
                    server_frame(0x8, true, &close_payload(1000, ""))
                ]
                .concat()
            );
        }
    }
}

/// A stream with a deadline over a whole exchange: every read and write must
/// end before it, and fails with `TimedOut` from then on, at once.
struct Deadline {
    stream: TcpStream,
    until: Instant,
}

impl Deadline {
    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A peer that never answers costs one deadline, not a spin, and the same
/// socket still works once the deadline is moved.
#[test]
fn test_blocking_stream_deadline_ends_the_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut ws = blocking::accept(listener.accept().unwrap().0).unwrap();
        assert_eq!(ws.read().unwrap(), Message::text("one"));
        // Half of the answer, then nothing until the client speaks again.
        let reply = server_frame(0x1, true, &[b'r'; 300]);
        ws.get_mut().write_all(&reply[..100]).unwrap();
        assert_eq!(ws.read().unwrap(), Message::text("two"));
        ws.get_mut().write_all(&reply[100..]).unwrap();
        assert!(ws.read().unwrap().is_close());
    });
    let url = WsUrl::parse(&format!("ws://{addr}/devtools/page/1")).unwrap();
    let stream = Deadline {
        stream: TcpStream::connect((url.host(), url.port())).unwrap(),
        until: Instant::now() + Duration::from_secs(10),
    };
    let hs = ClientHandshake::try_new().unwrap().with_limits(
        Limits::new()
            .with_max_frame(1 << 30)
            .with_max_message(1 << 30),
    );
    let (mut ws, _) = blocking::connect_with(stream, url.authority(), url.target(), &hs).unwrap();
    assert_eq!(ws.connection().limits().max_message(), 1 << 30);
    ws.send_text("one").unwrap();
    let start = Instant::now();
    ws.get_mut().until = start + Duration::from_millis(150);
    let error = ws.read().unwrap_err();
    assert!(error.is_timeout(), "{error}");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(140) && took < Duration::from_secs(5));
    // Past it every call fails at once.
    assert!(ws.read().unwrap_err().is_timeout());
    ws.get_mut().until = Instant::now() + Duration::from_secs(10);
    ws.send_text("two").unwrap();
    assert_eq!(ws.read().unwrap(), Message::Text("r".repeat(300)));
    ws.finish().unwrap();
    server.join().unwrap();
}

#[test]
fn test_blocking_failed_reply_does_not_cost_a_message() {
    let wire = [
        client_frame(0x9, true, b"p"),
        client_frame(0x1, true, b"last words"),
        client_frame(0x8, true, &close_payload(1001, "")),
    ]
    .concat();
    let mut script = Script::reads([wire]);
    script.then = Some(io::ErrorKind::BrokenPipe);
    let mut ws = server(script);
    assert_eq!(ws.read().unwrap(), Message::Ping(b"p".to_vec()));
    assert_eq!(ws.read().unwrap(), Message::text("last words"));
    assert!(ws.read().unwrap().is_close());
    match ws.read().unwrap_err() {
        Error::Io(e) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        e => panic!("{e}"),
    }
    assert!(matches!(ws.read(), Err(Error::Closed)));

    // With nothing more to deliver the failure comes before another read,
    // which could wait for ever.
    let mut script = Script::reads([client_frame(0x9, true, b"p")]);
    script.then = Some(io::ErrorKind::BrokenPipe);
    script
        .reads
        .push_back(Err(io::Error::other("read after the failure")));
    let mut ws = server(script);
    assert_eq!(ws.read().unwrap(), Message::Ping(b"p".to_vec()));
    match ws.read().unwrap_err() {
        Error::Io(e) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        e => panic!("{e}"),
    }
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

/// A write that times out goes on where it stopped.
#[test]
fn test_blocking_timed_out_write_resumes() {
    let mut script = Script::reads([client_frame(0x9, true, b"p")]);
    script.writes = VecDeque::from([1, 1, 5]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let mut ws = server(script);
    let error = ws.send_text(&"w".repeat(50)).unwrap_err();
    assert!(error.is_timeout());
    // A reply that cannot be written yet does not hold back the Ping.
    assert_eq!(ws.read().unwrap(), Message::Ping(b"p".to_vec()));
    ws.get_mut().then = None;
    ws.flush().unwrap();
    assert_eq!(
        ws.get_ref().written,
        [
            server_frame(0x1, true, &[b'w'; 50]),
            server_frame(0xA, true, b"p")
        ]
        .concat()
    );
}

/// The peer's Close is returned once its echo is out, or given up.
#[test]
fn test_blocking_close_waits_for_its_echo() {
    let close = client_frame(0x8, true, &close_payload(1000, ""));
    let mut script = Script::reads([close.clone()]);
    script.writes = VecDeque::from([1]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let mut ws = server(script);
    assert!(ws.read().unwrap_err().is_timeout());
    assert!(ws.read().unwrap_err().is_timeout());
    ws.get_mut().then = None;
    assert!(ws.read().unwrap().is_close());
    assert_eq!(
        ws.get_ref().written,
        server_frame(0x8, true, &close_payload(1000, ""))
    );
    assert!(matches!(ws.read(), Err(Error::Closed)));

    let mut script = Script::reads([close]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(50)));
    let mut ws = WebSocket::from_upgraded(script, &[], conn);
    let start = Instant::now();
    let message = loop {
        match ws.read() {
            Err(e) if e.is_timeout() => thread::sleep(Duration::from_millis(5)),
            other => break other.unwrap(),
        }
        assert!(start.elapsed() < Duration::from_secs(5));
    };
    assert!(message.is_close());
    assert!(start.elapsed() >= Duration::from_millis(50));
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

#[test]
fn test_blocking_slow_caller_is_not_an_idle_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut peer = TcpStream::connect(addr).unwrap();
    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_millis(200)));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    for text in ["a", "b"] {
        peer.write_all(&client_frame(0x1, true, text.as_bytes()))
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(ws.read().unwrap(), Message::text(text));
    }
    // Real silence is.
    let error = loop {
        match ws.read() {
            Err(e) if e.is_timeout() => {}
            other => break other.unwrap_err(),
        }
    };
    assert!(matches!(error, Error::Protocol(WsError::IdleTimeout)));
    let mut close = [0; 4];
    peer.read_exact(&mut close).unwrap();
    assert_eq!(close, [0x88, 2, 0x03, 0xE9]);
}

/// An unfinished message is overdue even behind a steady stream of Pings.
#[test]
fn test_blocking_unfinished_message_times_out_under_pings() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let flood = thread::spawn(move || {
        let mut peer = TcpStream::connect(addr).unwrap();
        peer.write_all(&client_frame(0x1, false, b"part")).unwrap();
        while peer.write_all(&client_frame(0x9, true, b"p")).is_ok() {
            thread::sleep(Duration::from_millis(5));
        }
    });
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_message_timeout(Duration::from_millis(200)));
    let mut ws = WebSocket::from_upgraded(listener.accept().unwrap().0, &[], conn);
    let start = Instant::now();
    let error = loop {
        match ws.read() {
            Ok(Message::Ping(_)) => {}
            Ok(other) => panic!("{other:?}"),
            Err(e) => break e,
        }
        assert!(start.elapsed() < Duration::from_secs(10));
    };
    assert!(matches!(error, Error::Protocol(WsError::MessageTimeout)));
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert!(matches!(ws.send_text("x"), Err(Error::Closed)));
    drop(ws);
    flood.join().unwrap();
}

#[test]
fn test_blocking_unanswered_close_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(200)));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    let start = Instant::now();
    let error = loop {
        match ws.finish() {
            Err(e) if e.is_timeout() => {}
            other => break other.unwrap_err(),
        }
    };
    assert!(matches!(error, Error::Protocol(WsError::CloseTimeout)));
    assert!(start.elapsed() >= Duration::from_millis(200));
}

fn closing_in(timeout: Duration) -> Connection {
    Connection::server().with_keepalive(Keepalive::new().with_close_timeout(timeout))
}

#[test]
fn test_blocking_engine_deadline_and_zero_search_allowance() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    let time = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let clock = Arc::clone(&time);
    let conn =
        closing_in(Duration::from_millis(100)).with_limits(Limits::new().with_close_search(0));
    let mut ws = WebSocket::from_upgraded_with_clock(Script::default(), &[], conn, move || {
        start + Duration::from_micros(clock.load(Ordering::Relaxed))
    });
    time.store(1500, Ordering::Relaxed);
    ws.close(CloseCode::NORMAL, "").unwrap();
    assert_eq!(
        ws.connection().next_deadline(),
        Some(straumr_ws::Millis(102))
    );
    time.store(102_000, Ordering::Relaxed);
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(ws.connection().state(), straumr_ws::State::Closed);
    assert!(ws.connection().should_close_transport());
    assert_eq!(ws.connection().next_deadline(), None);
}

/// The close timeout runs once, from this end's Close: the peer's answer does
/// not start it again.
#[test]
fn test_blocking_close_has_one_deadline() {
    let mut script = Script::reads([]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let conn = closing_in(Duration::from_millis(400));
    let mut ws = WebSocket::from_upgraded(script, &[], conn);
    let start = Instant::now();
    assert!(ws.close(CloseCode::NORMAL, "").unwrap_err().is_timeout());
    thread::sleep(Duration::from_millis(300));
    let answer = client_frame(0x8, true, &close_payload(1000, ""));
    ws.get_mut().reads.push_back(Ok(answer));
    let message = loop {
        match ws.read() {
            Err(e) if e.is_timeout() => thread::sleep(Duration::from_millis(5)),
            other => break other.unwrap(),
        }
    };
    assert!(message.is_close());
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(400), "{took:?}");
    assert!(
        took < Duration::from_millis(600),
        "{took:?}: a second window"
    );
}

/// Past the deadline nothing is written, though the stream would take it.
#[test]
fn test_blocking_nothing_is_written_after_the_close_deadline() {
    for answered in [false, true] {
        let mut script = Script::reads([]);
        script.then = Some(io::ErrorKind::WouldBlock);
        let conn = closing_in(Duration::from_millis(50));
        let mut ws = WebSocket::from_upgraded(script, &[], conn);
        assert!(ws.close(CloseCode::NORMAL, "").unwrap_err().is_timeout());
        thread::sleep(Duration::from_millis(80));
        ws.get_mut().then = None;
        ws.get_mut().reads.push_back(if answered {
            Ok([
                client_frame(0x1, true, b"late"),
                client_frame(0x8, true, &close_payload(1000, "")),
            ]
            .concat())
        } else {
            Err(io::ErrorKind::WouldBlock.into())
        });
        if answered {
            let mut buffer = b"keep this".to_vec();
            assert!(matches!(
                ws.read_into(&mut buffer),
                Ok(straumr_ws::Received::Control(message)) if message.is_close()
            ));
            assert_eq!(buffer, b"keep this");
        }
        assert!(matches!(
            ws.read(),
            Err(Error::Protocol(WsError::CloseTimeout))
        ));
        assert!(matches!(ws.read(), Err(Error::Closed)));
        assert!(ws.get_ref().written.is_empty(), "answered: {answered}");
    }
}

/// An overdue frame in front of the Close does not end the search for it,
/// wherever the stream cuts it.
#[test]
fn test_blocking_late_search_passes_an_overdue_frame() {
    let frame = client_frame(0x1, true, &[b'x'; 100]);
    let script = Script::reads([frame[..10].to_vec()]);
    let mut ws = WebSocket::from_upgraded(
        script,
        &[],
        Connection::server().with_keepalive(
            Keepalive::new()
                .with_close_timeout(Duration::from_millis(20))
                .with_message_timeout(Duration::from_millis(20)),
        ),
    );
    ws.get_mut()
        .reads
        .push_back(Err(io::ErrorKind::WouldBlock.into()));
    assert!(ws.read().unwrap_err().is_timeout());
    ws.close(CloseCode::NORMAL, "").unwrap();
    thread::sleep(Duration::from_millis(50));
    for piece in [
        &frame[10..50],
        &frame[50..],
        &client_frame(0x8, true, &close_payload(1000, "")),
    ] {
        ws.get_mut().reads.push_back(Ok(piece.to_vec()));
    }
    assert!(ws.read().unwrap().is_close());
}

/// An answer that was there in time is a clean end, read late or not.
#[test]
fn test_blocking_answered_close_read_late_is_clean() {
    let mut ws = WebSocket::from_upgraded(
        Script::reads([client_frame(0x8, true, &close_payload(1000, ""))]),
        &[],
        closing_in(Duration::from_millis(20)),
    );
    ws.close(CloseCode::NORMAL, "").unwrap();
    thread::sleep(Duration::from_millis(50));
    assert!(ws.read().unwrap().is_close());
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

/// A peer that never stops talking does not keep a late `finish`.
#[test]
fn test_blocking_finish_ends_under_a_flood() {
    struct Flood;
    impl Read for Flood {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let frame = client_frame(0x1, true, b"more");
            let n = frame.len().min(buf.len());
            assert_eq!(n, frame.len());
            buf[..n].copy_from_slice(&frame);
            Ok(n)
        }
    }
    impl Write for Flood {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let conn = closing_in(Duration::from_millis(50));
    let mut ws = WebSocket::from_upgraded(Flood, &[], conn);
    let start = Instant::now();
    assert!(matches!(
        ws.finish(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert!(start.elapsed() >= Duration::from_millis(50));
}

/// A send that failed stays failed: no retry, and no read that could wait for
/// ever, but what was received before it still comes.
#[test]
fn test_blocking_failed_send_is_final() {
    let mut ws = WebSocket::from_upgraded(
        Script::default(),
        &[
            client_frame(0x1, true, b"held"),
            client_frame(0x8, true, &close_payload(1008, "no")),
        ]
        .concat(),
        Connection::server(),
    );
    ws.get_mut().then = Some(io::ErrorKind::BrokenPipe);
    assert!(matches!(ws.send_text("x"), Err(Error::Io(_))));
    ws.get_mut().then = None;
    assert!(matches!(ws.send_text("y"), Err(Error::Io(_))));
    assert_eq!(ws.read().unwrap(), Message::text("held"));
    assert!(ws.read().unwrap().is_close());
    assert!(matches!(ws.read(), Err(Error::Io(_))));
    assert!(matches!(ws.read(), Err(Error::Closed)));
    assert!(ws.get_ref().written.is_empty());

    // What follows it is no news, bad frames included.
    let mut ws = WebSocket::from_upgraded(
        Script::default(),
        &server_frame(0x1, true, b"unmasked"),
        Connection::server(),
    );
    ws.get_mut().then = Some(io::ErrorKind::BrokenPipe);
    assert!(ws.send_text("x").is_err());
    assert!(matches!(ws.read(), Err(Error::Io(_))));
    assert!(matches!(ws.read(), Err(Error::Closed)));

    // Nor is anything written once a read has failed.
    let mut ws = server(Script::default());
    ws.get_mut()
        .reads
        .push_back(Err(io::ErrorKind::ConnectionReset.into()));
    assert!(matches!(ws.read(), Err(Error::Io(_))));
    assert_eq!(ws.connection().state(), straumr_ws::State::Closed);
    assert!(ws.connection().should_close_transport());
    assert!(matches!(ws.send_text("x"), Err(Error::Closed)));
    assert!(ws.get_ref().written.is_empty());

    let mut ws = server(Script::reads([client_frame(0x1, true, b"unread")]));
    ws.get_mut().then = Some(io::ErrorKind::BrokenPipe);
    assert!(ws.send_text("x").is_err());
    ws.get_mut().then = None;
    assert!(matches!(ws.read(), Err(Error::Io(_))));
    assert_eq!(ws.get_ref().reads.len(), 1, "read after the failure");
}

/// The deadline passing in the middle of a write does not skip the last look
/// for the peer's Close.
#[test]
fn test_blocking_deadline_within_a_write_still_finds_the_close() {
    struct Slow(Script);
    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.0.then.is_some() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            thread::sleep(Duration::from_millis(120));
            self.0.write(&bytes[..1])
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut script = Script::reads([client_frame(0x8, true, &close_payload(1000, ""))]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let mut ws =
        WebSocket::from_upgraded(Slow(script), &[], closing_in(Duration::from_millis(100)));
    assert!(ws.close(CloseCode::NORMAL, "").unwrap_err().is_timeout());
    ws.get_mut().0.then = None;
    assert!(ws.read().unwrap().is_close());
    assert_eq!(ws.get_ref().0.written.len(), 1);
}

/// A Close queued on the connection itself is bounded from the next call.
#[test]
fn test_blocking_close_through_the_connection_is_bounded() {
    let mut script = Script::reads([]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let mut ws = WebSocket::from_upgraded(script, &[], closing_in(Duration::from_millis(30)));
    ws.connection_mut().close(CloseCode::NORMAL, "").unwrap();
    // Refused, and a call all the same.
    assert!(matches!(ws.send_text("late"), Err(Error::Closed)));
    thread::sleep(Duration::from_millis(50));
    ws.get_mut().then = None;
    assert!(matches!(
        ws.flush(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert!(ws.get_ref().written.is_empty());
}

/// Closing after a long time without a read does not judge the peer idle:
/// nobody looked.
#[test]
fn test_blocking_close_does_not_judge_the_peer_idle() {
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_millis(20)));
    let script = Script::reads([
        client_frame(0x1, true, b"unread"),
        client_frame(0x8, true, &close_payload(1000, "")),
    ]);
    let mut ws = WebSocket::from_upgraded(script, &[], conn);
    thread::sleep(Duration::from_millis(50));
    ws.close(CloseCode::NORMAL, "").unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("unread"));
    assert!(ws.read().unwrap().is_close());
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

#[test]
fn test_blocking_hostile_peers_get_the_right_close_code() {
    let small = Limits::new().with_max_frame(1000).with_max_message(2500);
    let cases: [(Vec<u8>, WsError, u16); 6] = [
        (server_frame(0x1, true, b"x"), WsError::UnmaskedFrame, 1002),
        (raw(0xC2, true, b"x"), WsError::ReservedBits, 1002),
        (
            client_frame(0x1, true, b"\xed\xa0\x80"),
            WsError::InvalidUtf8,
            1007,
        ),
        (
            client_frame(0x2, true, &[0; 1001]),
            WsError::FrameTooLarge,
            1009,
        ),
        (
            [
                client_frame(0x2, false, &[0; 1000]).repeat(1),
                client_frame(0x2, true, b""),
            ]
            .concat(),
            WsError::ExpectedContinuation,
            1002,
        ),
        (
            client_frame(0x8, true, &[0x03, 0xED]),
            WsError::InvalidCloseCode,
            1002,
        ),
    ];
    for (wire, error, code) in cases {
        for size in [1, 7, wire.len()] {
            let script = Script::reads(wire.chunks(size).map(<[u8]>::to_vec));
            let conn = Connection::server().with_limits(small);
            let mut ws = WebSocket::from_upgraded(script, &[], conn);
            match ws.read().unwrap_err() {
                Error::Protocol(e) => assert_eq!(e, error, "{size}"),
                e => panic!("{e}"),
            }
            assert_eq!(
                ws.get_ref().written,
                server_frame(0x8, true, &code.to_be_bytes())
            );
            assert!(matches!(ws.read(), Err(Error::Closed)));
        }
    }
}

/// The 101 may bring the first messages, cut anywhere.
#[test]
fn test_blocking_client_head_cut_anywhere() {
    let response = [
        &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
           Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"[..],
        &server_frame(0x1, true, b"first"),
        &server_frame(0x1, true, b"second"),
    ]
    .concat();
    let hs = ClientHandshake::with_nonce(*b"the sample nonce");
    for cut in 1..response.len() {
        let (a, b) = response.split_at(cut);
        let script = Script::reads([a.to_vec(), b.to_vec()]);
        let (mut ws, protocol) = blocking::connect_with(script, "a", "/", &hs).unwrap();
        assert_eq!(protocol, None);
        assert_eq!(ws.read().unwrap(), Message::text("first"), "cut {cut}");
        assert_eq!(ws.read().unwrap(), Message::text("second"), "cut {cut}");
    }
    let script = Script::reads([b"HTTP/1.1 503 Busy\r\nRetry-After: 5\r\n\r\n".to_vec()]);
    assert!(matches!(
        blocking::connect(script, "a", "/"),
        Err(Error::Refused(ref reply)) if reply.status() == 503
    ));
}
