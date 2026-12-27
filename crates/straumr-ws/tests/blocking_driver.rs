//! The blocking driver where a stream does not behave like a happy socket:
//! deadlines of its own, writes that fail, reads cut anywhere, a slow
//! caller, a peer that misbehaves.

mod common;

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    rc::Rc,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use common::{client_frame, close_payload, server_frame};
use straumr_test_support::{HandClock, Peer};
use straumr_time::{TimedSocket, Waits, Watch, Way, without_waiting};
use straumr_ws::frame::ControlPayload;
use straumr_ws::{
    ClientHandshake, CloseCode, Connection, Error, Keepalive, Limits, Message, OwnedCloseFrame,
    WsError, WsUrl,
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
                    Message::Ping(ControlPayload::new(b"ping").unwrap()),
                    Message::Binary(vec![1, 2, 3, 4]),
                    Message::Close(Some(OwnedCloseFrame {
                        code: CloseCode::NORMAL,
                        reason: "bye".into()
                    })),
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
    stream: Peer,
    until: Option<Instant>,
    /// How many bytes to read before `until` is soon.
    then_soon: Option<usize>,
}

const SOON: Duration = Duration::from_millis(150);

impl Deadline {
    /// None without a deadline.
    fn left(&self) -> io::Result<Option<Duration>> {
        let Some(until) = self.until else {
            return Ok(None);
        };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Some(left))
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?);
        let n = self.stream.read(buf)?;
        if let Some(left) = &mut self.then_soon {
            *left -= n;
            if *left == 0 {
                self.then_soon = None;
                self.until = Some(Instant::now() + SOON);
            }
        }
        Ok(n)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?);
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
        let mut ws = blocking::accept(Peer::accept(&listener, None).into_timed()).unwrap();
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
        stream: Peer::connect((url.host(), url.port()), None),
        until: None,
        then_soon: None,
    };
    let hs = ClientHandshake::try_new().unwrap().with_limits(
        Limits::new()
            .try_with_max_frame(1 << 30)
            .unwrap()
            .with_max_message(1 << 30),
    );
    let (mut ws, _) = blocking::connect_over(
        stream,
        url.authority(),
        url.target(),
        &hs,
        straumr_ws::Deadline::NEVER,
    )
    .unwrap();
    assert_eq!(ws.connection().limits().max_message(), 1 << 30);
    // The deadline comes in the middle of the frame.
    ws.get_mut().then_soon = Some(100);
    ws.send_text("one").unwrap();
    let start = Instant::now();
    let error = ws.read().unwrap_err();
    assert!(error.is_timeout(), "{error}");
    assert!(ws.get_ref().then_soon.is_none());
    assert!(start.elapsed() >= SOON - Duration::from_millis(10));
    // Past it every call fails at once.
    assert!(ws.read().unwrap_err().is_timeout());
    ws.get_mut().until = None;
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
    assert_eq!(
        ws.read().unwrap(),
        Message::Ping(ControlPayload::new(b"p").unwrap())
    );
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
    assert_eq!(
        ws.read().unwrap(),
        Message::Ping(ControlPayload::new(b"p").unwrap())
    );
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
    assert_eq!(
        ws.read().unwrap(),
        Message::Ping(ControlPayload::new(b"p").unwrap())
    );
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

/// A send that timed out has taken the message, however little of it left, and
/// `flush` alone completes it. Sending it again is a second message.
#[test]
fn test_blocking_timed_out_send_is_completed_by_flush() {
    /// All bytes are taken; the first flushes would block.
    struct Unflushed(Vec<u8>, u32);
    impl Read for Unflushed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
    impl Write for Unflushed {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.1 == 0 {
                return Ok(());
            }
            self.1 -= 1;
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    type Send = fn(&mut WebSocket<Script>) -> Result<(), Error>;
    let sends: [Send; 4] = [
        |ws| ws.send_text("x"),
        |ws| ws.send_binary(b"x"),
        |ws| ws.send(&Message::text("x")),
        |ws| ws.ping(b"x"),
    ];
    for (send, opcode) in sends.into_iter().zip([0x1, 0x2, 0x1, 0x9]) {
        let mut script = Script::reads([]);
        script.then = Some(io::ErrorKind::WouldBlock);
        let mut ws = server(script);
        assert!(send(&mut ws).unwrap_err().is_timeout());
        assert!(ws.get_ref().written.is_empty());
        assert!(ws.flush().unwrap_err().is_timeout());
        ws.get_mut().then = None;
        ws.flush().unwrap();
        ws.flush().unwrap();
        assert_eq!(ws.get_ref().written, server_frame(opcode, true, b"x"));
    }

    let mut ws = WebSocket::from_upgraded(Unflushed(Vec::new(), 2), &[], Connection::server());
    assert!(ws.send_text("x").unwrap_err().is_timeout());
    assert_eq!(ws.connection().buffered_output(), 0);
    assert!(ws.flush().unwrap_err().is_timeout());
    ws.flush().unwrap();
    assert_eq!(ws.get_ref().0, server_frame(0x1, true, b"x"));
}

/// A write that says `TimedOut` has not merely waited: it is over, as on a
/// socket of Windows. Whoever tries again after every timeout must notice.
#[test]
fn test_blocking_write_that_times_out_ends_the_connection() {
    use std::error::Error as _;
    let end = |error: Error| {
        assert!(!error.is_timeout());
        let source = error.source().unwrap().downcast_ref::<io::Error>();
        assert_eq!(source.unwrap().kind(), io::ErrorKind::ConnectionAborted);
        let cause = source.unwrap().source().unwrap();
        cause.downcast_ref::<io::Error>().unwrap().raw_os_error()
    };
    /// The code of the system for a timeout.
    const CODE: i32 = if cfg!(windows) {
        10060
    } else if cfg!(target_os = "linux") {
        110
    } else {
        60
    };
    struct Late;
    impl Read for Late {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read after the failure")
        }
    }
    impl Write for Late {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(CODE))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut ws = WebSocket::from_upgraded(Late, &[], Connection::server());
    assert_eq!(end(ws.send_text("x").unwrap_err()), Some(CODE));
    assert_eq!(end(ws.flush().unwrap_err()), Some(CODE));
    assert_eq!(end(ws.send_text("y").unwrap_err()), Some(CODE));
    assert_eq!(end(ws.read().unwrap_err()), Some(CODE));
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

/// The peer's Close is returned once its echo is out, or given up.
#[test]
fn test_blocking_close_waits_for_its_echo() {
    let close = client_frame(0x8, true, &close_payload(1000, ""));
    let mut script = Script::reads([close.clone()]);
    script.writes = VecDeque::from([1]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let (mut ws, _) = closing(script);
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
    let (mut ws, clock) = closing(script);
    assert!(ws.read().unwrap_err().is_timeout());
    clock.advance(CLOSING * 2);
    let message = ws.read().unwrap();
    assert!(message.is_close());
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert!(matches!(ws.read(), Err(Error::Closed)));
}

#[test]
fn test_blocking_unanswered_close_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut stream = Peer::accept(&listener, None);
    stream.set_read_timeout(Some(Duration::from_millis(20)));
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

const CLOSING: Duration = Duration::from_secs(5);

/// It has that long to close, on the clock that comes with it.
fn closing<S: Read + Write>(stream: S) -> (WebSocket<S>, Arc<HandClock>) {
    let clock = HandClock::new();
    let time = Arc::clone(&clock);
    let conn = Connection::server().with_keepalive(Keepalive::new().with_close_timeout(CLOSING));
    let ws = WebSocket::from_upgraded_with_clock(stream, &[], conn, move || time.time());
    (ws, clock)
}

/// Past the deadline nothing is written, though the stream would take it.
#[test]
fn test_blocking_nothing_is_written_after_the_close_deadline() {
    for answered in [false, true] {
        let mut script = Script::reads([]);
        script.then = Some(io::ErrorKind::WouldBlock);
        let (mut ws, clock) = closing(script);
        assert!(ws.close(CloseCode::NORMAL, "").unwrap_err().is_timeout());
        clock.advance(CLOSING * 2);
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
    struct Slow(Script, Option<Arc<HandClock>>);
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
            self.1.as_ref().unwrap().advance(CLOSING * 2);
            self.0.write(&bytes[..1])
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut script = Script::reads([client_frame(0x8, true, &close_payload(1000, ""))]);
    script.then = Some(io::ErrorKind::WouldBlock);
    let (mut ws, clock) = closing(Slow(script, None));
    ws.get_mut().1 = Some(clock);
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
    let (mut ws, clock) = closing(script);
    ws.connection_mut().close(CloseCode::NORMAL, "").unwrap();
    // Refused, and a call all the same.
    assert!(matches!(ws.send_text("late"), Err(Error::Closed)));
    clock.advance(CLOSING * 2);
    ws.get_mut().then = None;
    assert!(matches!(
        ws.flush(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert!(ws.get_ref().written.is_empty());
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
        let (mut ws, protocol) =
            blocking::connect_over(script, "a", "/", &hs, straumr_ws::Deadline::NEVER).unwrap();
        assert_eq!(protocol, None);
        assert_eq!(ws.read().unwrap(), Message::text("first"), "cut {cut}");
        assert_eq!(ws.read().unwrap(), Message::text("second"), "cut {cut}");
    }
    let script = Script::reads([b"HTTP/1.1 503 Busy\r\nRetry-After: 5\r\n\r\n".to_vec()]);
    assert!(matches!(
        blocking::connect_over(script, "a", "/", &hs, straumr_ws::Deadline::NEVER),
        Err(Error::Refused(ref reply)) if reply.status() == 503
    ));
}

#[test]
fn test_driver_clock_buffered_continuations_and_controls() {
    let ending = client_frame(0, true, &[b'c'; 126]);
    for cut in 0..=ending.len() {
        let input = [
            client_frame(1, false, b"a"),
            client_frame(9, true, b"1"),
            client_frame(9, true, b"2"),
            client_frame(0, false, b"b"),
            client_frame(10, true, b"3"),
            ending[..cut].to_vec(),
        ]
        .concat();
        let (mut ws, clock) = closing(Script::reads([input]));
        assert!(matches!(ws.read(), Ok(Message::Ping(_))));
        clock.advance(Duration::from_secs(61));
        assert!(matches!(ws.read(), Ok(Message::Ping(_))));
        if cut < ending.len() {
            assert!(matches!(
                ws.read(),
                Err(Error::Protocol(WsError::MessageTimeout))
            ));
        } else {
            assert!(matches!(ws.read(), Ok(Message::Pong(_))));
            let mut bytes = Vec::new();
            ws.read_into(&mut bytes).unwrap();
            assert_eq!(bytes, [b"ab".as_slice(), &[b'c'; 126]].concat());
        }
    }
}

/// The peer gave its message up and said goodbye, all of which is here. Only a
/// Close that is still on its way leaves the message waiting.
#[test]
fn test_driver_clock_buffered_close_ends_the_wait_for_a_message() {
    let close = client_frame(8, true, &close_payload(1001, "bye"));
    for missing in [0, 1] {
        let input = [
            client_frame(1, false, b"a"),
            client_frame(9, true, b"1"),
            client_frame(9, true, b"2"),
            close[..close.len() - missing].to_vec(),
        ]
        .concat();
        let (mut ws, clock) = closing(Script::reads([input]));
        assert!(matches!(ws.read(), Ok(Message::Ping(_))));
        clock.advance(Duration::from_secs(61));
        assert!(matches!(ws.read(), Ok(Message::Ping(_))));
        let last = ws.read();
        if missing == 0 {
            assert!(last.unwrap().is_close());
        } else {
            assert!(matches!(
                last,
                Err(Error::Protocol(WsError::MessageTimeout))
            ));
        }
    }
}

/// The time a caller spends on one message does not count against the next,
/// which has begun behind it. From the first read for its rest it does.
#[test]
fn test_driver_clock_slow_caller_is_not_a_slow_peer() {
    for complete in [true, false] {
        let mut script = Script::reads([
            [
                client_frame(1, true, b"first"),
                client_frame(1, false, b"a"),
            ]
            .concat(),
            client_frame(0, false, b"b"),
        ]);
        if complete {
            script.reads.push_back(Ok(client_frame(0, true, b"c")));
        } else {
            for _ in 0..2 {
                script
                    .reads
                    .push_back(Err(io::ErrorKind::WouldBlock.into()));
            }
        }
        let (mut ws, clock) = closing(script);
        assert_eq!(ws.read().unwrap(), Message::text("first"));
        clock.advance(Duration::from_secs(61));
        if complete {
            assert_eq!(ws.read().unwrap(), Message::text("abc"));
        } else {
            assert!(ws.read().unwrap_err().is_timeout());
            clock.advance(Duration::from_secs(60));
            assert!(matches!(
                ws.read(),
                Err(Error::Protocol(WsError::MessageTimeout))
            ));
        }
    }
}

#[test]
fn test_driver_clock_counts_silence_from_last_byte() {
    let mut script = Script::reads([client_frame(1, true, b"here")]);
    script
        .reads
        .push_back(Err(io::ErrorKind::WouldBlock.into()));
    let (mut ws, clock) = closing(script);
    ws.set_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(5)));
    clock.advance(Duration::from_secs(30));
    assert_eq!(ws.read().unwrap(), Message::text("here"));
    clock.advance(Duration::from_secs(5));
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::IdleTimeout))
    ));
}

#[test]
fn test_driver_finish_retries_close_before_blocking_read() {
    let mut script = Script::reads([client_frame(8, true, b"")]);
    script.writes.push_back(1);
    script.then = Some(io::ErrorKind::WouldBlock);
    let mut ws = server(script);
    for _ in 0..2 {
        assert!(ws.finish().unwrap_err().is_timeout());
        assert_eq!(ws.get_ref().reads.len(), 1);
    }
    ws.get_mut().then = None;
    ws.finish().unwrap();
    assert_eq!(
        ws.get_ref().written,
        server_frame(8, true, &close_payload(1000, ""))
    );
}

/// A Pong that finds no room behind a Close that is out does not keep `finish`
/// from the peer's Close, after which it is no longer owed.
#[test]
fn test_driver_finish_reads_past_a_stuck_pong() {
    let mut script = Script::reads([
        client_frame(9, true, b"p"),
        client_frame(8, true, &close_payload(1000, "")),
    ]);
    let close = server_frame(8, true, &close_payload(1000, ""));
    script.writes.push_back(close.len());
    script.then = Some(io::ErrorKind::WouldBlock);
    let mut ws = server(script);
    ws.finish().unwrap();
    assert_eq!(ws.get_ref().written, close);
}

#[test]
fn test_driver_clock_includes_first_wait_after_upgrade() {
    struct SlowRead(Arc<HandClock>, Vec<u8>);
    impl Read for SlowRead {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.0.advance(Duration::from_secs(61));
            if self.1.is_empty() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::mem::take(&mut self.1).as_slice().read(bytes)
        }
    }
    impl Write for SlowRead {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    for tail in [vec![], client_frame(0, true, b"b")] {
        let clock = HandClock::new();
        let complete = !tail.is_empty();
        let mut ws = WebSocket::from_upgraded_with_clock(
            SlowRead(Arc::clone(&clock), tail),
            &client_frame(1, false, b"a"),
            Connection::server(),
            move || clock.time(),
        );
        if complete {
            assert_eq!(ws.read().unwrap(), Message::text("ab"));
        } else {
            assert!(matches!(
                ws.read(),
                Err(Error::Protocol(WsError::MessageTimeout))
            ));
        }
    }
}

type Event = Box<dyn FnOnce(&Wire)>;

/// What a socket without room does, step by step. Every wait takes the next event.
struct Wire {
    now: Cell<Instant>,
    room: Cell<usize>,
    written: RefCell<Vec<u8>>,
    input: RefCell<VecDeque<Vec<u8>>>,
    waits: RefCell<VecDeque<Event>>,
    /// What happens in a write that may not wait.
    in_write: RefCell<Option<Event>>,
    /// What happens once a read has found nothing.
    after_read: RefCell<Option<Event>>,
    /// What happens once the whole of the stuck message is out.
    when_out: RefCell<Option<Event>>,
    /// Interrupts every read that may not wait.
    interrupt: RefCell<Option<Box<dyn Fn()>>>,
    /// How much was out by each read that gave something.
    out_by_read: RefCell<Vec<usize>>,
    /// How many writes have waited for their whole time.
    late_writes: Cell<u32>,
}

/// A transport that takes part in waiting both ways.
struct BothWays {
    wire: Rc<Wire>,
    waits: Waits,
    read_timeout: Duration,
}

struct Watching(Rc<Wire>);
impl Watch for Watching {
    fn now(&self) -> Instant {
        self.0.now.get()
    }
    fn pause(&self, length: Duration) {
        self.0.now.set(self.now() + length);
    }
    fn wait(&self, end: straumr_time::Deadline) -> io::Result<()> {
        let event = self.0.waits.borrow_mut().pop_front();
        match (event, end.instant()) {
            (Some(event), _) => event(&self.0),
            (None, Some(end)) => self.0.now.set(end),
            (None, None) => panic!("this waits for ever"),
        }
        Ok(())
    }
}

impl Read for BothWays {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(interrupt) = &*self.wire.interrupt.borrow()
            && self.waits.suspended()
        {
            interrupt();
            return Err(io::ErrorKind::Interrupted.into());
        }
        let piece = self.wire.input.borrow_mut().pop_front();
        let Some(piece) = piece else {
            assert!(self.waits.suspended(), "this waits for input alone");
            let own = straumr_time::Deadline::after(self.wire.now.get(), self.read_timeout);
            let until = self.waits.until(Way::Read, own, || self.wire.now.get());
            self.waits
                .no_input(&until, || Box::new(Watching(Rc::clone(&self.wire))));
            if let Some(event) = self.wire.after_read.take() {
                event(&self.wire);
            }
            return Err(self.waits.nothing_by(&until));
        };
        let out = self.wire.written.borrow().len();
        self.wire.out_by_read.borrow_mut().push(out);
        buf[..piece.len()].copy_from_slice(&piece);
        Ok(piece.len())
    }
}

impl Write for BothWays {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let event = if self.waits.suspended() {
            self.wire.in_write.take()
        } else {
            None
        };
        if let Some(event) = event {
            event(&self.wire);
        }
        let n = bytes.len().min(self.wire.room.get());
        if n == 0 {
            if !self.waits.suspended() {
                self.wire.late_writes.set(self.wire.late_writes.get() + 1);
            }
            return Err(self.waits.no_room());
        }
        self.wire.room.set(self.wire.room.get() - n);
        self.wire.written.borrow_mut().extend(&bytes[..n]);
        if self.wire.written.borrow().len() == 8
            && let Some(event) = self.wire.when_out.take()
        {
            event(&self.wire);
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// With a message of eight bytes sent, of which three have left.
fn stuck(read_timeout: Duration) -> (WebSocket<BothWays>, Rc<Wire>) {
    let wire = Rc::new(Wire {
        now: Cell::new(Instant::now()),
        room: Cell::new(3),
        written: RefCell::default(),
        input: RefCell::default(),
        waits: RefCell::default(),
        in_write: RefCell::default(),
        after_read: RefCell::default(),
        when_out: RefCell::default(),
        interrupt: RefCell::default(),
        out_by_read: RefCell::default(),
        late_writes: Cell::new(0),
    });
    let stream = BothWays {
        wire: Rc::clone(&wire),
        waits: Waits::default(),
        read_timeout,
    };
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    assert!(ws.send_text("stuck!").unwrap_err().is_timeout());
    assert_eq!(wire.late_writes.take(), 1);
    (ws, wire)
}

fn events(wire: &Wire, events: impl IntoIterator<Item = Event>) {
    wire.waits.borrow_mut().extend(events);
}

const FOREVER: Duration = Duration::MAX;

/// The peer says nothing until it has the whole message, which goes out in pieces, and
/// no read timeout is set.
#[test]
fn test_blocking_read_sends_the_rest_of_a_message() {
    let (mut ws, wire) = stuck(FOREVER);
    events(
        &wire,
        [
            Box::new(|_: &Wire| ()) as Event,
            Box::new(|wire| wire.room.set(2)),
            Box::new(|wire| {
                assert_eq!(wire.written.borrow().len(), 5);
                wire.room.set(100);
            }),
        ],
    );
    *wire.when_out.borrow_mut() = Some(Box::new(|wire| {
        let answer = client_frame(1, true, b"answer");
        wire.input.borrow_mut().push_back(answer);
    }));
    assert_eq!(ws.read().unwrap(), Message::text("answer"));
    assert_eq!(*wire.written.borrow(), server_frame(1, true, b"stuck!"));
    assert_eq!(wire.late_writes.get(), 1);
}

/// Waits that end for nothing do not put the read timeout off, and no write waits
/// meanwhile.
#[test]
fn test_blocking_read_timeout_holds_while_output_is_stuck() {
    let second = Duration::from_secs(1);
    let (mut ws, wire) = stuck(second * 3);
    let start = wire.now.get();
    let nothing = || Box::new(move |wire: &Wire| wire.now.set(wire.now.get() + second)) as Event;
    events(&wire, [nothing(), nothing()]);
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!(wire.now.get() - start, second * 3);
    assert_eq!(wire.late_writes.get(), 1);
    // And again, for the whole time.
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!(wire.now.get() - start, second * 6);
}

/// It comes when the time is up, behind the read that found nothing.
#[test]
fn test_blocking_last_look_comes_after_the_last_write() {
    for timeout in [Duration::ZERO, Duration::from_secs(1)] {
        let (ws, wire) = stuck(timeout);
        let clock = HandClock::new();
        let time = Arc::clone(&clock);
        // An idle timeout that has passed for anybody who takes this for silence.
        let conn = Connection::server()
            .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(5)));
        let mut ws =
            WebSocket::from_upgraded_with_clock(ws.into_inner(), &[], conn, move || time.time());
        assert!(ws.send_text("x").unwrap_err().is_timeout());
        clock.advance(Duration::from_secs(60));
        *wire.after_read.borrow_mut() = Some(Box::new(|wire| {
            wire.now.set(wire.now.get() + Duration::from_secs(9));
            let input = client_frame(1, true, b"here");
            wire.input.borrow_mut().push_back(input);
            // A write in the last look would show.
            wire.room.set(100);
        }));
        assert_eq!(ws.read().unwrap(), Message::text("here"));
        assert_eq!(*wire.out_by_read.borrow(), [3]);
    }
}

/// A peer that sends without a pause does not keep the output back.
#[test]
fn test_blocking_flood_does_not_hold_up_stuck_output() {
    let (mut ws, wire) = stuck(FOREVER);
    let mut input = wire.input.borrow_mut();
    input.push_back(client_frame(1, false, b"a"));
    input.extend((0..9).map(|_| client_frame(0, false, b"")));
    input.push_back(client_frame(0, true, b"b"));
    drop(input);
    *wire.in_write.borrow_mut() = Some(Box::new(|wire| {
        // The first try in the exchange finds none, and it is there after that.
        *wire.in_write.borrow_mut() = Some(Box::new(|wire| wire.room.set(100)));
    }));
    assert_eq!(ws.read().unwrap(), Message::text("ab"));
    assert_eq!(wire.out_by_read.borrow()[..2], [3, 8]);
    assert_eq!(*wire.written.borrow(), server_frame(1, true, b"stuck!"));
}

/// What is heard while the output is stuck costs one write timeout and no second one
/// for the reply.
#[test]
fn test_blocking_message_past_stuck_output_waits_for_no_reply() {
    let (mut ws, wire) = stuck(FOREVER);
    for payload in [b"1", b"2"] {
        let ping = client_frame(9, true, payload);
        wire.input.borrow_mut().push_back(ping);
        assert_eq!(
            ws.read().unwrap(),
            Message::Ping(ControlPayload::new(payload).unwrap())
        );
        assert_eq!(wire.late_writes.take(), 1);
    }
}

/// Such as a server that stops. It says nothing about the peer, so no timer that is over goes by
/// it, and it reaches the caller from wherever the driver was reading.
#[test]
fn test_blocking_recall_is_returned_and_is_no_silence() {
    /// Recalls the first read and has the message for the second one. It has no room if `stuck`.
    struct Recalls {
        reads: VecDeque<Vec<u8>>,
        told: bool,
        stuck: Option<Waits>,
        bare: bool,
        clock: Arc<HandClock>,
    }
    impl Read for Recalls {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.told, true) {
                self.clock.advance(Duration::from_secs(60));
                return Err(straumr_time::recalled());
            }
            let piece = self.reads.pop_front().unwrap_or_default();
            buf[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }
    impl Write for Recalls {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match &self.stuck {
                Some(_) if self.bare => Err(io::ErrorKind::WouldBlock.into()),
                Some(waits) => Err(waits.no_room()),
                None => Ok(bytes.len()),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let open = |reads: &[Vec<u8>], stuck: bool, bare: bool| {
        let clock = HandClock::new();
        let stream = Recalls {
            reads: reads.iter().cloned().collect(),
            told: false,
            stuck: stuck.then(Waits::default),
            bare,
            clock: Arc::clone(&clock),
        };
        let idle = Keepalive::new().with_idle_timeout(Duration::from_secs(5));
        let conn = Connection::server().with_keepalive(idle);
        WebSocket::from_upgraded_with_clock(stream, &[], conn, move || clock.time())
    };
    let recalled = |error: Error| {
        assert!(error.is_timeout());
        assert!(matches!(error, Error::Io(e) if straumr_time::is_recalled(&e)));
    };
    let here = client_frame(1, true, b"here");
    // A plain read, one in an exchange, and one where no exchange is possible.
    for (stuck, bare) in [(false, false), (true, false), (true, true)] {
        let mut ws = open(std::slice::from_ref(&here), stuck, bare);
        if stuck {
            assert!(ws.send_text("stuck").unwrap_err().is_timeout());
        }
        recalled(ws.read().unwrap_err());
        assert!(ws.connection().is_open());
        assert_eq!(ws.read().unwrap(), Message::text("here"));
    }
    // While the end of the stream is awaited, whose time does not start over.
    let mut ws = open(&[client_frame(8, true, b"")], false, false);
    ws.get_mut().told = true;
    assert!(matches!(ws.read(), Ok(Message::Close(None))));
    ws.get_mut().told = false;
    recalled(ws.shutdown_with(|_| Ok(())).unwrap_err());
    ws.shutdown_with(|_| panic!("it has ended")).unwrap();
}

/// A stream in between that makes no promises for its output gives a bare `WouldBlock`, and its
/// reads can be interrupted all the same.
#[test]
fn test_blocking_timers_run_behind_a_write_without_a_mark() {
    struct Bare(TimedSocket);
    impl Read for Bare {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Bare {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .write(bytes)
                .map_err(|error| io::Error::from(error.kind()))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let short = Duration::from_millis(50);
    for idle in [true, false] {
        let (mut socket, _peer) = unlimited();
        socket.set_write_timeout(Some(short));
        let conn = if idle {
            Connection::server().with_keepalive(Keepalive::new().with_idle_timeout(short * 4))
        } else {
            Connection::server().with_write_timeout(short * 4)
        };
        let mut ws = WebSocket::from_upgraded(Bare(socket), &[], conn);
        assert!(ws.send_binary(&vec![7; 16 << 20]).unwrap_err().is_timeout());
        let ended = ws.read();
        let expected = if idle {
            matches!(ended, Err(Error::Protocol(WsError::IdleTimeout)))
        } else {
            matches!(ended, Err(Error::Protocol(WsError::WriteTimeout)))
        };
        assert!(expected, "{ended:?}");
    }
}

/// The caller goes on with the end of the output after a timeout of the stream, and it is
/// over with an error.
#[test]
fn test_blocking_shutdown_with_goes_on_where_the_stream_was() {
    for fails in [false, true] {
        let mut ws = server(Script::reads([client_frame(8, true, b"")]));
        assert!(matches!(ws.read(), Ok(Message::Close(None))));
        let blocked = ws.shutdown_with(|_| Err(io::ErrorKind::WouldBlock.into()));
        assert!(blocked.unwrap_err().is_timeout());
        let mut calls = 0;
        let ended = ws.shutdown_with(|_| {
            calls += 1;
            Err(match calls {
                1 => io::ErrorKind::Interrupted.into(),
                _ if fails => io::ErrorKind::PermissionDenied.into(),
                _ => return Ok(()),
            })
        });
        assert_eq!(ended.is_err(), fails);
        assert_eq!(calls, 2);
        ws.shutdown_with(|_| panic!("it is over")).unwrap();
    }
}

/// Somebody around it has said that nothing may wait.
#[test]
fn test_blocking_read_waits_for_nothing_where_that_is_forbidden() {
    let (mut ws, _wire) = stuck(FOREVER);
    let no_room = ws.get_ref().waits.no_room();
    let read = without_waiting(&no_room, || ws.read()).unwrap();
    assert!(read.unwrap_err().is_timeout());
}

/// The time to close runs out while it waits. Nothing is sent after that, and the
/// Close of the peer is still found.
#[test]
fn test_blocking_close_deadline_ends_stuck_output() {
    let (ws, wire) = stuck(FOREVER);
    let (mut ws, clock) = closing(ws.into_inner());
    assert!(ws.close(CloseCode::NORMAL, "").unwrap_err().is_timeout());
    let before = wire.written.borrow().len();
    events(
        &wire,
        [Box::new(move |wire: &Wire| {
            clock.advance(CLOSING * 2);
            wire.room.set(100);
            let close = client_frame(8, true, &close_payload(1000, ""));
            wire.input.borrow_mut().push_back(close);
        }) as Event],
    );
    assert!(ws.read().unwrap().is_close());
    assert_eq!(wire.written.borrow().len(), before);
}

/// The same, during a write that finds no room, with no search allowed after the end.
#[test]
fn test_blocking_close_deadline_within_a_stuck_write_ends_the_reading() {
    let (ws, wire) = stuck(FOREVER);
    let clock = HandClock::new();
    let time = Arc::clone(&clock);
    let conn = Connection::server()
        .with_limits(Limits::new().with_close_search(0))
        .with_keepalive(Keepalive::new().with_close_timeout(CLOSING));
    let mut ws =
        WebSocket::from_upgraded_with_clock(ws.into_inner(), &[], conn, move || time.time());
    assert!(ws.close(CloseCode::NORMAL, "").unwrap_err().is_timeout());
    let close = client_frame(8, true, &close_payload(1000, ""));
    wire.input.borrow_mut().push_back(close);
    *wire.in_write.borrow_mut() = Some(Box::new(move |_| clock.advance(CLOSING * 2)));
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(wire.input.borrow().len(), 1);
}

/// Interruptions that never stop hold up no timer.
#[test]
fn test_blocking_interrupted_exchange_keeps_the_time() {
    let (ws, wire) = stuck(FOREVER);
    let clock = HandClock::new();
    let time = Arc::clone(&clock);
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(5)));
    let mut ws =
        WebSocket::from_upgraded_with_clock(ws.into_inner(), &[], conn, move || time.time());
    assert!(ws.send_text("x").unwrap_err().is_timeout());
    let interrupts = Cell::new(0);
    *wire.interrupt.borrow_mut() = Some(Box::new(move || {
        interrupts.set(interrupts.get() + 1);
        assert!(interrupts.get() < 20, "the time stands still");
        clock.advance(Duration::from_secs(1));
    }));
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::IdleTimeout))
    ));
}

/// Two ends of a connection, neither with any timeout.
fn unlimited() -> (TimedSocket, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    (
        TimedSocket::new(near).unwrap(),
        listener.accept().unwrap().0,
    )
}

/// Shuts the socket down if `work` waits too long.
fn guarded(near: TimedSocket, work: impl FnOnce(TimedSocket)) {
    let clone = near.get_ref().try_clone().unwrap();
    let shut = move || clone.shutdown(std::net::Shutdown::Both).unwrap();
    straumr_test_support::guarded(shut, || work(near));
}

const TICK: Duration = Duration::from_millis(60);

fn pings(interval: Duration) -> Keepalive {
    Keepalive::new().with_ping_interval(straumr_ws::NonZeroDuration::new(interval).unwrap())
}

/// The only thing set is the keepalive, and one call of `read` does it all.
#[test]
fn test_blocking_keepalive_runs_while_a_read_waits() {
    let (near, mut far) = unlimited();
    let peer = thread::spawn(move || {
        let mut heard = Vec::new();
        far.read_to_end(&mut heard).unwrap();
        heard
    });
    guarded(near, |near| {
        let conn = Connection::server().with_keepalive(pings(TICK).with_idle_timeout(TICK * 3));
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let begun = Instant::now();
        assert!(matches!(
            ws.read(),
            Err(Error::Protocol(WsError::IdleTimeout))
        ));
        assert!(begun.elapsed() >= TICK * 3);
        ws.get_ref()
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        let heard = peer.join().unwrap();
        assert_eq!(heard[..2], [0x89, 8], "a Ping");
        assert_eq!(heard[10..], server_frame(8, true, &close_payload(1001, "")));
    });
}

/// The defaults protect without a read timeout too, here with shorter times.
#[test]
fn test_blocking_message_and_close_timeouts_need_no_read_timeout() {
    let (near, mut far) = unlimited();
    far.write_all(&client_frame(1, false, b"never finished"))
        .unwrap();
    guarded(near, |near| {
        let conn = Connection::server().with_keepalive(Keepalive::new().with_message_timeout(TICK));
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        assert!(matches!(
            ws.read(),
            Err(Error::Protocol(WsError::MessageTimeout))
        ));
    });
    let (near, _far) = unlimited();
    guarded(near, |near| {
        let conn = Connection::server().with_keepalive(Keepalive::new().with_close_timeout(TICK));
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        assert!(matches!(
            ws.finish(),
            Err(Error::Protocol(WsError::CloseTimeout))
        ));
    });
}

/// It is there once although a Ping goes out meanwhile, and whole again in the next call.
#[test]
fn test_blocking_read_timeout_is_kept_across_a_ping() {
    let (mut near, _far) = unlimited();
    near.set_read_timeout(Some(TICK * 3));
    guarded(near, |near| {
        let conn = Connection::server().with_keepalive(pings(TICK));
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        for _ in 0..2 {
            let begun = Instant::now();
            assert!(ws.read().unwrap_err().is_timeout());
            assert!(begun.elapsed() >= TICK * 3);
            assert_eq!(ws.connection().stats().bytes_out, 10, "one Ping");
        }
    });
}

/// It counts from the call that sets it.
#[test]
fn test_blocking_keepalive_can_be_changed() {
    let time = HandClock::new();
    let clock = Arc::clone(&time);
    let mut script = Script::default();
    for _ in 0..3 {
        script
            .reads
            .push_back(Err(io::ErrorKind::WouldBlock.into()));
    }
    let mut ws =
        WebSocket::from_upgraded_with_clock(script, &[], Connection::server(), move || {
            clock.time()
        });
    let second = Duration::from_secs(1);
    assert!(ws.read().unwrap_err().is_timeout());
    time.advance(second * 100);
    ws.set_keepalive(Keepalive::new().with_idle_timeout(second * 5));
    time.advance(second * 4);
    assert!(ws.read().unwrap_err().is_timeout());
    time.advance(second);
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::IdleTimeout))
    ));
}

/// The peer reads nothing, and the socket has no write timeout.
#[test]
fn test_blocking_write_timeout_ends_a_send() {
    let (near, _far) = unlimited();
    guarded(near, |near| {
        let conn = Connection::server().with_write_timeout(TICK * 2);
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let block = vec![7; 100_000];
        let (error, took) = loop {
            let begun = Instant::now();
            if let Err(error) = ws.send_binary(&block) {
                break (error, begun.elapsed());
            }
        };
        assert!(
            matches!(error, Error::Protocol(WsError::WriteTimeout)),
            "{error:?}"
        );
        assert!(took >= TICK * 2, "{took:?}");
        // It stays that, and is told to whoever reads as well.
        for result in [ws.send_text("x"), ws.flush(), ws.read().map(drop)] {
            assert!(matches!(
                result,
                Err(Error::Protocol(WsError::WriteTimeout))
            ));
        }
        assert!(matches!(ws.read(), Err(Error::Closed)));
    });
}

/// The Pong of a read finds no room, nor does anything else.
#[test]
fn test_blocking_write_timeout_covers_what_a_read_sends() {
    let (mut near, mut far) = unlimited();
    near.set_write_timeout(Some(Duration::ZERO));
    // The system can find more room a little later.
    for _ in 0..3 {
        while near.write(&[0; 1 << 16]).is_ok() {}
        while near.write(&[0]).is_ok() {}
        thread::sleep(TICK);
    }
    near.set_write_timeout(None);
    far.write_all(&client_frame(9, true, &[1; 100])).unwrap();
    guarded(near, |near| {
        let conn = Connection::server().with_write_timeout(TICK * 2);
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let error = loop {
            match ws.read() {
                Ok(message) => assert!(matches!(message, Message::Ping(_))),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(error, Error::Protocol(WsError::WriteTimeout)),
            "{error:?}"
        );
    });
}
