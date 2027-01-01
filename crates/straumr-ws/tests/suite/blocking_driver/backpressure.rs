use super::*;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use straumr_host::stream::{
    transport::{TransportWaits, Watch, Way, Woke, WrongClock},
    without_waiting,
};

type Event = Box<dyn FnOnce(&Wire)>;

/// What a socket without room does, step by step. Every wait takes the next event.
struct Wire {
    now: Arc<HandClock>,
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
    /// Whether a read may wait for input alone, which does not come.
    silent: Cell<bool>,
    /// What the next wait for both directions fails with.
    broken: Cell<Option<io::Error>>,
}

/// A transport that takes part in waiting both ways.
struct BothWays {
    wire: Rc<Wire>,
    waits: TransportWaits,
    read_timeout: straumr_base::time::Timeout,
}

struct Watching(Rc<Wire>);
impl Watch for Watching {
    fn now(&self) -> straumr_base::time::Reading {
        self.0.now.time()
    }
    fn pause(&self, length: Duration) -> Result<(), WrongClock> {
        self.0.now.advance(length);
        Ok(())
    }
    fn wait(&self, end: straumr_base::time::Deadline) -> io::Result<Woke> {
        if let Some(error) = self.0.broken.take() {
            return Err(error);
        }
        let event = self.0.waits.borrow_mut().pop_front();
        let woke = match &event {
            Some(_) => Woke::MaybeReady,
            None => Woke::NothingSeen,
        };
        match (event, end) {
            (Some(event), _) => event(&self.0),
            (None, straumr_base::time::Deadline::At(end)) => self.0.now.set(
                end.on(straumr_base::time::Clock::base(&*self.0.now))
                    .unwrap(),
            ),
            (None, straumr_base::time::Deadline::Never) => panic!("this waits for ever"),
        }
        Ok(woke)
    }
}

impl straumr_host::stream::BoundedIo for BothWays {
    fn bounded(&self) -> bool {
        false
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
            let own = straumr_base::time::Cutoff::after(self.wire.now.handle(), self.read_timeout);
            let until = self.waits.until(Way::Read, &own);
            if !self.waits.suspended() {
                assert!(self.wire.silent.get(), "this waits for input alone");
                let straumr_base::time::Deadline::At(end) = until.end() else {
                    panic!("this waits for ever");
                };
                let end = end.on(straumr_base::time::Clock::base(&*self.wire.now));
                self.wire.now.set(end.unwrap());
                return Err(self.waits.nothing_by(&until));
            }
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
fn stuck(read_timeout: straumr_base::time::Timeout) -> (WebSocket<BothWays>, Rc<Wire>) {
    let wire = Rc::new(Wire {
        now: HandClock::new(),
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
        silent: Cell::new(false),
        broken: Cell::new(None),
    });
    let stream = BothWays {
        wire: Rc::clone(&wire),
        waits: TransportWaits::default(),
        read_timeout,
    };
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    let error = ws.send_text("stuck!").unwrap_err();
    assert!(error.is_timeout());
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::FlushAccepted,
            cause: straumr_ws::InterruptionCause::Timeout
        })
    );
    assert!(matches!(error,Error::Io(e) if e.operation==straumr_ws::IoOperation::Write));
    assert_eq!(wire.late_writes.take(), 1);
    (ws, wire)
}

fn events(wire: &Wire, events: impl IntoIterator<Item = Event>) {
    wire.waits.borrow_mut().extend(events);
}

const FOREVER: straumr_base::time::Timeout = straumr_base::time::Timeout::Off;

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

/// The output was stuck and is out, and then the peer says nothing. The Close that tells it so is
/// written, though an earlier write of the same call found no room.
#[test]
fn test_blocking_an_idle_close_follows_output_that_was_stuck() {
    let (ws, wire) = stuck(FOREVER);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(5)))
        .server();
    let clock = wire.now.handle();
    let mut ws = WebSocket::from_upgraded_with_clock(
        ws.into_inner(),
        &[],
        conn,
        straumr_host::BlockingClock::new(clock).unwrap(),
    );
    wire.written.borrow_mut().clear();
    assert!(ws.send_text("again").unwrap_err().is_timeout());
    wire.silent.set(true);
    events(&wire, [Box::new(|wire: &Wire| wire.room.set(100)) as Event]);
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::IdleTimeout))
    ));
    let mut expected = server_frame(1, true, b"again");
    expected.extend(server_frame(8, true, &close_payload(1001, "")));
    assert_eq!(*wire.written.borrow(), expected);
}

/// A write that panics may have sent any part of it, and after a retry the peer would take the
/// rest for something else.
#[test]
fn test_blocking_a_panic_of_the_stream_ends_the_connection() {
    struct Brittle(Vec<u8>, bool);
    impl straumr_host::stream::BoundedIo for Brittle {
        fn bounded(&self) -> bool {
            true
        }
    }
    impl Read for Brittle {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            assert!(!self.1, "read");
            panic!("used after a panic")
        }
    }
    impl Write for Brittle {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert!(self.0.is_empty(), "used after a panic");
            self.0.push(bytes[0]);
            panic!("write")
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("used after a panic")
        }
    }
    for reading in [false, true] {
        let stream = Brittle(Vec::new(), reading);
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        let call = std::panic::AssertUnwindSafe(|| {
            if reading {
                ws.read().map(drop)
            } else {
                ws.send_text("x")
            }
        });
        let panic = std::panic::catch_unwind(call).unwrap_err();
        let expected = if reading { "read" } else { "write" };
        assert_eq!(panic.downcast_ref::<&str>(), Some(&expected));
        assert!(matches!(ws.flush(), Err(Error::Io(_))));
        assert!(matches!(ws.send_text("y"), Err(Error::Io(_))));
        assert!(matches!(ws.read(), Err(Error::Io(_))));
        assert!(matches!(ws.read(), Err(Error::Closed)));
        ws.shutdown_with(|_, _| panic!("used after a panic"))
            .unwrap();
        assert_eq!(ws.get_ref().0.len(), usize::from(!reading));
    }
}

/// Waits that end for nothing do not put the read timeout off, and no write waits
/// meanwhile.
#[test]
fn test_blocking_read_timeout_holds_while_output_is_stuck() {
    let second = Duration::from_secs(1);
    let (mut ws, wire) = stuck(straumr_base::time::Timeout::After(second * 3));
    let start = wire.now.time();
    let nothing = || Box::new(move |wire: &Wire| wire.now.advance(second)) as Event;
    events(&wire, [nothing(), nothing()]);
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!((wire.now.time() - start).unwrap(), second * 3);
    assert_eq!(wire.late_writes.get(), 1);
    // And again, for the whole time.
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!((wire.now.time() - start).unwrap(), second * 6);
}

/// That is no answer of a read, so it is neither silence nor a call to go on, whatever it says.
#[test]
fn test_blocking_a_wait_that_fails_ends_the_connection() {
    for error in [
        io::ErrorKind::TimedOut.into(),
        io::ErrorKind::WouldBlock.into(),
        straumr_host::stream::deferred(),
        straumr_host::stream::recalled(),
    ] {
        let (mut ws, wire) = stuck(FOREVER);
        wire.broken.set(Some(error));
        let error = ws.read().unwrap_err();
        assert!(!error.is_timeout() && error.interruption().is_none());
        assert!(matches!(error, Error::Io(_)), "{error:?}");
        assert!(!ws.connection().is_open());
    }
}

/// It comes when the time is up, behind the read that found nothing.
#[test]
fn test_blocking_last_look_comes_after_the_last_write() {
    for timeout in [Duration::ZERO, Duration::from_secs(1)] {
        let (ws, wire) = stuck(straumr_base::time::Timeout::After(timeout));
        let clock = HandClock::new();
        let time = Arc::clone(&clock);
        // An idle timeout that has passed for anybody who takes this for silence.
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(5)))
            .server();
        let mut ws = WebSocket::from_upgraded_with_clock(
            ws.into_inner(),
            &[],
            conn,
            straumr_host::BlockingClock::new(time.handle()).unwrap(),
        );
        assert!(ws.send_text("x").unwrap_err().is_timeout());
        clock.advance(Duration::from_secs(60));
        *wire.after_read.borrow_mut() = Some(Box::new(|wire| {
            wire.now.advance(Duration::from_secs(9));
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
    interrupted_read(false);
    interrupted_read(true);
}

fn interrupted_read(deferred: bool) {
    /// Recalls the first read and has the message for the second one. It has no room if `stuck`.
    struct Recalls {
        reads: VecDeque<Vec<u8>>,
        deferred: bool,
        told: bool,
        stuck: Option<TransportWaits>,
        bare: bool,
        clock: Arc<HandClock>,
    }
    impl straumr_host::stream::BoundedIo for Recalls {
        fn bounded(&self) -> bool {
            false
        }
    }
    impl Read for Recalls {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.told, true) {
                self.clock.advance(Duration::from_secs(60));
                return Err(if self.deferred {
                    straumr_host::stream::deferred()
                } else {
                    straumr_host::stream::recalled()
                });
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
            deferred,
            told: false,
            stuck: stuck.then(TransportWaits::default),
            bare,
            clock: Arc::clone(&clock),
        };
        let idle = Keepalive::new().with_idle_timeout(Duration::from_secs(5));
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(idle)
            .server();
        WebSocket::from_upgraded_with_clock(
            stream,
            &[],
            conn,
            straumr_host::BlockingClock::new(clock.handle()).unwrap(),
        )
    };
    let recalled = |error: Error, resume| {
        assert_eq!(error.is_timeout(), !deferred);
        let cause = if deferred {
            straumr_ws::InterruptionCause::Deferred
        } else {
            straumr_ws::InterruptionCause::Recalled
        };
        assert_eq!(
            error.interruption(),
            Some(straumr_ws::Interruption { resume, cause })
        );
        let Error::Io(e) = error else {
            panic!("missing I/O error")
        };
        let verdict = straumr_host::stream::after_read(&e);
        assert_eq!(
            matches!(verdict, straumr_host::stream::AfterRead::Recalled),
            !deferred
        );
        assert_eq!(
            matches!(verdict, straumr_host::stream::AfterRead::Deferred),
            deferred
        );
    };
    let here = client_frame(1, true, b"here");
    // A plain read, one in an exchange, and one where no exchange is possible.
    for (stuck, bare) in [(false, false), (true, false), (true, true)] {
        let mut ws = open(std::slice::from_ref(&here), stuck, bare);
        if stuck {
            assert!(ws.send_text("stuck").unwrap_err().is_timeout());
        }
        recalled(ws.read().unwrap_err(), straumr_ws::Resume::RetryRead);
        assert!(ws.connection().is_open());
        assert_eq!(ws.read().unwrap(), Message::text("here"));
    }
    // While the end of the stream is awaited, whose time does not start over.
    let mut ws = open(&[client_frame(8, true, b"")], false, false);
    ws.get_mut().told = true;
    assert!(matches!(ws.read(), Ok(Message::Close(None))));
    ws.get_mut().told = false;
    recalled(
        ws.shutdown_with(|_, _| Ok(())).unwrap_err(),
        straumr_ws::Resume::Teardown,
    );
    ws.shutdown_with(|_, _| panic!("it has ended")).unwrap();
}

#[test]
fn test_blocking_deferred_output_resumes_without_repeating_the_message() {
    #[derive(Default)]
    struct Once {
        sent: Vec<u8>,
        deferred: bool,
    }
    impl straumr_host::stream::BoundedIo for Once {
        fn bounded(&self) -> bool {
            false
        }
    }
    impl Read for Once {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("no input needed")
        }
    }
    impl Write for Once {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.deferred, true) {
                return Err(straumr_host::stream::deferred());
            }
            self.sent.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut ws = WebSocket::from_upgraded(Once::default(), &[], Connection::server());
    let error = ws.send_text("x").unwrap_err();
    assert!(!error.is_timeout());
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::FlushAccepted,
            cause: straumr_ws::InterruptionCause::Deferred
        })
    );
    ws.flush().unwrap();
    assert_eq!(ws.get_ref().sent, [0x81, 1, b'x']);
}

/// This WebSocket has sent nothing before, so it is the Pong of a read that finds no room, and
/// whose time runs out.
#[test]
fn test_blocking_write_timeout_begins_with_the_pong_of_a_read() {
    let second = Duration::from_secs(1);
    let (ws, wire) = stuck(FOREVER);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_write_timeout(second * 3)
        .server();
    let clock = wire.now.handle();
    let mut ws = WebSocket::from_upgraded_with_clock(
        ws.into_inner(),
        &[],
        conn,
        straumr_host::BlockingClock::new(clock).unwrap(),
    );
    let ping = client_frame(9, true, b"1");
    wire.input.borrow_mut().push_back(ping);
    let start = wire.now.time();
    assert!(matches!(ws.read(), Ok(Message::Ping(_))));
    let error = ws.read().unwrap_err();
    assert!(
        matches!(error, Error::Protocol(WsError::WriteTimeout)),
        "{error:?}"
    );
    assert!((wire.now.time() - start).unwrap() >= second * 3);
    let stats = ws.connection().stats();
    assert_eq!((stats.pings_in, stats.bytes_out), (1, 0));
}

/// A stream in between that makes no promises for its output gives a bare `WouldBlock`, and its
/// reads can be interrupted all the same.
#[test]
fn test_blocking_timers_run_behind_a_write_without_a_mark() {
    /// It takes only so much. How much a socket takes is known to nobody.
    struct Bare(TimedSocket, usize);
    impl straumr_host::stream::BoundedIo for Bare {
        fn bounded(&self) -> bool {
            false
        }
    }
    impl Read for Bare {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Bare {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.1 == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let sent = self.0.write(&bytes[..bytes.len().min(self.1)])?;
            self.1 -= sent;
            Ok(sent)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let short = Duration::from_millis(50);
    for idle in [true, false] {
        let (socket, _peer) = unlimited();
        let conn = if idle {
            straumr_ws::ConnectionOptions::new()
                .with_keepalive(Keepalive::new().with_idle_timeout(short * 4))
                .server()
        } else {
            straumr_ws::ConnectionOptions::new()
                .with_write_timeout(short * 4)
                .server()
        };
        let mut ws = WebSocket::from_upgraded(Bare(socket, 3), &[], conn);
        assert!(ws.send_text("stuck!").unwrap_err().is_timeout());
        let ended = ws.read();
        let expected = if idle {
            matches!(ended, Err(Error::Protocol(WsError::IdleTimeout)))
        } else {
            matches!(ended, Err(Error::Protocol(WsError::WriteTimeout)))
        };
        assert!(expected, "{ended:?}");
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
    assert!(ws.close(CloseCode::NORMAL).unwrap_err().is_timeout());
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
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(CLOSING))
        .with_close_search(0)
        .server();
    let mut ws = WebSocket::from_upgraded_with_clock(
        ws.into_inner(),
        &[],
        conn,
        straumr_host::BlockingClock::new(time.handle()).unwrap(),
    );
    assert!(ws.close(CloseCode::NORMAL).unwrap_err().is_timeout());
    let close = client_frame(8, true, &close_payload(1000, ""));
    wire.input.borrow_mut().push_back(close);
    *wire.in_write.borrow_mut() = Some(Box::new(move |_| clock.advance(CLOSING * 2)));
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(wire.input.borrow().len(), 1);
}

/// Interruptions return control without resetting the idle deadline.
#[test]
fn test_blocking_interrupted_exchange_keeps_the_time() {
    let (ws, wire) = stuck(FOREVER);
    let clock = HandClock::new();
    let time = Arc::clone(&clock);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(5)))
        .server();
    let mut ws = WebSocket::from_upgraded_with_clock(
        ws.into_inner(),
        &[],
        conn,
        straumr_host::BlockingClock::new(time.handle()).unwrap(),
    );
    assert!(ws.send_text("x").unwrap_err().is_timeout());
    let interrupts = Cell::new(0);
    *wire.interrupt.borrow_mut() = Some(Box::new(move || {
        interrupts.set(interrupts.get() + 1);
        assert!(interrupts.get() < 20, "the time stands still");
        clock.advance(Duration::from_secs(1));
    }));
    let error = ws.read().unwrap_err();
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::RetryRead,
            cause: straumr_ws::InterruptionCause::Deferred
        })
    );
    assert!(
        matches!(error, Error::Io(e) if matches!(straumr_host::stream::after_read(&e), straumr_host::stream::AfterRead::Deferred))
    );
    assert!(ws.connection().is_open());
    wire.interrupt.take();
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::IdleTimeout))
    ));
}
