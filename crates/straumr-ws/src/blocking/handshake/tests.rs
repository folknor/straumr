use super::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use straumr_base::time::Deadline;

#[test]
fn an_opening_deferral_never_looks_for_a_last_answer() {
    use crate::transport::IoOperation::{Flush, Read as Input, Write as Output};
    struct Stops {
        at: crate::transport::IoOperation,
        clock: Arc<straumr_test_support::HandClock>,
        calls: usize,
        interrupt: bool,
    }
    impl BoundedIo for &mut Stops {
        fn bounded(&self) -> bool {
            true
        }
    }
    impl Stops {
        fn stop(&mut self) -> io::Error {
            self.calls += 1;
            if self.interrupt {
                assert!(self.calls <= straumr_host::stream::Budget::LIMIT);
                return io::ErrorKind::Interrupted.into();
            }
            self.clock.advance(Duration::from_secs(1));
            straumr_host::stream::deferred()
        }
    }
    impl Read for Stops {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            assert_eq!(self.at, Input, "no search after a deferral");
            Err(self.stop())
        }
    }
    impl Write for Stops {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.at == Output {
                Err(self.stop())
            } else {
                Ok(bytes.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.at == Flush {
                Err(self.stop())
            } else {
                Ok(())
            }
        }
    }
    for at in [Input, Output, Flush] {
        for (expired, interrupt) in [(true, false), (false, false), (false, true)] {
            let clock = straumr_test_support::HandClock::new();
            let mut stream = Stops {
                at,
                clock: Arc::clone(&clock),
                calls: 0,
                interrupt,
            };
            let end = if expired {
                Deadline::after(clock.time(), Duration::from_secs(1))
            } else {
                Deadline::Never
            };
            let error = connect_by(
                &mut stream,
                root(),
                &sample_options(),
                &Cutoff::from_engine(clock.handle(), end),
                TransportTimeout::Keep,
            )
            .unwrap_err();
            assert_eq!(
                stream.calls,
                if interrupt {
                    straumr_host::stream::Budget::LIMIT
                } else {
                    1
                }
            );
            assert_eq!(error.is_timeout(), expired);
            let expected = if expired {
                crate::driver::InterruptionCause::Timeout
            } else {
                crate::driver::InterruptionCause::Deferred
            };
            assert_eq!(
                error.interruption(),
                Some(crate::Interruption {
                    resume: crate::driver::Resume::RestartOpening,
                    cause: expected
                })
            );
            assert!(matches!(error, Error::Io(e)
                if e.operation == at && matches!(after_write(&e), AfterWrite::Deferred) != expired));
        }
    }
}

/// It is said once, so neither the end of the time nor an earlier failure may hide it.
#[test]
fn an_opening_tells_of_a_recall_first() {
    struct Recalls {
        clock: Arc<straumr_test_support::HandClock>,
        lost: bool,
    }
    impl BoundedIo for Recalls {
        fn bounded(&self) -> bool {
            true
        }
    }
    impl Read for Recalls {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.clock.advance(Duration::from_secs(9));
            Err(straumr_host::stream::recalled())
        }
    }
    impl Write for Recalls {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.lost {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Punctual for Recalls {
        fn say_goodbye(&mut self, _: straumr_host::stream::Confirmation) -> io::Result<()> {
            panic!("nothing was refused")
        }
        fn shut_output(&self) -> io::Result<straumr_host::stream::WriteEnd> {
            panic!("nothing was refused")
        }
        fn discard(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("nothing was refused")
        }
    }
    for (accepts, lost) in [(true, false), (false, false), (false, true)] {
        for end in [Duration::from_secs(1), Duration::from_secs(60)] {
            let clock = straumr_test_support::HandClock::new();
            let deadline = Cutoff::from_engine(clock.handle(), Deadline::after(clock.time(), end));
            let stream = Recalls { clock, lost };
            let ignore = TransportTimeout::Ignore;
            let error = if accepts {
                accept_by(
                    stream,
                    ServerOpening::new(),
                    &AcceptPolicy::new(),
                    &deadline,
                    ignore,
                )
                .unwrap_err()
            } else {
                let destination = root();
                connect_by(stream, destination, &sample_options(), &deadline, ignore).unwrap_err()
            };
            assert_eq!(
                error.interruption(),
                Some(crate::Interruption {
                    resume: crate::driver::Resume::RestartOpening,
                    cause: crate::driver::InterruptionCause::Recalled
                }),
                "{accepts} {lost} {end:?}"
            );
        }
    }
}

#[test]
fn the_next_read_decides_whether_to_wait_after_a_failed_write() {
    struct Changing(bool);
    impl BoundedIo for Changing {
        fn bounded(&self) -> bool {
            self.0
        }
    }
    impl Read for Changing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(self.0, "an unbounded read could hang here");
            b"HTTP/1.1 503 Not now\r\n\r\n".as_slice().read(buf)
        }
    }
    impl Write for Changing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.0 = !self.0;
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("nothing written")
        }
    }
    let open = |before| connect_with(Changing(before), root(), &sample_options()).unwrap_err();
    assert!(matches!(open(false), Error::Refused(r) if r.status() == 503));
    assert!(matches!(open(true), Error::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
}

/// Fails to write, or to flush what it took, and then reads this.
impl BoundedIo for Broken<'_> {
    fn bounded(&self) -> bool {
        self.bounded
    }
}
struct Broken<'a> {
    bounded: bool,
    kind: io::ErrorKind,
    flush: bool,
    reply: &'a [u8],
    /// How long the first read takes, whatever time it was given.
    slow: Duration,
    clock: Arc<straumr_test_support::HandClock>,
}
impl Read for Broken<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let slow = std::mem::take(&mut self.slow);
        if !slow.is_zero() {
            // All of it comes in one read, or the next would see the end of the time.
            self.clock.advance(slow);
            return self.reply.read(buf);
        }
        self.reply.read(&mut buf[..7])
    }
}
impl Write for Broken<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.flush {
            Ok(buf.len())
        } else {
            Err(io::Error::new(self.kind, "write"))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(self.kind, "flush"))
    }
}

#[test]
fn a_failed_write_of_an_opening_is_no_reason_to_miss_the_answer() {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, Other, TimedOut, WouldBlock};
    const REFUSAL: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 503 Not now\r\n\r\n";
    const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    let handshake = sample_options();
    for kind in [BrokenPipe, ConnectionReset, Other, TimedOut, WouldBlock] {
        for (flush, bounded) in [(false, true), (true, true), (false, false)] {
            for reply in [REFUSAL, SWITCH, &REFUSAL[..40], b""] {
                let clock = straumr_test_support::HandClock::new();
                let stream = Broken {
                    bounded,
                    clock: std::sync::Arc::clone(&clock),
                    kind,
                    flush,
                    reply,
                    slow: Duration::ZERO,
                };
                let end = Deadline::Never;
                let opened = connect_by(
                    stream,
                    root(),
                    &handshake,
                    &Cutoff::from_engine(clock.handle(), end),
                    TransportTimeout::Keep,
                );
                let error = opened.map(drop).unwrap_err();
                // This one says that the time is over, and not that anything was lost.
                let looks = bounded && kind != WouldBlock;
                if looks && reply == REFUSAL {
                    assert!(matches!(error, Error::Refused(r) if r.status() == 503));
                } else {
                    assert_eq!(error.is_timeout(), kind == WouldBlock);
                    let Error::Io(error) = error else {
                        panic!("{error:?}")
                    };
                    assert_eq!(
                        error.operation,
                        if flush {
                            crate::transport::IoOperation::Flush
                        } else {
                            crate::transport::IoOperation::Write
                        }
                    );
                    let first = straumr_host::stream::ended_by(&error);
                    assert_eq!(first.is_some(), kind == TimedOut);
                    let first = first.unwrap_or(&error);
                    let told = if flush { "flush" } else { "write" };
                    assert_eq!((first.kind(), first.to_string().as_str()), (kind, told));
                }
            }
        }
    }
}

/// The read had begun in time. Whichever time it was that ran out meanwhile is told of.
#[test]
fn an_answer_that_comes_too_late_after_a_failed_write_is_none() {
    const REFUSAL: &[u8] = b"HTTP/1.1 503 Not now\r\n\r\n";
    const SHORT: Duration = Duration::from_millis(50);
    let handshake = sample_options();
    for (whole, slow) in [
        (SHORT.into(), SHORT * 2),
        (
            straumr_base::time::Timeout::Off,
            straumr_host::stream::LAST_ANSWER_TIME + SHORT,
        ),
    ] {
        let clock = straumr_test_support::HandClock::new();
        let stream = Broken {
            bounded: true,
            clock: std::sync::Arc::clone(&clock),
            kind: io::ErrorKind::BrokenPipe,
            flush: false,
            reply: REFUSAL,
            slow,
        };
        let end = Deadline::after(clock.time(), whole);
        let opened = connect_by(
            stream,
            root(),
            &handshake,
            &Cutoff::from_engine(clock.handle(), end),
            TransportTimeout::Keep,
        );
        let error = opened.map(drop).unwrap_err();
        if whole == SHORT.into() {
            assert!(error.is_timeout(), "{error:?}");
        } else {
            assert!(matches!(&error, Error::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
        }
    }
}

/// The time runs out behind the last read, where no later one notices.
#[test]
fn a_late_success_expires_but_a_transport_error_survives() {
    struct Reply {
        clock: Arc<straumr_test_support::HandClock>,
        fail: bool,
        written: usize,
    }
    impl BoundedIo for &mut Reply {
        fn bounded(&self) -> bool {
            true
        }
    }
    impl Write for Reply {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.written += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Read for Reply {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.clock.advance(Duration::from_secs(1));
            if self.fail {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".as_slice().read(bytes)
        }
    }
    for seconds in 0..=2 {
        for fail in [true, false] {
            let clock = straumr_test_support::HandClock::new();
            let end = Cutoff::after(clock.handle(), Duration::from_secs(seconds));
            let mut stream = Reply {
                clock,
                fail,
                written: 0,
            };
            let result = connect_until(&mut stream, root(), &sample_options(), &end).map(drop);
            assert_eq!(stream.written == 0, seconds == 0);
            if seconds > 0 && fail {
                assert!(
                    matches!(result, Err(Error::Io(e)) if e.kind()==io::ErrorKind::ConnectionReset)
                );
            } else if seconds < 2 {
                assert!(result.unwrap_err().is_timeout());
            } else {
                result.unwrap();
            }
        }
    }
}

#[test]
fn an_opening_that_ends_late_has_timed_out() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut socket = TimedSocket::new(stream).unwrap();
    let clock = straumr_test_support::HandClock::new();
    let step = Duration::from_millis(5);
    let deadline = Deadline::after(clock.time(), step);
    let end = Cutoff::from_engine(clock.handle(), deadline);
    clock.advance(step);
    assert!(end.expired());
    let error = connect_until(Untimed(&mut socket), root(), &sample_options(), &end).unwrap_err();
    assert!(error.is_timeout());
    socket.set_write_timeout(straumr_base::time::Timeout::After(step));
    socket.write_all(b"still open").unwrap();
    // Nothing comes, and the socket itself would wait for ever.
    // real-time: the real socket waits in the operating system.
    let soon = Instant::now() + Duration::from_millis(20);
    let error = accept_by(
        socket,
        ServerOpening::new(),
        &AcceptPolicy::new(),
        &Cutoff::from_engine(
            SystemClock::shared().clone(),
            Deadline::At(straumr_base::time::TimeBase::System.reading(soon)),
        ),
        TransportTimeout::Keep,
    );
    assert!(error.unwrap_err().is_timeout());
    // real-time: the system clock also bounds this accept.
    assert!(Instant::now() >= soon);
}
fn root() -> Destination<'static> {
    Destination::new("a", "/").unwrap()
}
fn sample_options() -> crate::opening::client::ClientOptions {
    ClientHandshake::template().with_entropy(straumr_base::entropy::entropy_source(|bytes| {
        if bytes.len() == 16 {
            bytes.copy_from_slice(b"the sample nonce");
        } else {
            bytes.fill(7);
        }
        Ok(())
    }))
}

#[test]
fn runtime_cutoffs_are_refused_before_either_opening() {
    use straumr_base::time::{Sleep, TimeBase, TimeSource, Timeout};
    struct Runtime(TimeSource<()>);
    // own clock: HandClock advances independently and permits reads.
    impl Clock for Runtime {
        fn base(&self) -> TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            panic!("no clock reading")
        }
        fn sleep_until(&self, _: Instant) -> Sleep {
            panic!("no wait")
        }
    }
    let deadline = Cutoff::after(Arc::new(Runtime(TimeSource::runtime(()))), Timeout::Off);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = listener.accept().unwrap().0;
    let refused =
        |e: Error| assert!(matches!(e, Error::Io(e) if e.kind() == io::ErrorKind::InvalidInput));
    refused(
        connect_until(
            TimedSocket::new(client).unwrap(),
            root(),
            &sample_options(),
            &deadline,
        )
        .unwrap_err(),
    );
    refused(
        accept_until(
            TimedSocket::new(server).unwrap(),
            ServerOpening::new(),
            &AcceptPolicy::new(),
            &deadline,
        )
        .unwrap_err(),
    );
}
