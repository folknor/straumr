use super::*;
use crate::driver::opening::{self, Phase, Progress};
use crate::opening::Destination;
use crate::opening::server::{Negotiated, ServerOpening};
use port::Blocking;
use straumr_base::time::Cutoff;
use straumr_host::stream::{TransportTimeout, WritePolicy};

fn run<S: BoundedIo, P: Phase>(
    phase: P,
    deadline: &Cutoff,
    transport: TransportTimeout,
    mut port: Blocking<'_, S, impl FnMut(&mut S, Goodbye) -> io::Result<()>>,
) -> P::Done {
    let clock = deadline.clock();
    assert!(
        straumr_host::BlockingClock::supports(clock.as_ref()),
        "a blocking WebSocket needs an independent clock"
    );
    let now = || straumr_base::time::now(clock.as_ref());
    let mut session = Session::opening(phase, deadline.end());
    loop {
        let bounded = port.stream.bounded();
        let at = now();
        let request = match session.next(bounded, at, |end| {
            end.passed(at).expect("one driver clock").then_some(at)
        }) {
            Ok(request) => request,
            Err(result) => return result,
        };
        let limit = Some(Bound {
            cutoff: Cutoff::from_engine(Arc::clone(clock), request.deadline()),
            write: WritePolicy::HardStop,
            transport: if bounded {
                transport
            } else {
                TransportTimeout::Keep
            },
        });
        if let Progress::Done(done) = session.attempt(&mut port, request, limit, now) {
            return done;
        }
    }
}

/// Accepts a WebSocket on `stream` with the default policy
/// ([`AcceptPolicy::new`]: same-origin): reads the request head, writes the
/// `101` or the refusal, and returns the connection.
///
/// All of it has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), and [`accept_until`] is for any
/// other time. A timeout of the stream that is shorter still ends it. If the time is over
/// nothing more is sent, but a `101` can have gone out, so the stream is of no use then.
///
/// After a refusal this ends the output and throws away what still comes, until the client
/// closes too. Otherwise the system could reset the connection, and the client might lose
/// the refusal. That takes a second and a mebibyte at most, both within the time for the
/// opening. A client that goes on sending past that can still see a reset.
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over;
/// [`Error::Request`] after attempting to write the refusal, also if the time ran out over
/// that.
///
/// # Examples
///
/// See the [module](crate::blocking).
pub fn accept<S: Punctual>(stream: S) -> Result<WebSocket<S>, Error> {
    accept_with(stream, &AcceptPolicy::new()).map(|(ws, _)| ws)
}

/// As [`accept`] with a policy; also returns the request, for routing on
/// its target.
///
/// # Errors
///
/// As [`accept`].
///
/// # Examples
///
/// ```
/// use std::net::TcpListener;
/// use straumr_ws::{AcceptPolicy, OriginPolicy, blocking::{self, TimedSocket}};
/// # use straumr_ws::ClientHandshake;
///
/// let policy = AcceptPolicy::new().with_origins(OriginPolicy::allow(&["https://app.example"])?);
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?;
/// # let client = std::thread::spawn(move || {
/// #     let hs = ClientHandshake::template().with_origin("https://app.example").unwrap();
/// #     let stream = TimedSocket::new(std::net::TcpStream::connect(addr).unwrap()).unwrap();
/// #     blocking::connect_with(stream, straumr_ws::Destination::new(&addr.to_string(), "/chat").unwrap(), &hs).unwrap();
/// # });
/// let (stream, _) = listener.accept()?;
/// let (ws, request) = blocking::accept_with(TimedSocket::new(stream)?, &policy)?;
/// assert_eq!(request.target(), "/chat");
/// # drop(ws);
/// # client.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_with<S: Punctual>(
    stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    accept_by(
        stream,
        ServerOpening::new(),
        policy,
        &by_default(),
        TransportTimeout::Keep,
    )
}

fn by_default() -> Cutoff {
    Cutoff::after(
        Arc::clone(SystemClock::shared()),
        crate::driver::opening::OPENING_TIMEOUT,
    )
}

/// As [`accept_with`], overriding the stream timeouts for the opening.
/// The connection inherits the cutoff clock. Use an independent clock
/// that advances with the transport. The same clock preserves the exact deadline.
///
/// `opening` reads the request. So it has the number of the connection, and the most bytes that the
/// request may have: [`ServerOpening::new`] has those of [`accept`]. It can have read the
/// beginning already.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from
/// [`accept_with`].
///
/// # Panics
///
/// If the cutoff clock depends on an executor to advance.
///
/// # Examples
///
/// ```
/// use std::{net::{TcpListener, TcpStream}, time::Duration};
/// use straumr_ws::{AcceptPolicy, Cutoff, ServerOpening, blocking::{self, TimedSocket}};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let _silent = TcpStream::connect(listener.local_addr()?)?;
/// let socket = TimedSocket::new(listener.accept()?.0)?;
/// let deadline = Cutoff::after(std::sync::Arc::clone(straumr_host::SystemClock::shared()), Duration::from_millis(10));
/// let accepted = blocking::accept_until(socket, ServerOpening::new(), &AcceptPolicy::new(), &deadline);
/// assert!(accepted.unwrap_err().is_timeout());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn accept_until<S: Punctual>(
    stream: S,
    opening: ServerOpening,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    accept_by(stream, opening, policy, deadline, TransportTimeout::Ignore)
}

fn accept_by<S: Punctual>(
    mut stream: S,
    opening: ServerOpening,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
    transport: TransportTimeout,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    let phase = opening::Server::new(opening, policy);
    let phase_id = phase.id;
    let (driver, request) = run(
        phase,
        deadline,
        transport,
        Blocking {
            stream: &mut stream,
            calls: &mut Operations::default(),
            discard: S::discard,
            end: |stream: &mut S, goodbye: Goodbye| {
                let result = stream.say_goodbye(goodbye.confirmation());
                if let Err(e) = result {
                    match after_write(&e) {
                        AfterWrite::Interrupted => return Err(e),
                        // The refusal is out, and nobody comes back to end this.
                        AfterWrite::NoRoom | AfterWrite::Deferred | AfterWrite::Final => {}
                    }
                    crate::reports::Report::Cleanup(crate::model::WsCleanup::Goodbye(e.kind()))
                        .send(phase_id);
                }
                stream
                    .shut_output()
                    .and_then(straumr_host::stream::WriteEnd::reported)
            },
        },
    )?;
    Ok((
        WebSocket::opened(stream, driver, Arc::clone(deadline.clock())),
        request,
    ))
}

/// Opens a WebSocket over `stream` as a client: writes the request for what
/// [`WsUrl::over`](crate::WsUrl::over) makes of a URL with a fresh nonce, verifies the `101`, and returns
/// the connection. It has the time that [`accept`] has, on the same terms, and
/// [`connect_until`] is for any other.
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over,
/// [`Error::Refused`], [`Error::Response`], [`Error::Config`] or
/// [`Error::Setup`] if the random source fails. After a transport write failure a bounded stream
/// can wait up to a second for a refusal. An untimed stream returns the failure at once. A deferral or an
/// impossible byte count ends the opening immediately.
///
/// # Examples
///
/// ```
/// use std::net::TcpStream;
/// use straumr_ws::{Destination, Error, Message, blocking::{self, TimedSocket}};
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     let mut ws = blocking::accept(TimedSocket::new(listener.accept().unwrap().0).unwrap()).unwrap();
/// #     while let Ok(message) = ws.read() {
/// #         if message.is_data() {
/// #             ws.send(&message).unwrap();
/// #         }
/// #     }
/// # });
/// let stream = TimedSocket::new(TcpStream::connect(&addr)?)?;
/// let mut ws = blocking::connect(stream, Destination::new(&addr, "/")?)?;
/// ws.send_text("hello")?;
/// assert_eq!(ws.read()?, Message::Text("hello".into()));
/// ws.close(straumr_ws::CloseCode::NORMAL)?;
/// # assert!(matches!(ws.read()?, Message::Close(_)));
/// # assert!(matches!(ws.read(), Err(Error::Closed)));
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect<S: BoundedIo>(stream: S, to: Destination<'_>) -> Result<WebSocket<S>, Error> {
    let handshake = ClientHandshake::template();
    connect_with(stream, to, &handshake).map(|(ws, _)| ws)
}

/// As [`connect`] with reusable [`crate::ClientOptions`] (subprotocols,
/// `Origin`, extra headers, limits, keepalive); also returns the selected
/// subprotocol. Each connection draws a fresh nonce from the configured source.
///
/// # Errors
///
/// As [`connect`].
///
/// # Examples
///
/// ```
/// use std::net::TcpStream;
/// use straumr_ws::{ClientHandshake, Destination, blocking::{self, TimedSocket}};
/// # use straumr_ws::AcceptPolicy;
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     let policy = AcceptPolicy::new().with_protocols(&["rpc.v2"]).unwrap();
/// #     blocking::accept_with(TimedSocket::new(listener.accept().unwrap().0).unwrap(), &policy).unwrap();
/// # });
/// let hs = ClientHandshake::template().with_protocols(&["rpc.v2"])?.with_header("authorization", b"Bearer t")?;
/// let stream = TimedSocket::new(TcpStream::connect(&addr)?)?;
/// let (ws, protocol) = blocking::connect_with(stream, Destination::new(&addr, "/rpc")?, &hs)?;
/// assert_eq!(protocol.as_deref(), Some("rpc.v2"));
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect_with<S: BoundedIo>(
    stream: S,
    to: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
) -> Result<
    (
        WebSocket<S>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    Error,
> {
    connect_by(stream, to, handshake, &by_default(), TransportTimeout::Keep)
}

/// As [`connect_with`], with one absolute deadline for all of it, on the terms of
/// [`accept_until`].
///
/// # Errors
///
/// Returns an I/O timeout on expiry, or an error from [`connect_with`].
///
/// # Panics
///
/// If the cutoff clock depends on an executor to advance.
///
/// # Examples
///
/// See [`accept_until`].
pub fn connect_until<S: BoundedIo>(
    stream: S,
    to: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
    deadline: &Cutoff,
) -> Result<
    (
        WebSocket<S>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    Error,
> {
    connect_by(stream, to, handshake, deadline, TransportTimeout::Ignore)
}

fn connect_by<S: BoundedIo>(
    mut stream: S,
    destination: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
    deadline: &Cutoff,
    transport: TransportTimeout,
) -> Result<
    (
        WebSocket<S>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    Error,
> {
    let client = opening::client(destination, handshake)?;
    let (driver, protocol) = run(
        opening::Client::new(client),
        deadline,
        transport,
        Blocking {
            stream: &mut stream,
            calls: &mut Operations::default(),
            end: pump::no_end::<S>,
            discard: S::read,
        },
    )?;
    Ok((
        WebSocket::opened(stream, driver, Arc::clone(deadline.clock())),
        protocol,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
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
                let deadline =
                    Cutoff::from_engine(clock.handle(), Deadline::after(clock.time(), end));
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
                    connect_by(stream, destination, &sample_options(), &deadline, ignore)
                        .unwrap_err()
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

    #[test]
    fn guide_opening_cap_respects_the_remaining_budget() {
        opening::check_cap();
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
        let error =
            connect_until(Untimed(&mut socket), root(), &sample_options(), &end).unwrap_err();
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
                Arc::clone(SystemClock::shared()),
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
}
