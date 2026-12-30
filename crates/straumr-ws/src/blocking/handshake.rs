use super::*;
use crate::Negotiated;
use crate::driver::opening::{self, OpeningIo, RefusingIo};
use std::task::Context;
use straumr_time::{Cutoff, Way, over};

/// A punctual opening may additionally override the stream's own timeouts.
/// The same probe follows the stream after the HTTP switch.
enum Mode<S> {
    BestEffort,
    #[cfg(test)]
    Scripted(Arc<dyn Clock>, bool),
    Punctual(fn(&S) -> bool),
    Override(fn(&S) -> bool),
}

impl<S> Mode<S> {
    fn clock(&self) -> &Arc<dyn Clock> {
        #[cfg(test)]
        if let Self::Scripted(clock, _) = self {
            return clock;
        }
        SystemClock::shared()
    }

    fn probe(&self) -> Option<fn(&S) -> bool> {
        match self {
            Self::BestEffort => None,
            #[cfg(test)]
            Self::Scripted(_, bounded) => bounded.then_some(|_| true),
            Self::Punctual(probe) | Self::Override(probe) => Some(*probe),
        }
    }

    fn upgraded(self, stream: S, connection: Connection) -> WebSocket<S>
    where
        S: Read + Write,
    {
        let mut socket = WebSocket::from_upgraded(stream, &[], connection);
        socket.bounded = self.probe();
        socket
    }
}

/// A stream that has until `end` for everything together.
///
/// That is on the clock of the system, and nobody can give another. A [`TimedSocket`] waits in the
/// system: a [`Clock`](crate::Clock) that somebody moves could tell the time, and its
/// sleeps could not end the wait. So the functions that take a time take a [`Deadline`], where those of
/// the Tokio driver take a [`Cutoff`](crate::Cutoff).
struct By<'a, S> {
    stream: &'a mut S,
    end: Deadline,
    /// That of the whole opening, where `end` was capped.
    whole: Deadline,
    mode: &'a Mode<S>,
    interruptions: straumr_time::Budget,
    read: Operation,
    write: Operation,
}

impl<'a, S> By<'a, S> {
    fn new(stream: &'a mut S, end: Deadline, mode: &'a Mode<S>) -> Self {
        Self {
            stream,
            end,
            whole: end,
            mode,
            interruptions: straumr_time::Budget::default(),
            read: Operation::default(),
            write: Operation::default(),
        }
    }

    /// Looks at the time before every call of the stream, also one that is made again.
    fn call<T>(
        &mut self,
        way: Way,
        mut call: impl FnMut(&mut S) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        loop {
            before(self.end, self.mode.clock().as_ref())?;
            let bound = Bound {
                cutoff: straumr_time::Cutoff::from_engine(Arc::clone(self.mode.clock()), self.end),
                write: straumr_time::WritePolicy::HardStop,
                transport: if matches!(self.mode, Mode::Override(_)) {
                    straumr_time::TransportTimeout::Ignore
                } else {
                    straumr_time::TransportTimeout::Keep
                },
            };
            let operation = match way {
                Way::Read => &mut self.read,
                Way::Write => &mut self.write,
            };
            let result = operation.within_io(Some(bound), || call(self.stream));
            match self.interruptions.observe(result) {
                Err(error) if straumr_time::is_deferred(&error) => {
                    // The last look can itself exhaust a turn after expiry.
                    before(self.end, self.mode.clock().as_ref())?;
                    return Poll::Ready(Err(error));
                }
                Err(error)
                    if operation.cut(&error) == Some(straumr_time::Cut::BoundElapsed)
                        && operation.resume_paced(&error) => {}
                // A write is made again only after `WouldBlock`. This is the end of the stream, and
                // not that of any time here.
                Err(error) if way == Way::Write && error.kind() == io::ErrorKind::TimedOut => {
                    return Poll::Ready(Err(over(error)));
                }
                result => return Poll::Ready(result),
            }
        }
    }
}

impl<S: Read + Write> OpeningIo for By<'_, S> {
    fn poll_read(&mut self, _: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call(Way::Read, |stream| stream.read(chunk))
    }

    fn poll_write(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.call(Way::Write, |stream| stream.write(bytes))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call(Way::Write, S::flush)
    }

    fn cap(&mut self, time: straumr_time::Timeout) -> Option<Cutoff> {
        self.end = self.whole.min(Deadline::after(
            straumr_time::now(self.mode.clock().as_ref()),
            time,
        ));
        None
    }

    fn expired(&self) -> bool {
        before(self.end, self.mode.clock().as_ref()).is_err()
    }

    fn bounded(&self) -> bool {
        self.mode.probe().is_some_and(|probe| probe(self.stream))
    }

    fn in_time(&self) -> io::Result<()> {
        before(self.whole, self.mode.clock().as_ref())
    }
}

fn before(end: Deadline, clock: &dyn Clock) -> io::Result<()> {
    if end.passed(straumr_time::now(clock)) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

impl<S: Punctual> RefusingIo for By<'_, S> {
    fn goodbye(&mut self) -> io::Result<()> {
        match self.call(Way::Write, |stream| stream.say_goodbye(false)) {
            Poll::Ready(done) => done,
            Poll::Pending => unreachable!("blocking call"),
        }
    }
    fn poll_end_output(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The peer has the refusal without it, so its failure or a timeout is no reason to
        // leave out the end of the socket, which waits for nobody.
        Poll::Ready(self.interruptions.observe(self.stream.shut_output()))
    }

    fn poll_discard(&mut self, _: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call(Way::Read, |stream| stream.discard(chunk))
    }
}

// The operations of `By` always complete on the first poll, and it has no
// cutoff to yield to. No executor or runtime is needed for this
// instantiation of the driver.
fn complete<T>(work: impl Future<Output = T>) -> T {
    use std::{pin::pin, task::Waker};
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("blocking I/O never yields"),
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
/// #     blocking::connect_with(stream, &addr.to_string(), "/chat", &hs).unwrap();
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
    accept_by(stream, policy, by_default(), Mode::Punctual(S::bounded))
}

fn by_default() -> Deadline {
    // real-time: see `By`.
    Deadline::after(
        straumr_time::now(SystemClock::shared().as_ref()),
        crate::OPENING_TIMEOUT,
    )
}

/// As [`accept_with`], with one absolute deadline for all of it, on the clock of
/// `Instant::now`. [`Deadline::after`] makes one of a timeout, also of [`straumr_time::Timeout::Off`], which is
/// no limit at all. Over the stream of `dial`, which waits by the clock of its
/// `Dialer`, that clock has to go on together with the system's. The timeouts of the
/// stream play no part and are as they were afterwards. Once this has seen that `deadline`
/// has passed it sends nothing more. What it was sending then can still arrive, also if
/// the opening fails for that. If it fails, the stream is dropped, and clones of its socket
/// stay open and non-blocking: see [`TimedSocket`]. After a refusal the output is shut down for them
/// as well.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from
/// [`accept_with`].
///
/// # Examples
///
/// ```
/// use std::{net::{TcpListener, TcpStream}, time::{Duration, Instant}};
/// use straumr_ws::{AcceptPolicy, Deadline, blocking::{self, TimedSocket}};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let _silent = TcpStream::connect(listener.local_addr()?)?;
/// let socket = TimedSocket::new(listener.accept()?.0)?;
/// let deadline = Deadline::after(straumr_time::Reading::system(), Duration::from_millis(10));
/// let accepted = blocking::accept_until(socket, &AcceptPolicy::new(), deadline);
/// assert!(accepted.unwrap_err().is_timeout());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn accept_until<S: Punctual>(
    stream: S,
    policy: &AcceptPolicy,
    deadline: Deadline,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    accept_by(stream, policy, deadline, Mode::Override(S::bounded))
}

fn accept_by<S: Punctual>(
    mut stream: S,
    policy: &AcceptPolicy,
    end: Deadline,
    mode: Mode<S>,
) -> Result<(WebSocket<S>, Negotiated), Error> {
    let mut opening = By::new(&mut stream, end, &mode);
    let connection = crate::conn::fresh_id();
    let opened = complete(opening::accept(&mut opening, policy, connection));
    let accepted = complete(opening::complete_accept(&mut opening, connection, opened))?;
    // The time can run out behind the last write.
    opening
        .in_time()
        .map_err(|e| Error::opening(crate::IoOperation::Opening, e))?;
    let ws = mode.upgraded(stream, accepted.connection);
    Ok((ws, accepted.handshake))
}

fn by<S, T>(
    stream: &mut S,
    end: Deadline,
    mode: &Mode<S>,
    handshake: impl FnOnce(&mut By<'_, S>) -> Result<T, Error>,
) -> Result<T, Error>
where
    S: Read + Write,
{
    let mut opening = By::new(stream, end, mode);
    let value = handshake(&mut opening)?;
    // The time can run out behind the last read or write.
    opening
        .in_time()
        .map_err(|e| Error::opening(crate::IoOperation::Opening, e))?;
    Ok(value)
}

/// Opens a WebSocket over `stream` as a client: writes the request for
/// `path` on `host` with a fresh nonce, verifies the `101`, and returns
/// the connection. It has the time that [`accept`] has, on the same terms, and
/// [`connect_until`] is for any other.
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over,
/// [`Error::Refused`], [`Error::Response`], [`Error::Config`] or
/// [`Error::Setup`] if the random source fails. After a transport write failure the server
/// has up to a second to say why, and its refusal is the error then. A deferral or an
/// impossible byte count ends the opening immediately.
///
/// # Examples
///
/// ```
/// use std::net::TcpStream;
/// use straumr_ws::{Error, Message, blocking::{self, TimedSocket}};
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
/// let mut ws = blocking::connect(stream, &addr, "/")?;
/// ws.send_text("hello")?;
/// assert_eq!(ws.read()?, Message::Text("hello".into()));
/// ws.close(straumr_ws::CloseCode::NORMAL, "")?;
/// # assert!(matches!(ws.read()?, Message::Close(_)));
/// # assert!(matches!(ws.read(), Err(Error::Closed)));
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect<S: Punctual>(stream: S, host: &str, path: &str) -> Result<WebSocket<S>, Error> {
    let handshake = ClientHandshake::template();
    connect_with(stream, host, path, &handshake).map(|(ws, _)| ws)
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
/// use straumr_ws::{ClientHandshake, blocking::{self, TimedSocket}};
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
/// let (ws, protocol) = blocking::connect_with(stream, &addr, "/rpc", &hs)?;
/// assert_eq!(protocol.as_deref(), Some("rpc.v2"));
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect_with<S: Punctual>(
    stream: S,
    host: &str,
    path: &str,
    handshake: &crate::ClientOptions,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error> {
    connect_by(
        stream,
        crate::Destination::new(host, path)?,
        handshake,
        by_default(),
        Mode::Punctual(S::bounded),
    )
}

/// As [`connect_with`], with one absolute deadline for all of it, on the terms of
/// [`accept_until`].
///
/// # Errors
///
/// Returns an I/O timeout on expiry, or an error from [`connect_with`].
///
/// # Examples
///
/// See [`accept_until`].
pub fn connect_until<S: Punctual>(
    stream: S,
    host: &str,
    path: &str,
    handshake: &crate::ClientOptions,
    deadline: Deadline,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error> {
    connect_by(
        stream,
        crate::Destination::new(host, path)?,
        handshake,
        deadline,
        Mode::Override(S::bounded),
    )
}

/// As [`connect_with`] over any stream, also one that is not [`Punctual`]: one that keeps a
/// deadline by itself, a tunnel, or any TLS over those.
///
/// **Only the stream can end a wait.** One that asks `straumr_time::TransportWaits` how long it may wait
/// also has until `deadline`. Over any other, such as a bare `TcpStream`, that is looked at between
/// the calls, and a server that says nothing keeps this thread for as long as the stream does. The
/// timeouts of the stream hold as well, so give it some. The clock is that of `Instant::now`, and
/// [`Deadline::Never`] leaves it all to the stream.
///
/// # Errors
///
/// As [`connect_with`]. But if the request cannot be written that is the error at once, since to
/// look for an answer could take for ever.
///
/// # Examples
///
/// ```
/// use std::{net::TcpStream, time::{Duration, Instant}};
/// use straumr_ws::{ClientHandshake, Deadline, blocking};
/// # use straumr_ws::blocking::TimedSocket;
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     blocking::accept(TimedSocket::new(listener.accept().unwrap().0).unwrap()).unwrap();
/// # });
/// let stream = TcpStream::connect(&addr)?;
/// stream.set_read_timeout(Some(Duration::from_secs(5)))?;
/// stream.set_write_timeout(Some(Duration::from_secs(5)))?;
/// let deadline = Deadline::after(straumr_time::Reading::system(), Duration::from_secs(10));
/// let hs = ClientHandshake::template();
/// let (ws, _) = blocking::connect_over(stream, &addr, "/", &hs, deadline)?;
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect_over<S: Read + Write>(
    stream: S,
    host: &str,
    path: &str,
    handshake: &crate::ClientOptions,
    deadline: Deadline,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error> {
    connect_by(
        stream,
        crate::Destination::new(host, path)?,
        handshake,
        deadline,
        Mode::BestEffort,
    )
}

fn connect_by<S: Read + Write>(
    mut stream: S,
    destination: crate::Destination<'_>,
    handshake: &crate::ClientOptions,
    end: Deadline,
    mode: Mode<S>,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error> {
    let (connection, protocol) = by(&mut stream, end, &mode, |opening| {
        complete(opening::connect(opening, destination, handshake))
    })?;
    let ws = mode.upgraded(stream, connection);
    Ok((ws, protocol))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::is_timeout;
    use std::time::Instant;

    #[test]
    fn an_opening_deferral_never_looks_for_a_last_answer() {
        use crate::IoOperation::{Flush, Read as Input, Write as Output};
        struct Stops {
            at: crate::IoOperation,
            clock: Arc<straumr_test_support::HandClock>,
            calls: usize,
            interrupt: bool,
        }
        impl Stops {
            fn stop(&mut self) -> io::Error {
                self.calls += 1;
                if self.interrupt {
                    assert!(self.calls <= straumr_time::Budget::LIMIT);
                    return io::ErrorKind::Interrupted.into();
                }
                self.clock.advance(Duration::from_secs(1));
                straumr_time::deferred()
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
                    crate::Destination::new("a", "/").unwrap(),
                    &sample_options(),
                    end,
                    Mode::Scripted(clock.handle(), true),
                )
                .unwrap_err();
                assert_eq!(
                    stream.calls,
                    if interrupt {
                        straumr_time::Budget::LIMIT
                    } else {
                        1
                    }
                );
                assert_eq!(error.is_timeout(), expired);
                let expected = if expired {
                    crate::InterruptionCause::Timeout
                } else {
                    crate::InterruptionCause::Deferred
                };
                assert_eq!(
                    error.interruption(),
                    Some(crate::Interruption {
                        resume: crate::Resume::RestartOpening,
                        cause: expected
                    })
                );
                assert!(matches!(error, Error::Io(e)
                    if e.operation == at && straumr_time::is_deferred(&e) != expired));
            }
        }
    }

    /// Fails to write, or to flush what it took, and then reads this.
    struct Broken<'a> {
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
                        clock: std::sync::Arc::clone(&clock),
                        kind,
                        flush,
                        reply,
                        slow: Duration::ZERO,
                    };
                    let end = Deadline::Never;
                    let opened = connect_by(
                        stream,
                        crate::Destination::new("a", "/").unwrap(),
                        &handshake,
                        end,
                        Mode::Scripted(clock.handle(), bounded),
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
                                crate::IoOperation::Flush
                            } else {
                                crate::IoOperation::Write
                            }
                        );
                        let first = straumr_time::ended_by(&error);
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
        let clock = straumr_test_support::HandClock::new();
        let mut stream = std::io::Cursor::new(Vec::<u8>::new());
        let mode = Mode::Scripted(clock.handle(), true);
        let end = Deadline::after(clock.time(), Duration::from_secs(5));
        clock.advance(Duration::from_secs(2));
        for limit in [1, 8] {
            let mut opening = By::new(&mut stream, end, &mode);
            assert!(
                opening
                    .cap(straumr_time::Timeout::After(Duration::from_secs(limit)))
                    .is_none()
            );
            assert_eq!(
                opening.end.left(clock.time()),
                straumr_time::Remaining::For(Duration::from_secs(limit.min(3)))
            );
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
                straumr_time::Timeout::Off,
                straumr_time::LAST_ANSWER_TIME + SHORT,
            ),
        ] {
            let clock = straumr_test_support::HandClock::new();
            let stream = Broken {
                clock: std::sync::Arc::clone(&clock),
                kind: io::ErrorKind::BrokenPipe,
                flush: false,
                reply: REFUSAL,
                slow,
            };
            let end = Deadline::after(clock.time(), whole);
            let opened = connect_by(
                stream,
                crate::Destination::new("a", "/").unwrap(),
                &handshake,
                end,
                Mode::Scripted(clock.handle(), true),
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
    fn an_opening_that_ends_late_has_timed_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = TimedSocket::new(stream).unwrap();
        let clock = straumr_test_support::HandClock::new();
        let step = Duration::from_millis(5);
        let deadline = Deadline::after(clock.time(), step);
        let late = |opening: &mut By<'_, TimedSocket>| {
            clock.advance(step);
            assert!(opening.in_time().is_err());
        };
        let error = by(
            &mut socket,
            deadline,
            &Mode::Scripted(clock.handle(), true),
            |opening| {
                late(opening);
                // Whatever room there is, the peer hears nothing of it any more.
                let written = opening.call(Way::Write, |stream| stream.write(b"late"));
                assert!(matches!(written, Poll::Ready(Err(e)) if is_timeout(&e)));
                Ok(())
            },
        );
        assert!(error.unwrap_err().is_timeout());
        // A failure of its own is not replaced.
        let error = by::<_, ()>(
            &mut socket,
            deadline,
            &Mode::Scripted(clock.handle(), true),
            |opening| {
                late(opening);
                Err(Error::Closed)
            },
        );
        assert!(matches!(error, Err(Error::Closed)));
        let hour = Deadline::after(clock.time(), Duration::from_secs(3600));
        assert_eq!(
            by(
                &mut socket,
                hour,
                &Mode::Scripted(clock.handle(), true),
                |_| Ok(1)
            )
            .unwrap(),
            1
        );
        // Nothing comes, and the socket itself would wait for ever.
        // real-time: the real socket waits in the operating system.
        let soon = Instant::now() + Duration::from_millis(20);
        let error = accept_by(
            socket,
            &AcceptPolicy::new(),
            Deadline::At(straumr_time::TimeBase::System.reading(soon)),
            Mode::Punctual(BoundedIo::bounded),
        );
        assert!(error.unwrap_err().is_timeout());
        // real-time: the system clock also bounds this accept.
        assert!(Instant::now() >= soon);
    }
    fn sample_options() -> crate::ClientOptions {
        ClientHandshake::template().with_entropy(straumr_crypto::rng::entropy_source(|bytes| {
            if bytes.len() == 16 {
                bytes.copy_from_slice(b"the sample nonce");
            } else {
                bytes.fill(7);
            }
            Ok(())
        }))
    }
}
