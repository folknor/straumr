use super::*;
use crate::ServerHandshake;
use crate::opening::{self, OpeningIo, RefusingIo, Unopened};
use std::task::Context;
use straumr_time::Way;

/// A stream that has until `end` for everything together.
///
/// That is on the clock of the system, and nobody can give another. A [`TimedSocket`] waits in the
/// system: a [`Clock`](crate::Clock) that somebody moves could tell the time, and its
/// sleeps could not end the wait. So the functions that take a time take a [`Deadline`], where those of
/// the Tokio driver take a [`Cutoff`](crate::Cutoff).
struct By<'a, S> {
    stream: &'a mut S,
    end: Deadline,
    /// Its own timeouts are left out.
    alone: bool,
    read: Operation,
    write: Operation,
}

impl<'a, S> By<'a, S> {
    fn new(stream: &'a mut S, end: Deadline, alone: bool) -> Self {
        Self {
            stream,
            end,
            alone,
            read: Operation::default(),
            write: Operation::default(),
        }
    }

    fn in_time(&self) -> io::Result<()> {
        // real-time: see the type.
        if self.end.passed(Instant::now()) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    /// Looks at the time before every call of the stream, also one that is made again.
    fn call<T>(
        &mut self,
        way: Way,
        mut call: impl FnMut(&mut S) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        loop {
            self.in_time()?;
            let bound = Bound {
                end: self.end,
                clock: Arc::clone(SystemClock::shared()),
                last_look: false,
                alone: self.alone,
            };
            let operation = match way {
                Way::Read => &mut self.read,
                Way::Write => &mut self.write,
            };
            match operation.within(Some(bound), || call(self.stream)) {
                Err(error) if operation.cut(&error) => {}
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
}

impl<S: Punctual> RefusingIo for By<'_, S> {
    fn poll_end_output(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The peer has the refusal without it, so its failure or a timeout is no reason to
        // leave out the end of the socket, which waits for nobody.
        let _said = self.call(Way::Write, S::say_goodbye);
        Poll::Ready(self.stream.shut_output())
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
/// #     let hs = ClientHandshake::try_new().unwrap().with_origin("https://app.example").unwrap();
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
) -> Result<(WebSocket<S>, ServerHandshake), Error> {
    accept_by(stream, policy, by_default(), false)
}

fn by_default() -> Deadline {
    // real-time: see `By`.
    Deadline::after(Instant::now(), crate::OPENING_TIMEOUT)
}

/// As [`accept_with`], with one absolute deadline for all of it, on the clock of
/// `Instant::now`. [`Deadline::after`] makes one of a timeout, also of [`Duration::MAX`], which is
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
/// let deadline = Deadline::after(Instant::now(), Duration::from_millis(10));
/// let accepted = blocking::accept_until(socket, &AcceptPolicy::new(), deadline);
/// assert!(accepted.unwrap_err().is_timeout());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn accept_until<S: Punctual>(
    stream: S,
    policy: &AcceptPolicy,
    deadline: Deadline,
) -> Result<(WebSocket<S>, ServerHandshake), Error> {
    accept_by(stream, policy, deadline, true)
}

fn accept_by<S: Punctual>(
    mut stream: S,
    policy: &AcceptPolicy,
    end: Deadline,
    alone: bool,
) -> Result<(WebSocket<S>, ServerHandshake), Error> {
    let mut opening = By::new(&mut stream, end, alone);
    let connection = straumr_diagnostics::next_connection_id();
    let accepted = match complete(opening::accept(&mut opening, policy, connection)) {
        Ok(accepted) => {
            // The time can run out behind the last write.
            opening.in_time()?;
            accepted
        }
        Err(Unopened::Failed(error)) => return Err(error.into()),
        Err(Unopened::Refused(refused, response)) => {
            let sent = complete(opening::send(&mut opening, &response));
            if opening::told(&sent.and_then(|()| opening.in_time()), connection) {
                // real-time: see `By`.
                opening.end = end.min(Deadline::after(Instant::now(), crate::tuning::GOODBYE_TIME));
                complete(opening::goodbye(&mut opening));
            }
            return Err(Error::Request(refused));
        }
    };
    let ws = WebSocket::from_upgraded(stream, &[], accepted.connection);
    Ok((ws, accepted.handshake))
}

fn by<S, T>(
    stream: &mut S,
    end: Deadline,
    alone: bool,
    handshake: impl FnOnce(&mut By<'_, S>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut opening = By::new(stream, end, alone);
    let value = handshake(&mut opening)?;
    // The time can run out behind the last read or write.
    opening.in_time()?;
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
/// [`Error::Protocol`] if the random source fails.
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
    let handshake = ClientHandshake::try_new()?;
    connect_with(stream, host, path, &handshake).map(|(ws, _)| ws)
}

/// As [`connect`] with a prepared [`ClientHandshake`] (subprotocols,
/// `Origin`, extra headers, limits, keepalive); also returns the selected
/// subprotocol. Make a new handshake for each connection: its nonce is for one.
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
/// let hs = ClientHandshake::try_new()?.with_protocols(&["rpc.v2"])?.with_header("authorization", b"Bearer t")?;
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
    handshake: &ClientHandshake,
) -> Result<(WebSocket<S>, Option<String>), Error> {
    connect_by(stream, host, path, handshake, by_default(), false)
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
    handshake: &ClientHandshake,
    deadline: Deadline,
) -> Result<(WebSocket<S>, Option<String>), Error> {
    connect_by(stream, host, path, handshake, deadline, true)
}

/// As [`connect_with`] over any stream, also one that is not [`Punctual`]: one that keeps a
/// deadline by itself, a tunnel, or any TLS over those.
///
/// **Only the stream can end a wait.** One that asks `straumr_time::TransportWaits` how long it may wait
/// also has until `deadline`. Over any other, such as a bare `TcpStream`, that is looked at between
/// the calls, and a server that says nothing keeps this thread for as long as the stream does. The
/// timeouts of the stream hold as well, so give it some. The clock is that of `Instant::now`, and
/// [`Deadline::NEVER`] leaves it all to the stream.
///
/// # Errors
///
/// As [`connect_with`].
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
/// let deadline = Deadline::after(Instant::now(), Duration::from_secs(10));
/// let hs = ClientHandshake::try_new()?;
/// let (ws, _) = blocking::connect_over(stream, &addr, "/", &hs, deadline)?;
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect_over<S: Read + Write>(
    stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    deadline: Deadline,
) -> Result<(WebSocket<S>, Option<String>), Error> {
    connect_by(stream, host, path, handshake, deadline, false)
}

fn connect_by<S: Read + Write>(
    mut stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    end: Deadline,
    alone: bool,
) -> Result<(WebSocket<S>, Option<String>), Error> {
    let (connection, protocol) = by(&mut stream, end, alone, |opening| {
        complete(opening::connect(opening, host, path, handshake))
    })?;
    let ws = WebSocket::from_upgraded(stream, &[], connection);
    Ok((ws, protocol))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::is_timeout;

    /// The time runs out behind the last read, where no later one notices.
    #[test]
    fn an_opening_that_ends_late_has_timed_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = TimedSocket::new(stream).unwrap();
        let deadline = Deadline::after(Instant::now(), Duration::from_millis(5));
        let late = |opening: &mut By<'_, TimedSocket>| {
            while opening.in_time().is_ok() {
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let error = by(&mut socket, deadline, true, |opening| {
            late(opening);
            // Whatever room there is, the peer hears nothing of it any more.
            let written = opening.call(Way::Write, |stream| stream.write(b"late"));
            assert!(matches!(written, Poll::Ready(Err(e)) if is_timeout(&e)));
            Ok(())
        });
        assert!(error.unwrap_err().is_timeout());
        // A failure of its own is not replaced.
        let error = by::<_, ()>(&mut socket, deadline, true, |opening| {
            late(opening);
            Err(Error::Closed)
        });
        assert!(matches!(error, Err(Error::Closed)));
        let hour = Deadline::after(Instant::now(), Duration::from_secs(3600));
        assert_eq!(by(&mut socket, hour, true, |_| Ok(1)).unwrap(), 1);
        // Nothing comes, and the socket itself would wait for ever.
        let soon = Instant::now() + Duration::from_millis(20);
        let error = accept_by(socket, &AcceptPolicy::new(), Deadline::at(soon), false);
        assert!(error.unwrap_err().is_timeout());
        assert!(Instant::now() >= soon);
    }
}
