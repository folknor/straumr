//! A blocking adapter over any `Read + Write` stream: a
//! `TcpStream`, a TLS stream, an in-memory pipe. It drives the sans-IO
//! [`Connection`] for you, the way a `std::net` program expects.
//!
//! ```
//! use std::{net::{TcpListener, TcpStream}, thread};
//! use straumr_ws::{CloseCode, Error, Message, blocking::{self, TimedSocket}};
//!
//! let listener = TcpListener::bind("127.0.0.1:0")?;
//! let addr = listener.local_addr()?;
//! let server = thread::spawn(move || -> Result<(), Error> {
//!     let stream = TimedSocket::new(listener.accept()?.0)?;
//!     let mut ws = blocking::accept(stream)?; // same-origin policy, 101 written
//!     while let Ok(message) = ws.read() {
//!         if message.is_data() {
//!             ws.send(&message)?; // echo
//!         }
//!     }
//!     ws.shutdown()
//! });
//!
//! let stream = TimedSocket::new(TcpStream::connect(addr)?)?;
//! let mut ws = blocking::connect(stream, &addr.to_string(), "/")?;
//! ws.send_text("hello")?;
//! assert_eq!(ws.read()?, Message::Text("hello".into()));
//! ws.close(CloseCode::NORMAL, "")?;
//! // The peer's answer, then the end of the closing handshake.
//! assert_eq!(ws.read()?, Message::Close(Some(straumr_ws::OwnedCloseFrame {code: CloseCode::NORMAL, reason: String::new()})));
//! assert!(matches!(ws.read(), Err(Error::Closed)));
//! // The end of the stream. By itself this does all of the above as well.
//! ws.shutdown()?;
//! server.join().expect("server thread")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A read returning `WouldBlock` or `TimedOut` releases unused connection
//! buffers. The client retains its masking batch across these reads. Call
//! [`crate::Connection::release_memory`] through `connection_mut` to free it too.
//!
//! ## Timeouts
//!
//! A read that gives `WouldBlock` or `TimedOut`, and a write or flush that
//! gives `WouldBlock`, return that error ([`Error::is_timeout`]) and leave the
//! connection intact, even in the middle of a frame. So a stream with a
//! deadline of its own ends a call when it wants to. To go on:
//!
//! - after [`read`](WebSocket::read), [`read_into`](WebSocket::read_into),
//!   [`flush`](WebSocket::flush), [`finish`](WebSocket::finish) or
//!   [`shutdown`](WebSocket::shutdown), call the same again;
//! - after [`send`](WebSocket::send), [`send_text`](WebSocket::send_text),
//!   [`send_binary`](WebSocket::send_binary), [`ping`](WebSocket::ping) or
//!   [`close`](WebSocket::close), call [`flush`](WebSocket::flush). The message
//!   was accepted, and some or all of it may have been written. To send it
//!   again can send it twice; to close again is [`Error::Closed`].
//!
//! A write that gives `TimedOut` has ended the connection, and so has any other
//! error. The timeout is then the source of a `ConnectionAborted`. That is what
//! a socket on Windows does. There it can fail for good after the timeout of a
//! read as well, although that looks like one to go on from. Nor do the timeouts of a
//! socket hold on Linux if signals come more often than they pass: a call that is
//! interrupted is made again, with the whole timeout, in the opening handshake as well.
//!
//! So put a socket that has timeouts into a [`TimedSocket`], with a blocking
//! `straumr_tls::TlsStream` over that if there is one. Its timeouts hold, and it survives
//! them. A read whose timeout passes also says that no message had come, which the
//! [`Keepalive`] goes by. TLS sends before it reads, and only over a
//! `TimedSocket`, or a transport with `straumr_time::Waits`, does it look for input if there is no
//! room for that. Over anything else a peer that takes nothing can be taken for one that is
//! silent. The stream that `dial` returns keeps its timeouts too, and reads whether or not there is
//! room.
//!
//! A read first writes what is left of earlier messages. Once a write of it has given its
//! timeout, the same call goes on with both at once: it returns what the peer
//! says, and sends the rest as soon as there is room. Waiting for either lasts as long as a read of
//! the stream may, so without a read timeout until one of the two happens. Once all is out, the
//! read for the message begins, with a read timeout of its own. A `TimedSocket` and the stream of
//! `dial` can do that, also under a blocking `TlsStream`, and so can a transport of your own that says
//! how with `straumr_time::Waits::no_input`. If it has `Waits` and does not say how, the call gives a timeout as soon as
//! nothing can go on. Over a stream without any of that, such as a bare `TcpStream`, the call
//! waits for input alone, and a peer that says nothing until it has the whole message waits as well:
//! there a write timeout needs a read timeout beside it, and a [`flush`](WebSocket::flush) or
//! another read after each.
//!
//! ## Timers
//!
//! The [`Keepalive`], the time to close and the
//! [write timeout](Connection::with_write_timeout) run while a call waits. A
//! [`read`](WebSocket::read) sends its Pings and goes on waiting, and none of them needs a timeout
//! on the stream. A read timeout is for a call that is to return before anything comes. A Ping
//! that goes out does not start it over. Bytes that come do, also if they are no message yet.
//!
//! That takes a stream that asks how long it may wait: a `TimedSocket`, also under a blocking
//! `TlsStream`, the stream of `dial`, an upgraded one of `straumr-server` that was taken over, and
//! any with `straumr_time::Waits` that asks `Waits::until`. **Nothing can interrupt a call of any other stream**, such as a bare
//! `TcpStream`. There the timers are looked at between the calls, so give it a read timeout and a
//! write timeout, and call `read` again after each. Allow for them in the
//! [idle timeout](crate::Keepalive::with_idle_timeout).
//!
//! The opening handshake has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), or the time given to
//! [`accept_until`] and [`connect_until`]. All of these functions take only streams that keep to
//! it, see [`Punctual`]. [`connect_over`] takes any stream, on the terms above, with a time of your
//! own.
//!
//! An upgraded stream of `straumr-server` ends a read early when its server stops. That is an
//! [`Error::is_timeout`] too, of whatever call was reading, and says nothing about the peer.
//!
//! The time is that of `std::time::Instant`, unless the connection was given another clock. Give it
//! that of the stream. Any other has to go on together with it, or the timers come late.
//!
//! ## The end
//!
//! [`shutdown`](WebSocket::shutdown) ends the connection and its stream. To drop the stream alone
//! says no `close_notify` over TLS, and input that nobody has read can make the system
//! answer with a reset, which can cost the peer the last frames. For a stream that is not
//! [`Punctual`] there is [`shutdown_with`](WebSocket::shutdown_with), which is told how to end it.
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing more is handed
//! to the stream, though a TLS stream may still send what it took before, and `shutdown` tries
//! once to end the output if all of it was taken;
//! [`read`](WebSocket::read) drops messages and looks only for the peer's
//! Close, within [`Limits::close_search`](crate::Limits::close_search). A stream that cannot be
//! interrupted, see [Timers](self#timers), can go on waiting past it.
//!
//! Messages leave in order. A Close queued behind data that the peer does
//! not read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written is not read again, since that could wait
//! for ever: what was already received is delivered, then the failure.
//!
//! ## Replies
//!
//! [`read`](WebSocket::read) writes the automatic replies (a Pong, the Close
//! echo). A peer that does not read makes that write wait, as any write
//! does: give the connection a [write timeout](Connection::with_write_timeout) if the peer
//! is not trusted. A reply
//! that cannot be written never costs a message already received.

use std::{
    fmt, io,
    io::{Read, Write},
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use straumr_time::sockets::PACE;
use straumr_time::{
    Bound, Clock, Deadline, Exchanged, Operation, Step as Next, SystemClock, Way, exchange,
    without_waiting,
};
pub use straumr_time::{Socket, TimedSocket};

use crate::{
    AcceptPolicy, ClientHandshake, ServerHandshake,
    close::CloseCode,
    conn::{Connection, Polled},
    ending::{Attempts, Driver, ReadFeedback, Request, Step},
    error::{Error, WsError},
    keepalive::{Keepalive, Millis},
    message::{Message, Received},
    opening::{self, OpeningIo, RefusingIo, Unopened},
};

#[cfg(feature = "dial")]
pub use crate::dial::blocking::{Stream, dial};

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

/// The streams that can be held to a deadline: a [`TimedSocket`], a blocking `TlsStream`
/// over one, and the stream that `dial` returns. A server needs one to [`accept`], and to end
/// a connection that it has refused. A client needs one to [`connect`], and both for
/// [`WebSocket::shutdown`]. Nobody else can implement this, since a stream
/// that waits on in spite of the deadline would go unnoticed.
///
/// A `TlsStream` is one with the feature `tls` or `dial`. For any other stream there are [`connect_over`],
/// [`Acceptor`](crate::Acceptor), [`WebSocket::from_upgraded`] and [`WebSocket::shutdown_with`].
#[diagnostic::on_unimplemented(
    message = "nothing holds `{Self}` to a deadline",
    note = "put the socket into a `TimedSocket`, and any TLS over that",
    note = "for a `straumr_tls::TlsStream` turn on the feature `tls` of straumr-ws",
    note = "a client can open a WebSocket over any other stream with `connect_over`"
)]
pub trait Punctual: Read + Write + Sealed {}
pub(crate) use sealed::Sealed;
mod sealed {
    use super::{Read, Socket, TimedSocket, io};

    pub trait Sealed {
        /// Ends the output of each TLS layer. After a `WouldBlock` it can be called again.
        fn say_goodbye(&mut self) -> io::Result<()>;
        /// Ends that of the socket.
        fn shut_output(&self) -> io::Result<()>;
        /// Reads from the socket itself, past any TLS, which is of no use after that.
        fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize>;
    }

    impl<S: Socket> Sealed for TimedSocket<S> {
        fn say_goodbye(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn shut_output(&self) -> io::Result<()> {
            match self.shutdown(std::net::Shutdown::Write) {
                // The peer has closed or reset it already.
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                shut => shut,
            }
        }
        fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
            self.read(chunk)
        }
    }

    #[cfg(feature = "tls")]
    impl<S: super::Punctual> Sealed for straumr_tls::TlsStream<S> {
        fn say_goodbye(&mut self) -> io::Result<()> {
            self.close()?;
            self.get_mut().say_goodbye()
        }
        fn shut_output(&self) -> io::Result<()> {
            self.get_ref().shut_output()
        }
        fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
            self.get_mut().discard(chunk)
        }
    }
}
impl<S: Socket> Punctual for TimedSocket<S> {}
#[cfg(feature = "tls")]
impl<S: Punctual> Punctual for straumr_tls::TlsStream<S> {}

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
/// See the [module](self).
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
/// **Only the stream can end a wait.** One that asks `straumr_time::Waits` how long it may wait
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

/// A WebSocket over a blocking stream.
///
/// # Examples
///
/// See the [module](self) and [`WebSocket::from_upgraded`].
pub struct WebSocket<S> {
    stream: S,
    driver: Driver,
    start: Instant,
    clock: Arc<dyn Clock>,
}

/// The reads and the writes of one call.
#[derive(Default)]
struct Operations {
    read: Operation,
    write: Operation,
    /// What the last wait was bounded by.
    timer: Option<Millis>,
    /// It ended before that, by the clock of the connection.
    early: bool,
}

impl<S> fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("connection", &self.driver.conn)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write> WebSocket<S> {
    /// Continues on a stream whose handshake was done elsewhere, such as an
    /// HTTP server's upgrade: `leftover` are the bytes it read past the
    /// head, all of which are taken, and `connection` is
    /// [`AcceptPolicy::connection`] or
    /// [`ClientHandshake::connection`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, Message, blocking::WebSocket};
    ///
    /// // A masked "Hello" that arrived with the request head.
    /// let leftover = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &leftover, Connection::server());
    /// assert_eq!(ws.read()?, Message::from("Hello"));
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn from_upgraded(stream: S, leftover: &[u8], connection: Connection) -> Self {
        let clock = Arc::clone(SystemClock::shared());
        Self::from_upgraded_with_clock(stream, leftover, connection, clock)
    }

    /// Continues an upgraded stream using a caller-supplied monotonic clock. If the stream has
    /// one, give that very handle: the stream sees that it is the same, and ends its waits
    /// exactly when a timer is due. With another clock a wait can end late, by as long as this
    /// thread is held up between two looks. It is only read, since the stream is what waits here.
    pub fn from_upgraded_with_clock(
        stream: S,
        leftover: &[u8],
        connection: Connection,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            stream,
            driver: Driver::new(connection, leftover),
            start: clock.now(),
            clock,
        }
    }

    fn elapsed(&self) -> Duration {
        crate::ending::elapsed(self.start, self.clock.now())
    }

    fn pump<T>(
        &mut self,
        turn: &mut Attempts,
        step: impl FnMut(&mut Driver, Duration, &mut Attempts) -> Step<T>,
    ) -> Result<T, Error> {
        self.pump_to_the_end(turn, step, |_| {
            unreachable!("only `shutdown` ends the stream")
        })
    }

    /// As `pump`, with a way to end the output of the stream.
    fn pump_to_the_end<T>(
        &mut self,
        turn: &mut Attempts,
        mut step: impl FnMut(&mut Driver, Duration, &mut Attempts) -> Step<T>,
        mut end_output: impl FnMut(&mut S) -> io::Result<()>,
    ) -> Result<T, Error> {
        let mut calls = Operations::default();
        loop {
            let now = self.elapsed();
            match step(&mut self.driver, now, turn) {
                Ok(result) => return result,
                Err(Request::Write) => {
                    let result = self.put_out(&mut calls, turn, now, |stream, conn| {
                        stream.write(conn.output())
                    });
                    self.driver.wrote(self.elapsed(), turn, result);
                }
                Err(Request::Flush) => {
                    let result = self.put_out(&mut calls, turn, now, |stream, _| stream.flush());
                    self.driver.flushed(self.elapsed(), turn, result);
                }
                Err(Request::Exchange) => self.exchange(&mut calls, turn, now)?,
                Err(Request::Read {
                    max,
                    discard: false,
                }) => {
                    let bound = self.bound(&mut calls, turn, now, false);
                    let result = calls.read.within(bound, || self.take_in(max));
                    let result = self.unless_due(&mut calls, result);
                    self.heard(turn, max.is_some(), result)?;
                }
                Err(Request::Read { discard: true, .. }) => {
                    let bound = self.bound(&mut calls, turn, now, false);
                    let mut chunk = [0; crate::tuning::STACK_READ];
                    let read = calls.read.within(bound, || self.stream.read(&mut chunk));
                    let result = self.unless_due(&mut calls, ReadFeedback::of(read));
                    self.heard(turn, false, result)?;
                }
                Err(Request::Shutdown) => {
                    let bound = self.bound(&mut calls, turn, now, false);
                    let bound = bound.map(|bound| Bound {
                        last_look: true,
                        ..bound
                    });
                    let result = calls.write.within(bound, || end_output(&mut self.stream));
                    turn.cut = result.as_ref().is_err_and(|e| calls.write.cut(e));
                    calls.early = turn.cut && self.too_early(&calls);
                    turn.shutdown = Some(Poll::Ready(result));
                }
                Err(Request::Wait(at)) => {
                    unreachable!("blocking I/O returned without a result before {at:?}")
                }
            }
        }
    }

    /// What a read came to, for the driver. Every read comes by here, for the one that says
    /// nothing of the peer and is the caller's alone.
    fn heard(
        &mut self,
        turn: &mut Attempts,
        limited: bool,
        read: ReadFeedback,
    ) -> Result<(), Error> {
        if let ReadFeedback::Recalled(error) = read {
            return Err(error.into());
        }
        self.driver.read(self.elapsed(), turn, limited, read);
        Ok(())
    }

    /// Until when the next call of the stream may wait, for the timers of the connection.
    fn bound(
        &self,
        calls: &mut Operations,
        turn: &Attempts,
        now: Duration,
        write: bool,
    ) -> Option<Bound> {
        let early = std::mem::take(&mut calls.early);
        calls.timer = None;
        let (timer, close) = self.driver.limit(now, turn, write)?;
        calls.timer = Some(timer);
        let mut at = Duration::from_millis(timer.as_u64());
        if early && close {
            // Nothing is written past this one, so it is not put off.
            std::thread::sleep(PACE);
        } else if early {
            at = at.max(now.saturating_add(PACE));
        }
        Some(Bound {
            end: Deadline::after(self.start, at),
            clock: Arc::clone(&self.clock),
            last_look: !close,
            alone: false,
        })
    }

    /// Whether the clock of the stream has gone faster than this one, which can even stand
    /// still. The next wait has to take a little time then.
    fn too_early(&self, calls: &Operations) -> bool {
        calls
            .timer
            .is_some_and(|timer| Millis::from_duration(self.elapsed()) < timer)
    }

    /// One write or flush, begun at `now`.
    fn put_out<T>(
        &mut self,
        calls: &mut Operations,
        turn: &mut Attempts,
        now: Duration,
        call: impl FnOnce(&mut S, &mut Connection) -> io::Result<T>,
    ) -> io::Result<T> {
        let bound = self.bound(calls, turn, now, true);
        (turn.begun, turn.cut) = (now, false);
        let result = calls
            .write
            .within(bound, || call(&mut self.stream, &mut self.driver.conn));
        if let Err(error) = &result {
            turn.cut = calls.write.cut(error);
            calls.early = turn.cut && self.too_early(calls);
        }
        result
    }

    /// Tells the time of a timer from a timeout of the stream.
    fn unless_due(&self, calls: &mut Operations, read: ReadFeedback) -> ReadFeedback {
        match read {
            ReadFeedback::Timeout(error) if calls.read.cut(&error) => {
                calls.early = self.too_early(calls);
                ReadFeedback::Due(error)
            }
            read => read,
        }
    }

    /// One read of the stream.
    fn take_in(&mut self, max: Option<usize>) -> ReadFeedback {
        let buf = self.driver.conn.read_buf();
        if buf.is_empty() {
            // Poll the engine for the pending allocation error before any I/O.
            return ReadFeedback::Bytes(0);
        }
        let size = max.map_or(buf.len(), |limit| limit.min(buf.len()));
        let read = ReadFeedback::of(self.stream.read(&mut buf[..size]));
        match read {
            ReadFeedback::Bytes(n) => self.driver.conn.commit(n),
            ReadFeedback::Timeout(_) | ReadFeedback::Recalled(_) => {
                self.driver.conn.release_buffers();
            }
            _ => {}
        }
        read
    }

    /// Reads while the output goes on as soon as there is room, until something is
    /// read or all is out. The peer may say nothing before it has the rest. Over a
    /// transport that cannot do this it is a plain read.
    fn exchange(
        &mut self,
        calls: &mut Operations,
        turn: &mut Attempts,
        now: Duration,
    ) -> Result<(), Error> {
        let Some(no_room) = turn.stuck.take().or_else(|| turn.write_timeout.take()) else {
            unreachable!("an exchange follows a write that timed out")
        };
        let bound = self.bound(calls, turn, now, false);
        let ended = calls.read.within(bound, || {
            exchange(&no_room, |last| self.both_ways(turn, last))
        });
        let read = match ended {
            // Nothing is stuck any more, or nothing more is to be sent.
            Exchanged::Done(None) => return Ok(()),
            Exchanged::Done(Some(read)) => read,
            Exchanged::NotNow(silence) => self.unless_due(calls, ReadFeedback::Timeout(silence)),
            Exchanged::Failed(error) => ReadFeedback::Failed(error),
            Exchanged::Unable => {
                turn.write_timeout = Some(no_room);
                let bound = self.bound(calls, turn, now, false);
                let read = calls.read.within(bound, || self.take_in(None));
                let read = self.unless_due(calls, read);
                if matches!(read, ReadFeedback::Due(_)) {
                    // The output has its next turn, whose time may be what is over.
                    turn.write_timeout = None;
                }
                return self.heard(turn, false, read);
            }
        };
        turn.stuck = Some(no_room);
        self.heard(turn, false, read)
    }

    /// One operation in each direction. The output comes first, so that a peer that
    /// never stops sending does not keep it back, and the read last, since only that
    /// tells silence.
    fn both_ways(&mut self, turn: &mut Attempts, last: bool) -> Next<Option<ReadFeedback>> {
        let mut now = self.elapsed();
        let Some(offer) = self.driver.offer(now) else {
            return Next::Done(None);
        };
        let mut moved = false;
        if !last {
            turn.begun = now;
            let flush = matches!(offer, Request::Flush);
            let result = if flush {
                self.stream.flush().map(|()| 0)
            } else {
                self.stream.write(self.driver.conn.output())
            };
            moved = !matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock);
            if moved {
                let now = self.elapsed();
                if flush {
                    self.driver.flushed(now, turn, result.map(drop));
                } else {
                    self.driver.wrote(now, turn, result);
                }
            }
            // The time to close can have run out meanwhile, also without room, and so can
            // the write timeout.
            now = self.elapsed();
            if !moved {
                self.driver.no_room(now, turn);
            }
            if self.driver.offer(now).is_none() {
                return Next::Done(None);
            }
        }
        turn.asked = now;
        match self.take_in(None) {
            ReadFeedback::Timeout(_) if moved => Next::Again,
            ReadFeedback::Timeout(_) => Next::Blocked,
            ReadFeedback::Failed(e) if e.kind() == io::ErrorKind::Interrupted => {
                let now = self.elapsed();
                self.driver.read(now, turn, false, ReadFeedback::Failed(e));
                // That can have ended the connection.
                match self.driver.offer(now) {
                    Some(_) => Next::Again,
                    None => Next::Done(None),
                }
            }
            read => Next::Done(Some(read)),
        }
    }

    /// Reads until a message, Ping, Pong, or Close arrives. A Ping queues
    /// its Pong immediately. If writing it would block, the Ping is still
    /// returned and the next read or flush resumes the write. A Close
    /// waits for its echo or the end of the connection.
    ///
    /// Messages of this end that are not out yet go on meanwhile, see
    /// [Timeouts](self#timeouts).
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the closing handshake is complete;
    /// [`Error::Protocol`] when the connection failed (its Close frame was
    /// written if it could be) or a timeout of the
    /// [`Keepalive`] passed; [`Error::Io`], after which the
    /// connection is gone unless [`Error::is_timeout`] says otherwise.
    ///
    /// # Examples
    ///
    /// See [`from_upgraded`](Self::from_upgraded).
    pub fn read(&mut self) -> Result<Message, Error> {
        self.receive(Connection::poll_message, core::convert::identity)
    }

    /// As [`read`](Self::read), with a data message moved into `into`
    /// (cleared first) rather than returned owned. The connection keeps
    /// `into`'s old allocation for the next message, so a caller that reuses
    /// one buffer allocates nothing per message. Control messages come owned.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, MessageKind, Received, blocking::WebSocket};
    ///
    /// // A masked "Hello" that arrived with the request head.
    /// let leftover = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &leftover, Connection::server());
    /// let mut buf = Vec::new();
    /// assert_eq!(ws.read_into(&mut buf)?, Received::Data(MessageKind::Text));
    /// assert_eq!(buf, b"Hello");
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn read_into(&mut self, into: &mut Vec<u8>) -> Result<Received, Error> {
        self.receive(|conn| conn.poll_into(into), Received::Control)
    }

    fn receive<T>(
        &mut self,
        mut poll_message: impl FnMut(&mut Connection) -> Result<Polled<T>, WsError>,
        wrap_close: impl Fn(Message) -> T,
    ) -> Result<T, Error> {
        let mut turn = Attempts::blocking();
        let message = self.pump(&mut turn, |driver, now, turn| {
            driver.receive(now, turn, &mut poll_message, &wrap_close)
        })?;
        // Automatic replies are best effort. A write failure stays in the
        // driver, and cannot take back a message already delivered. Nor does it
        // wait once more for output that is known to be stuck.
        if self.driver.conn.buffered_output() > 0 {
            let mut reply = || drop(self.pump(&mut Attempts::reply(), Driver::drain));
            let stuck = turn.stuck.take();
            if stuck
                .and_then(|no_room| without_waiting(&no_room, &mut reply))
                .is_none()
            {
                reply();
            }
        }
        Ok(message)
    }

    fn queue(
        &mut self,
        send: impl FnOnce(&mut Connection) -> Result<(), WsError>,
    ) -> Result<(), Error> {
        self.driver.sendable(self.elapsed())?;
        send(&mut self.driver.conn).map_err(Error::refused)?;
        self.pump(&mut Attempts::blocking(), Driver::drain)
    }

    /// Sends a text message.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] after a Close, [`Error::Protocol`] for a send that
    /// is refused for another reason, [`Error::Io`]. After a timeout
    /// ([`Error::is_timeout`]) the message has been accepted: call
    /// [`flush`](Self::flush) to go on, and do not send it again.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.send_text("hi")?;
    /// assert_eq!(ws.get_ref().get_ref(), &[0x81, 0x02, b'h', b'i']);
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn send_text(&mut self, text: &str) -> Result<(), Error> {
        self.queue(|conn| conn.send_text(text))
    }

    /// Sends a binary message.
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.send_binary(&[1, 2])?;
    /// assert_eq!(ws.get_ref().get_ref(), &[0x82, 0x02, 1, 2]);
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), Error> {
        self.queue(|conn| conn.send_binary(data))
    }

    /// Replaces the keepalive and timeout rules of the connection. They count from this
    /// call on: see [`Connection::set_keepalive`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{io::Cursor, time::Duration};
    /// use straumr_ws::{Connection, Keepalive, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.set_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(60)));
    /// assert!(ws.connection().is_open());
    /// ```
    pub fn set_keepalive(&mut self, keepalive: Keepalive) {
        let now = Millis::from_duration(self.elapsed());
        self.driver.conn.set_keepalive(keepalive, now);
    }

    /// Sends an owned [`Message`].
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// See the [module](self).
    pub fn send(&mut self, message: &Message) -> Result<(), Error> {
        self.queue(|conn| conn.send(message))
    }

    /// Sends a Ping.
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.ping(b"t")?;
    /// assert_eq!(ws.get_ref().get_ref(), &[0x89, 0x01, b't']);
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn ping(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.queue(|conn| conn.send_ping(payload))
    }

    /// Starts the closing handshake. Complete it with
    /// [`finish`](Self::finish), or keep calling [`read`](Self::read) until it
    /// returns [`Error::Closed`]: the peer may still be sending.
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{CloseCode, Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.close(CloseCode::NORMAL, "")?;
    /// assert_eq!(ws.get_ref().get_ref(), &[0x88, 0x02, 0x03, 0xE8]);
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), Error> {
        self.driver.sendable(self.elapsed())?;
        self.pump(&mut Attempts::blocking(), |driver, now, turn| {
            driver.close(now, turn, code, reason)
        })
    }

    /// Completes the closing handshake, starting it with
    /// [`CloseCode::NORMAL`] if nobody has: reads and drops messages until the
    /// peer's Close. The stream is still there after that. [`shutdown`](Self::shutdown) for a
    /// [`Punctual`] one, and [`shutdown_with`](Self::shutdown_with) for any other, do this and
    /// then end the stream.
    ///
    /// It lasts for the close timeout at most
    /// ([`Keepalive::DEFAULT_CLOSE_TIMEOUT`] by default),
    /// see [Timers](self#timers). If the stream has a timeout of its own, call this again after
    /// each [`Error::is_timeout`]. The first other error ends it.
    ///
    /// Nothing is read before this end's Close is written, or the close
    /// timeout has passed. If the peer may be waiting for room itself, with
    /// a message that nobody takes, call [`read`](Self::read) until it
    /// returns the Close: that reads on while a write would block, and goes on with the
    /// write when it can. That takes the right transport, see [Timeouts](self#timeouts).
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read), without [`Error::Closed`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// // The client's Close is already here.
    /// let close = [0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8];
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &close, Connection::server());
    /// ws.finish()?;
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    // No trait in place of `Read + Write` tells here which streams keep to the timers. A sealed
    // one would shut out those that do and are not of this crate: the upgraded streams of
    // straumr-server, a tunnel, and whatever wraps a `TimedSocket`. An open one would be a
    // promise that nobody checks. What takes any stream says what that means for the time.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.pump(&mut Attempts::blocking(), Driver::finish)
    }

    /// As [`shutdown`](Self::shutdown) for a stream that is not [`Punctual`]. `end_output` ends
    /// its output, of every layer: over TLS with a `close_notify`, and then that of the socket. For
    /// an upgraded stream of `straumr-server` that is its `close`.
    ///
    /// After an [`Interrupted`](io::ErrorKind::Interrupted) `end_output` is called again while
    /// there is time. A [`WouldBlock`](io::ErrorKind::WouldBlock) of the stream's own timeout is
    /// returned, and the next call of this goes on, perhaps with another closure. So the stream has
    /// to know how far it got, and not the closure. Any other error is final. The close timeout can
    /// end no wait of a stream that does not take part, see [Timers](self#timers).
    ///
    /// # Errors
    ///
    /// As [`shutdown`](Self::shutdown). So a peer that has left is no error behind a complete closing
    /// handshake, and the kinds [`ConnectionReset`](io::ErrorKind::ConnectionReset),
    /// [`BrokenPipe`](io::ErrorKind::BrokenPipe) and [`NotConnected`](io::ErrorKind::NotConnected)
    /// of `end_output` are taken for that then.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::{Shutdown, TcpListener, TcpStream};
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// # let listener = TcpListener::bind("127.0.0.1:0")?;
    /// # let mut peer = TcpStream::connect(listener.local_addr()?)?;
    /// # std::io::Write::write_all(&mut peer, &[0x88, 0x80, 0, 0, 0, 0])?;
    /// # peer.shutdown(Shutdown::Write)?;
    /// let (stream, _) = listener.accept()?;
    /// let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    /// ws.shutdown_with(|stream| stream.shutdown(Shutdown::Write))?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown_with(
        &mut self,
        end_output: impl FnMut(&mut S) -> io::Result<()>,
    ) -> Result<(), Error> {
        self.pump_to_the_end(&mut Attempts::blocking(), Driver::end, end_output)
    }

    /// Writes everything queued and flushes the stream.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]; a stream that accepts no bytes is `WriteZero`. After a
    /// timeout, what is left stays queued and the next call goes on from
    /// there. [`WsError::CloseTimeout`] when something is left and the close
    /// timeout has passed; [`Error::Closed`] once a read has found the stream
    /// broken.
    ///
    /// # Examples
    ///
    /// See [`send_text`](Self::send_text).
    pub fn flush(&mut self) -> Result<(), Error> {
        self.pump(&mut Attempts::explicit_flush(), Driver::drain)
    }
}

impl<S: Punctual> WebSocket<S> {
    /// Ends the connection and its stream: completes the closing handshake as
    /// [`finish`](Self::finish) does, ends the output, over TLS with a `close_notify`, and drops
    /// what still comes until the peer has ended its own output or the time is over. A client lets
    /// the server end first, as RFC 6455 section 7.1.1 has it. Drop the WebSocket after it. Input
    /// that comes only then can still be answered with a reset.
    ///
    /// All of it has the close timeout
    /// ([`Keepalive::DEFAULT_CLOSE_TIMEOUT`] by default).
    /// A peer that has answered the Close and then does not end the stream takes that long, and is
    /// no error. Neither is one that ends it without a `close_notify` behind its Close, nor, once
    /// both Closes are through, one that has left and whose system answers with a reset. That says
    /// nothing about whether it had read all: an application that has to know needs an answer in
    /// its own protocol. If the stream has a
    /// timeout of its own, call this again after each [`Error::is_timeout`]. Any other error is
    /// the end, and is told once, with the output ended if it could be.
    ///
    /// It can follow [`close`](Self::close), [`finish`](Self::finish), and a
    /// [`read`](Self::read) that has given the peer's Close or an error. What `finish` says of a
    /// peer that waits for room itself is true here too.
    ///
    /// # Errors
    ///
    /// As [`finish`](Self::finish), and [`Error::Io`] or
    /// [`WsError::CloseTimeout`] if the output could not be ended.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::{TcpListener, TcpStream};
    /// use straumr_ws::blocking::{self, TimedSocket};
    ///
    /// # let listener = TcpListener::bind("127.0.0.1:0")?;
    /// # let addr = listener.local_addr()?.to_string();
    /// # let server = std::thread::spawn(move || {
    /// #     let mut ws = blocking::accept(TimedSocket::new(listener.accept().unwrap().0).unwrap()).unwrap();
    /// #     assert_eq!(ws.read().unwrap(), straumr_ws::Message::text("last words"));
    /// #     ws.shutdown().unwrap();
    /// # });
    /// let mut ws = blocking::connect(TimedSocket::new(TcpStream::connect(&addr)?)?, &addr, "/")?;
    /// ws.send_text("last words")?;
    /// ws.shutdown()?;
    /// # server.join().unwrap();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.shutdown_with(|stream| {
            let said = stream.say_goodbye();
            // It is said again, which the socket has to be open for.
            if matches!(&said, Err(e) if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )) {
                return said;
            }
            // Also behind a goodbye that failed: the peer is to hear of the end at least.
            said.and(stream.shut_output())
        })
    }
}

impl<S> WebSocket<S> {
    /// The connection, for its state, counters, and limits.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// assert!(ws.connection().is_open());
    /// ```
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.driver.conn
    }

    /// The connection, mutably, for example to send a fragmented message, or
    /// to queue one without writing it: what it queues leaves with the next
    /// call, such as [`flush`](Self::flush). After a Close queued here the
    /// close timeout runs from that call.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.connection_mut().send_text_fragment("a", false)?;
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.driver.conn
    }

    /// The stream.
    ///
    /// # Examples
    ///
    /// See [`send_text`](Self::send_text).
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// The stream, mutably (to set timeouts).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server());
    /// ws.get_mut().set_position(0);
    /// ```
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// The stream, giving up the connection.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let ws = WebSocket::from_upgraded(Cursor::new(vec![1]), &[], Connection::server());
    /// assert_eq!(ws.into_inner().into_inner(), [1]);
    /// ```
    pub fn into_inner(self) -> S {
        self.stream
    }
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
