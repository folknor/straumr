//! A blocking adapter over any `Read + Write` stream: a
//! `TcpStream`, a TLS stream, an in-memory pipe. It drives the sans-IO
//! [`Connection`] for you, the way a `std::net` program expects.
//!
//! ```
//! use std::{net::{TcpListener, TcpStream}, thread};
//! use straumr_ws::{CloseCode, Error, Message, blocking};
//!
//! let listener = TcpListener::bind("127.0.0.1:0")?;
//! let addr = listener.local_addr()?;
//! let server = thread::spawn(move || -> Result<(), Error> {
//!     let (stream, _) = listener.accept()?;
//!     let mut ws = blocking::accept(stream)?; // same-origin policy, 101 written
//!     while let Ok(message) = ws.read() {
//!         if message.is_data() {
//!             ws.send(&message)?; // echo
//!         }
//!     }
//!     Ok(())
//! });
//!
//! let mut ws = blocking::connect(TcpStream::connect(addr)?, &addr.to_string(), "/")?;
//! ws.send_text("hello")?;
//! assert_eq!(ws.read()?, Message::Text("hello".into()));
//! ws.close(CloseCode::NORMAL, "")?;
//! // The peer's answer, then the end of the closing handshake.
//! assert_eq!(ws.read()?, Message::Close(Some(straumr_ws::OwnedCloseFrame {code: CloseCode::NORMAL, reason: String::new()})));
//! assert!(matches!(ws.read(), Err(Error::Closed)));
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
//!   [`flush`](WebSocket::flush) or [`finish`](WebSocket::finish), call the
//!   same again;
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
//! [`Keepalive`](crate::Keepalive) goes by. TLS sends before it reads, and only over a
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
//! For the opening there are
//! [`accept_until`] and [`connect_until`]. Any other stream has to keep the time across
//! interruptions itself.
//!
//! The [`Keepalive`](crate::Keepalive) runs on `std::time::Instant` unless
//! the connection was given another clock, around every read. While a read
//! waits, nothing ticks: to have pings and an idle timeout, give the stream a
//! read timeout and call [`read`](WebSocket::read) again after each one.
//! See [`Keepalive::with_idle_timeout`](crate::Keepalive::with_idle_timeout)
//! for how much time to allow for the Ping and its answer.
//!
//! ## The end
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing more is handed
//! to the stream, though a TLS stream may still send what it took before;
//! [`read`](WebSocket::read) drops messages and looks only for the peer's
//! Close, within [`Limits::close_search`](crate::Limits::close_search). The deadline is looked at between
//! calls to the stream: one that is already waiting ends by the stream's own
//! timeout.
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
//! does: give the stream a write timeout if the peer is not trusted. A reply
//! that cannot be written never costs a message already received.

use std::{
    fmt, io,
    io::{Read, Write},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use straumr_time::{Deadline, Exchanged, Step as Next, exchange, without_waiting};
pub use straumr_time::{Socket, TimedSocket};

use crate::{
    AcceptPolicy, ClientHandshake, ServerHandshake,
    close::CloseCode,
    conn::{Connection, Polled},
    ending::{Attempts, Driver, ReadFeedback, Request, Step},
    error::{Error, WsError, is_timeout},
    message::{Message, Received},
    opening::{self, OpeningIo},
};

#[cfg(feature = "dial")]
pub use crate::dial::blocking::{Stream, dial};

struct Blocking<'a, S>(&'a mut S);

impl<S: Read + Write> OpeningIo for Blocking<'_, S> {
    fn poll_read(&mut self, _: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.read(chunk))
    }

    fn poll_write(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.write(bytes))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.flush())
    }
}

// Blocking's operations always complete on the first poll, and it has no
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
/// # Errors
///
/// [`Error::Io`]; [`Error::Request`] after attempting to write the refusal.
///
/// # Examples
///
/// See the [module](self).
pub fn accept<S: Read + Write>(stream: S) -> Result<WebSocket<S>, Error> {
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
/// use straumr_ws::{AcceptPolicy, OriginPolicy, blocking};
/// # use straumr_ws::ClientHandshake;
///
/// let policy = AcceptPolicy::new().with_origins(OriginPolicy::allow(&["https://app.example"])?);
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?;
/// # let client = std::thread::spawn(move || {
/// #     let hs = ClientHandshake::try_new().unwrap().with_origin("https://app.example").unwrap();
/// #     let stream = std::net::TcpStream::connect(addr).unwrap();
/// #     blocking::connect_with(stream, &addr.to_string(), "/chat", &hs).unwrap();
/// # });
/// let (stream, _) = listener.accept()?;
/// let (ws, request) = blocking::accept_with(stream, &policy)?;
/// assert_eq!(request.target(), "/chat");
/// # drop(ws);
/// # client.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The transport must bound blocking reads and writes during the opening
/// handshake: see [Timeouts](self#timeouts).
pub fn accept_with<S: Read + Write>(
    mut stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, ServerHandshake), Error> {
    let accepted = accept_handshake(&mut stream, policy)?;
    let ws = WebSocket::from_upgraded(stream, &[], accepted.connection);
    Ok((ws, accepted.handshake))
}

/// As [`accept_with`], with one absolute deadline for all of it. The timeouts of the
/// socket play no part and are as they were afterwards. Once this has seen that `deadline`
/// has passed it sends nothing more. What it was sending then can still arrive, also if
/// the opening fails for that. If it fails, the socket is dropped, and clones of it stay open
/// and non-blocking: see [`TimedSocket`].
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
/// use straumr_ws::{AcceptPolicy, blocking::{self, TimedSocket}};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let _silent = TcpStream::connect(listener.local_addr()?)?;
/// let socket = TimedSocket::new(listener.accept()?.0)?;
/// let deadline = Instant::now() + Duration::from_millis(10);
/// let accepted = blocking::accept_until(socket, &AcceptPolicy::new(), deadline);
/// assert!(accepted.unwrap_err().is_timeout());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn accept_until<S: Socket>(
    mut socket: TimedSocket<S>,
    policy: &AcceptPolicy,
    deadline: Instant,
) -> Result<(WebSocket<TimedSocket<S>>, ServerHandshake), Error> {
    let accepted = by(&mut socket, deadline, |opening| {
        accept_handshake(opening, policy)
    })?;
    let ws = WebSocket::from_upgraded(socket, &[], accepted.connection);
    Ok((ws, accepted.handshake))
}

fn by<S, T>(
    socket: &mut TimedSocket<S>,
    deadline: Instant,
    handshake: impl FnOnce(&mut By<'_, S>) -> Result<T, Error>,
) -> Result<T, Error> {
    let end = Deadline::at(deadline);
    let mut opening = By { socket, end };
    let value = handshake(&mut opening)?;
    // The time can run out behind the last read or write.
    opening.in_time()?;
    Ok(value)
}

/// A socket that has until `end` for everything together.
struct By<'a, S> {
    socket: &'a mut TimedSocket<S>,
    end: Deadline,
}

impl<S> By<'_, S> {
    fn in_time(&self) -> io::Result<()> {
        if self.end.passed(Instant::now()) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl<S: Socket> Read for By<'_, S> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.in_time()?;
        self.socket.read_until(bytes, self.end)
    }
}

impl<S: Socket> Write for By<'_, S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.write_until(bytes, self.end)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.in_time()?;
        self.socket.flush()
    }
}

fn accept_handshake<S: Read + Write>(
    stream: &mut S,
    policy: &AcceptPolicy,
) -> Result<crate::Accepted, Error> {
    complete(opening::accept(&mut Blocking(stream), policy))
}

/// Opens a WebSocket over `stream` as a client: writes the request for
/// `path` on `host` with a fresh nonce, verifies the `101`, and returns
/// the connection.
///
/// # Errors
///
/// [`Error::Io`], [`Error::Refused`], [`Error::Response`], [`Error::Config`] or
/// [`Error::Protocol`] if the random source fails.
///
/// # Examples
///
/// ```
/// use std::net::TcpStream;
/// use straumr_ws::{Error, Message, blocking};
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     let mut ws = blocking::accept(listener.accept().unwrap().0).unwrap();
/// #     while let Ok(message) = ws.read() {
/// #         if message.is_data() {
/// #             ws.send(&message).unwrap();
/// #         }
/// #     }
/// # });
/// let mut ws = blocking::connect(TcpStream::connect(&addr)?, &addr, "/")?;
/// ws.send_text("hello")?;
/// assert_eq!(ws.read()?, Message::Text("hello".into()));
/// ws.close(straumr_ws::CloseCode::NORMAL, "")?;
/// # assert!(matches!(ws.read()?, Message::Close(_)));
/// # assert!(matches!(ws.read(), Err(Error::Closed)));
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn connect<S: Read + Write>(stream: S, host: &str, path: &str) -> Result<WebSocket<S>, Error> {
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
/// use straumr_ws::{ClientHandshake, blocking};
/// # use straumr_ws::AcceptPolicy;
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?.to_string();
/// # let server = std::thread::spawn(move || {
/// #     let policy = AcceptPolicy::new().with_protocols(&["rpc.v2"]).unwrap();
/// #     blocking::accept_with(listener.accept().unwrap().0, &policy).unwrap();
/// # });
/// let hs = ClientHandshake::try_new()?.with_protocols(&["rpc.v2"])?.with_header("authorization", b"Bearer t")?;
/// let stream = TcpStream::connect(&addr)?;
/// let (ws, protocol) = blocking::connect_with(stream, &addr, "/rpc", &hs)?;
/// assert_eq!(protocol.as_deref(), Some("rpc.v2"));
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The transport must bound blocking reads and writes during the opening
/// handshake: see [Timeouts](self#timeouts).
pub fn connect_with<S: Read + Write>(
    mut stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(WebSocket<S>, Option<String>), Error> {
    let (connection, protocol) = connect_handshake(&mut stream, host, path, handshake)?;
    let ws = WebSocket::from_upgraded(stream, &[], connection);
    Ok((ws, protocol))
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
pub fn connect_until<S: Socket>(
    mut socket: TimedSocket<S>,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    deadline: Instant,
) -> Result<(WebSocket<TimedSocket<S>>, Option<String>), Error> {
    let (connection, protocol) = by(&mut socket, deadline, |opening| {
        connect_handshake(opening, host, path, handshake)
    })?;
    let ws = WebSocket::from_upgraded(socket, &[], connection);
    Ok((ws, protocol))
}

fn connect_handshake<S: Read + Write>(
    stream: &mut S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(Connection, Option<String>), Error> {
    complete(opening::connect(
        &mut Blocking(stream),
        host,
        path,
        handshake,
    ))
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
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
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
        Self::from_upgraded_with_clock(stream, leftover, connection, Instant::now)
    }

    /// Continues an upgraded stream using a caller-supplied monotonic clock.
    pub fn from_upgraded_with_clock(
        stream: S,
        leftover: &[u8],
        connection: Connection,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            stream,
            driver: Driver::new(connection, leftover),
            start: clock(),
            // budget: fixed: one clock handle
            clock: Box::new(clock),
        }
    }

    fn elapsed(&self) -> Duration {
        crate::ending::elapsed(self.start, (self.clock)())
    }

    fn pump<T>(
        &mut self,
        turn: &mut Attempts,
        mut step: impl FnMut(&mut Driver, Duration, &mut Attempts) -> Step<T>,
    ) -> Result<T, Error> {
        loop {
            let now = self.elapsed();
            match step(&mut self.driver, now, turn) {
                Ok(result) => return result,
                Err(Request::Write) => {
                    let result = self.stream.write(self.driver.conn.output());
                    self.driver.wrote(self.elapsed(), turn, result);
                }
                Err(Request::Flush) => {
                    let result = self.stream.flush();
                    self.driver.flushed(self.elapsed(), turn, result);
                }
                Err(Request::Exchange) => self.exchange(turn),
                Err(Request::Read {
                    max,
                    discard: false,
                }) => {
                    let result = self.take_in(max);
                    self.driver
                        .read(self.elapsed(), turn, max.is_some(), result);
                }
                Err(Request::Shutdown | Request::Read { discard: true, .. }) => {
                    unreachable!("caller owns blocking teardown")
                }
                Err(Request::Wait(at)) => {
                    unreachable!("blocking I/O returned without a result before {at:?}")
                }
            }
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
        match self.stream.read(&mut buf[..size]) {
            Ok(0) => ReadFeedback::Eof,
            Ok(n) => {
                self.driver.conn.commit(n);
                ReadFeedback::Bytes(n)
            }
            Err(e) if is_timeout(&e) => {
                self.driver.conn.release_buffers();
                ReadFeedback::Timeout(e)
            }
            Err(e) => ReadFeedback::Failed(e),
        }
    }

    /// Reads while the output goes on as soon as there is room, until something is
    /// read or all is out. The peer may say nothing before it has the rest. Over a
    /// transport that cannot do this it is a plain read.
    fn exchange(&mut self, turn: &mut Attempts) {
        let Some(no_room) = turn.stuck.take().or_else(|| turn.write_timeout.take()) else {
            unreachable!("an exchange follows a write that timed out")
        };
        let mut silence = io::Error::from(io::ErrorKind::WouldBlock);
        let ended = exchange(&no_room, |last| self.both_ways(turn, last, &mut silence));
        let read = match ended {
            // Nothing is stuck any more, or nothing more is to be sent.
            Exchanged::Done(None) => return,
            Exchanged::Done(Some(read)) => read,
            Exchanged::NotNow => ReadFeedback::Timeout(silence),
            Exchanged::Failed(error) => ReadFeedback::Failed(error),
            Exchanged::Unable => {
                turn.write_timeout = Some(no_room);
                let read = self.take_in(None);
                return self.driver.read(self.elapsed(), turn, false, read);
            }
        };
        turn.stuck = Some(no_room);
        self.driver.read(self.elapsed(), turn, false, read);
    }

    /// One operation in each direction. The output comes first, so that a peer that
    /// never stops sending does not keep it back, and the read last, since only that
    /// tells silence.
    fn both_ways(
        &mut self,
        turn: &mut Attempts,
        last: bool,
        silence: &mut io::Error,
    ) -> Next<Option<ReadFeedback>> {
        let mut now = self.elapsed();
        let Some(offer) = self.driver.offer(now) else {
            return Next::Done(None);
        };
        let mut moved = false;
        if !last {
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
            // The time to close can have run out meanwhile, also without room.
            now = self.elapsed();
            if self.driver.offer(now).is_none() {
                return Next::Done(None);
            }
        }
        turn.asked = now;
        match self.take_in(None) {
            ReadFeedback::Timeout(e) => {
                *silence = e;
                if moved { Next::Again } else { Next::Blocked }
            }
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
    /// [`Keepalive`](crate::Keepalive) passed; [`Error::Io`], after which the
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
            let mut reply = || drop(self.pump(&mut Attempts::blocking(), Driver::drain));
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

    /// Sets the keepalive and timeout rules of the connection (see
    /// [`Keepalive`](crate::Keepalive)). Give the stream a read timeout too,
    /// so the timers tick while nothing arrives: see [Timeouts](self#timeouts).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{io::Cursor, time::Duration};
    /// use straumr_ws::{Connection, Keepalive, blocking::WebSocket};
    ///
    /// let ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &[], Connection::server())
    ///     .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(60)));
    /// assert!(ws.connection().is_open());
    /// ```
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: crate::Keepalive) -> Self {
        self.driver.conn = self.driver.conn.with_keepalive(keepalive);
        self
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
    /// peer's Close. Then drop the stream, or shut it down: this type cannot,
    /// having only `Read + Write`.
    ///
    /// The close timeout ([`Keepalive::DEFAULT_CLOSE_TIMEOUT`](crate::Keepalive::DEFAULT_CLOSE_TIMEOUT) by default) is
    /// checked around reads, so it needs a read timeout on the stream, and a
    /// call again after each [`Error::is_timeout`]. The first error ends it.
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
    // Read + Write has no transport close operation. Keep the stream
    // available for retrying TLS shutdown or selecting a TCP half-close.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.pump(&mut Attempts::blocking(), Driver::finish)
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

    /// The time runs out behind the last read, where no later one notices.
    #[test]
    fn an_opening_that_ends_late_has_timed_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = TimedSocket::new(stream).unwrap();
        let deadline = Instant::now() + Duration::from_millis(5);
        let late = |opening: &mut By<'_, _>| {
            while opening.in_time().is_ok() {
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        let error = by(&mut socket, deadline, |opening| {
            late(opening);
            // Whatever room there is, the peer hears nothing of it any more.
            assert!(is_timeout(&opening.write(b"late").unwrap_err()));
            Ok(())
        });
        assert!(error.unwrap_err().is_timeout());
        // A failure of its own is not replaced.
        let error = by::<_, ()>(&mut socket, deadline, |opening| {
            late(opening);
            Err(Error::Closed)
        });
        assert!(matches!(error, Err(Error::Closed)));
        let hour = Instant::now() + Duration::from_secs(3600);
        assert_eq!(by(&mut socket, hour, |_| Ok(1)).unwrap(), 1);
    }
}
