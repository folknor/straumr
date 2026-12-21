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
//! assert_eq!(ws.read()?, Message::Close(Some((CloseCode::NORMAL, String::new()))));
//! assert!(matches!(ws.read(), Err(Error::Closed)));
//! server.join().expect("server thread")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Timeouts
//!
//! A read or write that times out, or would block, returns that error
//! ([`Error::is_timeout`]) and leaves the connection intact, even in the
//! middle of a frame: call again to go on. So a stream with a deadline of its
//! own ends a call when it wants to.
//!
//! The [`Keepalive`](crate::Keepalive) runs on `std::time::Instant`, around
//! every read. While a read waits, nothing ticks: to have pings and an idle
//! timeout, give the stream a read timeout of at most the ping interval and
//! call [`read`](WebSocket::read) again after each timeout.
//!
//! ## The end
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing is written;
//! [`read`](WebSocket::read) drops messages and looks only for the peer's
//! Close, in at most 1024 reads and 1 MiB. The deadline is looked at between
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
    time::{Duration, Instant},
};

use crate::{
    close::CloseCode,
    conn::{Connection, GiveUp, Polled, State},
    ending::Ending,
    error::{Error, WsError, again, is_timeout},
    handshake::{ClientHandshake, HeadReader, ServerHandshake},
    keepalive::{Millis, Tick},
    message::{Message, Received},
    policy::{AcceptPolicy, Acceptor},
};

#[cfg(feature = "dial")]
pub use crate::dial::blocking::{Stream, dial};

/// Reads up to one handshake chunk while the head is incomplete.
fn read_some<S: Read>(stream: &mut S, buf: &mut Vec<u8>) -> Result<(), Error> {
    let mut chunk = [0u8; crate::head::HEAD_CHUNK];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Error::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => {
                // budget: max_head: the callers stop at `MAX_HEAD`
                // (`HeadTooLarge`), so this holds at most that plus one read.
                buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
}

/// Accepts a WebSocket on `stream` with the default policy
/// ([`AcceptPolicy::new`]: same-origin): reads the request head, writes the
/// `101` or the refusal, and returns the connection.
///
/// # Errors
///
/// [`Error::Io`]; [`Error::Handshake`] after the refusal was written.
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
/// #     let hs = ClientHandshake::try_new().unwrap().with_origin("https://app.example");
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
/// The transport must bound blocking reads and writes during the opening
/// handshake. For sockets, set timeouts before handing the stream over.
pub fn accept_with<S: Read + Write>(
    mut stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, ServerHandshake), Error> {
    let accepted = accept_handshake(&mut stream, policy)?;
    let ws = WebSocket::from_upgraded(stream, &[], accepted.connection);
    Ok((ws, accepted.handshake))
}

/// Accepts a TCP upgrade with one absolute deadline for reads and writes.
/// The socket's original timeouts are restored after the handshake, even if
/// it fails. If the handshake fails, its error takes precedence over a
/// timeout restoration error.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from
/// [`accept_with`].
///
/// # Examples
///
/// See [`accept_with`].
pub fn accept_tcp_until(
    mut stream: std::net::TcpStream,
    policy: &AcceptPolicy,
    deadline: Instant,
) -> Result<(WebSocket<std::net::TcpStream>, ServerHandshake), Error> {
    let accepted = tcp_opening(&mut stream, deadline, |opening| {
        accept_handshake(opening, policy)
    })?;
    let ws = WebSocket::from_upgraded(stream, &[], accepted.connection);
    Ok((ws, accepted.handshake))
}

fn tcp_opening<T>(
    stream: &mut std::net::TcpStream,
    deadline: Instant,
    handshake: impl FnOnce(&mut TcpOpening<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let read_timeout = stream.read_timeout()?;
    let write_timeout = stream.write_timeout()?;
    let result = handshake(&mut TcpOpening { stream, deadline });
    let restore_read = stream.set_read_timeout(read_timeout);
    let restore_write = stream.set_write_timeout(write_timeout);
    let value = result?;
    restore_read?;
    restore_write?;
    Ok(value)
}

struct TcpOpening<'a> {
    stream: &'a mut std::net::TcpStream,
    deadline: Instant,
}

impl TcpOpening<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for TcpOpening<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(bytes)
    }
}

impl Write for TcpOpening<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}

fn accept_handshake<S: Read + Write>(
    stream: &mut S,
    policy: &AcceptPolicy,
) -> Result<crate::Accepted, Error> {
    let mut acceptor = Acceptor::with_policy(policy.clone());
    let mut buf = Vec::new();
    loop {
        read_some(stream, &mut buf)?;
        match acceptor.reply(&buf) {
            Ok(None) => {}
            Ok(Some(accepted)) => {
                stream.write_all(&accepted.response)?;
                stream.flush()?;
                return Ok(accepted);
            }
            Err((refused, response)) => {
                // Best effort: the refusal is the error that matters.
                if let Err(error) = stream.write_all(&response).and_then(|()| stream.flush()) {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::WsRefusalWriteFailed { kind: error.kind() }
                    );
                }
                return Err(Error::Handshake(refused));
            }
        }
    }
}

/// Opens a WebSocket over `stream` as a client: writes the request for
/// `path` on `host` with a fresh nonce, verifies the `101`, and returns
/// the connection.
///
/// # Errors
///
/// [`Error::Io`], [`Error::Handshake`] (a refusal, a bad response, or
/// `RandomUnavailable`).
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
/// let hs = ClientHandshake::try_new()?.with_protocols(&["rpc.v2"]).with_header("authorization", b"Bearer t");
/// let stream = TcpStream::connect(&addr)?;
/// let (ws, protocol) = blocking::connect_with(stream, &addr, "/rpc", &hs)?;
/// assert_eq!(protocol.as_deref(), Some("rpc.v2"));
/// # drop(ws);
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
/// The transport must bound blocking reads and writes during the opening
/// handshake. For sockets, set timeouts before handing the stream over.
pub fn connect_with<S: Read + Write>(
    mut stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(WebSocket<S>, Option<String>), Error> {
    let ClientOpening {
        connection,
        bytes,
        head_len,
        protocol,
    } = connect_handshake(&mut stream, host, path, handshake)?;
    let ws = WebSocket::from_upgraded(
        stream,
        bytes.get(head_len..).unwrap_or_default(),
        connection,
    );
    Ok((ws, protocol))
}

/// Opens a client upgrade over TCP with one absolute deadline.
/// The socket's original timeouts are restored after the handshake, even if
/// it fails. If the handshake fails, its error takes precedence over a
/// timeout restoration error.
///
/// # Errors
///
/// Returns an I/O timeout on expiry, or an error from [`connect_with`].
///
/// # Examples
///
/// See [`connect_with`].
pub fn connect_tcp_until(
    mut stream: std::net::TcpStream,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    deadline: Instant,
) -> Result<(WebSocket<std::net::TcpStream>, Option<String>), Error> {
    let ClientOpening {
        connection,
        bytes,
        head_len,
        protocol,
    } = tcp_opening(&mut stream, deadline, |opening| {
        connect_handshake(opening, host, path, handshake)
    })?;
    let ws = WebSocket::from_upgraded(
        stream,
        bytes.get(head_len..).unwrap_or_default(),
        connection,
    );
    Ok((ws, protocol))
}

struct ClientOpening {
    connection: Connection,
    bytes: Vec<u8>,
    head_len: usize,
    protocol: Option<String>,
}

fn connect_handshake<S: Read + Write>(
    stream: &mut S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<ClientOpening, Error> {
    let mut request = Vec::new();
    handshake.write_request(host, path, &mut request)?;
    stream.write_all(&request)?;
    stream.flush()?;
    let mut reader = HeadReader::new();
    let mut buf = Vec::new();
    loop {
        read_some(stream, &mut buf)?;
        if let Some((verified, len)) = reader.upgrade(handshake, &buf)? {
            // budget: max_head: a protocol this client offered
            let protocol = verified.protocol.map(String::from);
            return Ok(ClientOpening {
                connection: handshake.connection()?,
                bytes: buf,
                head_len: len,
                protocol,
            });
        }
    }
}

/// A WebSocket over a blocking stream.
///
/// # Examples
///
/// See the [module](self) and [`WebSocket::from_upgraded`].
pub struct WebSocket<S> {
    stream: S,
    connection: Connection,
    start: Instant,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    /// Why writing stopped. It stays: nothing is written after it.
    write_failed: Option<io::Error>,
    /// Why the echo of the peer's Close did not leave, until it is reported.
    unreported: Option<Error>,
    /// The peer's Close, until its echo is written.
    held: Option<Message>,
    ending: Ending,
    /// The stream took bytes it was not yet asked to flush.
    unflushed: bool,
    /// A timeout found while a message was being delivered.
    overdue: Option<WsError>,
    /// Bytes were read since the last tick.
    unticked: bool,
    /// The stream failed: nothing more is read or written.
    dead: bool,
}

impl<S> fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("connection", &self.connection)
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
        mut connection: Connection,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        // Starts the idle clock; nothing can be due yet.
        let _idle_tick = connection.on_time(Millis(0));
        connection.feed_all(leftover);
        let ending = Ending::new(connection.limits().close_search());
        Self {
            stream,
            connection,
            start: clock(),
            // budget: fixed: one clock handle
            clock: Box::new(clock),
            write_failed: None,
            unreported: None,
            held: None,
            ending,
            unflushed: false,
            overdue: None,
            unticked: false,
            dead: false,
        }
    }

    fn elapsed(&self) -> Duration {
        (self.clock)().saturating_duration_since(self.start)
    }

    /// Starts the deadline once the connection is no longer open, whoever
    /// ended it.
    fn watch(&mut self) {
        if self.connection.state() != State::Open {
            self.connection.start_ending(self.elapsed());
        }
    }

    fn expired(&self) -> bool {
        self.connection.ending_expired(self.elapsed())
    }

    /// What to report for `e`: the write that failed first, if one did.
    fn failure(&mut self, e: WsError) -> Error {
        match &self.write_failed {
            Some(first) => {
                self.connection.give_up(GiveUp::Transport);
                self.dead = true;
                Error::Io(again(first))
            }
            None => Error::Protocol(e),
        }
    }

    /// The peer did not answer this end's Close in time.
    fn timed_out(&mut self) -> Error {
        self.connection.give_up(GiveUp::CloseTimeout);
        self.dead = true;
        WsError::CloseTimeout.into()
    }

    /// Ticks the timers after a read; an expiry is written and returned. A
    /// failure to write is found again by whoever writes next.
    fn tick(&mut self, now: Duration) -> Result<(), Error> {
        let result = self.connection.tick(now);
        if !matches!(result, Ok(Tick::Nothing)) {
            drop(self.flush());
        }
        result.map(drop).map_err(Error::Protocol)
    }

    /// Reads until a message, Ping, Pong, or Close arrives. Pings are
    /// answered and a Close is echoed before this returns.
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
        wrap_close: impl FnOnce(Message) -> T,
    ) -> Result<T, Error> {
        if let Some(e) = self.overdue.take() {
            drop(self.flush());
            return Err(self.failure(e));
        }
        loop {
            if self.held.is_some() {
                return self.deliver_close().map(wrap_close);
            }
            self.watch();
            let late = self.expired();
            // The close search discards data, so it must leave the caller's buffer alone.
            let polled = if late {
                self.connection.poll_close_search()
            } else {
                poll_message(&mut self.connection)
            };
            match polled {
                Ok(Polled::Close(message)) => {
                    self.held = Some(message);
                    continue;
                }
                Ok(Polled::Discarded) => continue,
                Ok(Polled::Message(message)) => {
                    // An unfinished message may be overdue behind this one.
                    // The connection fails now; the caller hears of it next.
                    self.overdue = self.connection.check_progress(self.elapsed()).err();
                    // The Pong. A failure waits until what was received has
                    // been delivered, a timeout leaves it queued.
                    if self.connection.buffered_output() > 0 {
                        drop(self.flush());
                    }
                    return Ok(message);
                }
                Ok(Polled::Closed) => {
                    if self.dead {
                        return Err(Error::Closed);
                    }
                    if let Some(e) = self.unreported.take() {
                        self.dead = true;
                        return Err(e);
                    }
                    // A failure was told already: that its Close did not
                    // leave either is no news. A timeout can be retried.
                    return Err(match self.flush() {
                        Err(e) if e.is_timeout() => e,
                        _ => Error::Closed,
                    });
                }
                Ok(Polled::NeedInput) => {}
                Err(e) => {
                    // Asked first: the Close this failure queues may fail too,
                    // and that is no news.
                    let e = self.failure(e);
                    drop(self.flush());
                    return Err(e);
                }
            }
            if self.dead {
                return Err(Error::Closed);
            }
            if let Some(e) = &self.write_failed {
                self.connection.give_up(GiveUp::Transport);
                self.dead = true;
                return Err(Error::Io(again(e)));
            }
            // The last turn's flush may have met the deadline.
            let now = self.elapsed();
            let late = late || self.connection.ending_expired(now);
            if late && self.ending.exhausted() {
                return Err(self.timed_out());
            }
            // Ticked once for each read, after its bytes were parsed, and
            // never just because the caller came back: one that was slow is
            // not an idle peer, and what it missed is still in the stream.
            // Past the deadline the search has its own bound, and a frame that
            // is overdue may stand in front of the Close.
            if core::mem::take(&mut self.unticked) && !late {
                self.tick(now)?;
            }
            // Two ends that both wait to write get nowhere: what cannot be
            // written yet waits, and the read goes on.
            if !late {
                match self.flush() {
                    Err(e) if e.is_timeout() => {}
                    // It failed, or the deadline passed: that is looked at
                    // above.
                    Err(_) => continue,
                    Ok(()) => {}
                }
            }
            let buf = self.connection.read_buf();
            let read_len = if late {
                buf.len().min(self.ending.remaining())
            } else {
                buf.len()
            };
            match self.stream.read(&mut buf[..read_len]) {
                Ok(0) => self.connection.feed_eof(),
                Ok(n) => {
                    self.connection.commit(n);
                    self.unticked = true;
                    if late {
                        self.ending.searched(n);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if late {
                        self.ending.searched(0);
                    }
                }
                Err(e) if is_timeout(&e) => {
                    let now = self.elapsed();
                    if self.connection.ending_expired(now) {
                        return Err(self.timed_out());
                    }
                    self.tick(now)?;
                    return Err(Error::Io(e));
                }
                Err(e) => {
                    self.connection.start_ending(self.elapsed());
                    self.connection.give_up(GiveUp::Transport);
                    self.dead = true;
                    return Err(Error::Io(e));
                }
            }
        }
    }

    /// Returns the peer's Close once the echo is written, so that a caller
    /// may drop the stream when it sees it. Why it could not be written comes
    /// from the next read. Timeouts are the caller's to retry, up to the
    /// deadline.
    fn deliver_close(&mut self) -> Result<Message, Error> {
        match self.flush() {
            Err(e) if e.is_timeout() => return Err(e),
            result => self.unreported = result.err(),
        }
        self.held.take().ok_or(Error::Closed)
    }

    /// Writes what a send queued. One that was refused because the connection
    /// is closing is [`Error::Closed`].
    fn sent(&mut self, queued: Result<(), WsError>) -> Result<(), Error> {
        // Also for one that was refused: a Close may have been queued on the
        // connection itself.
        self.watch();
        queued.map_err(Error::refused)?;
        self.flush()
    }

    /// Sends a text message.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] after a Close, [`Error::Protocol`] for a send that
    /// is refused for another reason, [`Error::Io`].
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
        let queued = self.connection.send_text(text);
        self.sent(queued)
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
        let queued = self.connection.send_binary(data);
        self.sent(queued)
    }

    /// Sets the keepalive and timeout rules of the connection (see
    /// [`Keepalive`](crate::Keepalive)). Give the stream a read timeout too,
    /// so the timers tick while nothing arrives.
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
        self.connection = self.connection.with_keepalive(keepalive);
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
        let queued = self.connection.send(message);
        self.sent(queued)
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
        let queued = self.connection.send_ping(payload);
        self.sent(queued)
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
        let queued = self.connection.close(code, reason);
        self.sent(queued)
    }

    /// Completes the closing handshake, starting it with
    /// [`CloseCode::NORMAL`] if nobody has: reads and drops messages until the
    /// peer's Close. Then drop the stream, or shut it down: this type cannot,
    /// having only `Read + Write`.
    ///
    /// The close timeout ([`Keepalive`](crate::Keepalive), 5 s by default) is
    /// checked around reads, so it needs a read timeout on the stream, and a
    /// call again after each [`Error::is_timeout`]. The first error ends it.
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
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.connection.state() == State::Open && !self.dead {
            self.close(CloseCode::NORMAL, "")?;
        }
        loop {
            match self.read() {
                Ok(_) => {}
                Err(Error::Closed) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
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
        self.watch();
        if let Some(e) = &self.write_failed {
            if self.connection.state() == State::Closed {
                self.connection.give_up(GiveUp::Transport);
            }
            return Err(Error::Io(again(e)));
        }
        if self.dead {
            return Err(Error::Closed);
        }
        loop {
            let queued = self.connection.buffered_output() > 0;
            if self.expired() {
                self.connection.expire_transport();
                if queued || self.unflushed {
                    return Err(WsError::CloseTimeout.into());
                }
                return Ok(());
            }
            let result = if queued {
                match self.stream.write(self.connection.output()) {
                    Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => {
                        self.connection.advance_output(n);
                        self.unflushed = true;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                self.stream.flush()
            };
            match result {
                Ok(()) if queued => {}
                Ok(()) => {
                    self.unflushed = false;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !is_timeout(&e) {
                        self.write_failed = Some(again(&e));
                        self.connection.start_ending(self.elapsed());
                        if self.connection.state() == State::Closed {
                            self.connection.give_up(GiveUp::Transport);
                        }
                    }
                    return Err(Error::Io(e));
                }
            }
        }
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
        &self.connection
    }

    /// The connection, mutably, for example to send a fragmented message:
    /// what it queues leaves with the next call. After a Close queued here the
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
        &mut self.connection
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
