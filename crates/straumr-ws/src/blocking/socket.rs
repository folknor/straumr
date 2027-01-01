//! Public operations over the blocking pump.
use super::*;

impl<S: BoundedIo> fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("connection", &self.driver.phase.conn)
            .finish_non_exhaustive()
    }
}

impl<S: BoundedIo> WebSocket<S> {
    /// Continues on a stream whose handshake was done elsewhere, such as an
    /// HTTP server's upgrade: `leftover` are the bytes it read past the
    /// head, all of which are taken, and `connection` is
    /// [`Decision::into_connection`](crate::Decision::into_connection) or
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &leftover, Connection::server());
    /// assert_eq!(ws.read()?, Message::from("Hello"));
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn from_upgraded(stream: S, leftover: &[u8], connection: Connection) -> Self {
        let clock = SystemClock::shared().clone();
        Self::from_upgraded_with_clock(stream, leftover, connection, clock)
    }

    /// Continues an upgraded stream using a caller-supplied monotonic clock. If the stream has
    /// one, give that very handle: the stream sees that it is the same, and ends its waits
    /// exactly when a timer is due. With another clock a wait can end late, by as long as this
    /// thread is held up between two looks. It is only read, since the stream is what waits here.
    ///
    /// # Panics
    /// If the clock depends on an executor to advance.
    pub fn from_upgraded_with_clock(
        stream: S,
        leftover: &[u8],
        connection: Connection,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        assert!(
            straumr_host::BlockingClock::supports(clock.as_ref()),
            "a blocking WebSocket needs an independent clock"
        );
        Self::opened(stream, Session::new(connection, leftover), clock)
    }
    pub(crate) fn opened(
        stream: S,
        driver: Session,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        Self {
            stream,
            start: crate::driver::epoch::Epoch::new(
                &driver.phase.conn,
                straumr_base::time::now(clock.as_ref()),
            ),
            driver,
            clock,
        }
    }
}

impl<S: BoundedIo> WebSocket<S> {
    /// Reads until a message, Ping, Pong, or Close arrives. A Ping queues
    /// its Pong immediately. If writing it would block, the Ping is still
    /// returned and the next read or flush resumes the write. A Close
    /// waits for its echo or the end of the connection.
    ///
    /// Messages of this end that are not out yet go on meanwhile, see
    /// [Timeouts](crate::blocking#timeouts).
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] once the closing handshake is complete;
    /// [`Error::Protocol`] when the connection failed (its Close frame was
    /// written if it could be) or a timeout of the
    /// [`Keepalive`] passed; [`Error::Io`], after which the
    /// connection is gone unless [`Error::interruption`] says how to resume.
    ///
    /// # Examples
    ///
    /// See [`from_upgraded`](Self::from_upgraded).
    pub fn read(&mut self) -> Result<Message, Error> {
        self.receive(Session::message)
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &leftover, Connection::server());
    /// let mut buf = Vec::new();
    /// assert_eq!(ws.read_into(&mut buf)?, Received::Data(MessageKind::Text));
    /// assert_eq!(buf, b"Hello");
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn read_into(&mut self, into: &mut Vec<u8>) -> Result<Received, Error> {
        self.receive(|pump, now, attempts| pump.receive_into(now, attempts, into))
    }

    fn receive<T>(
        &mut self,
        receive: impl FnMut(&mut Session, Moment, &mut Attempts<true>) -> Suspension<T>,
    ) -> Result<T, Error> {
        let mut turn = Attempts::blocking(self.stream.bounded());
        let message = self.pump(&mut turn, receive)?;
        // Automatic replies are best effort. A write failure stays in the
        // driver, and cannot take back a message already delivered. Nor does it
        // wait once more for output that is known to be stuck.
        if self.driver.phase.conn.buffered_output() > 0 {
            let mut reply = || drop(self.pump(&mut Attempts::reply(), Session::drain));
            let stuck = turn.stalled();
            if stuck
                .and_then(|no_room| without_waiting(&no_room, &mut reply))
                .is_none()
            {
                reply();
            }
        }
        Ok(message)
    }

    fn enqueue(
        &mut self,
        send: impl FnOnce(&mut Connection) -> Result<(), crate::engine::SendRefusal>,
    ) -> Result<(), Error> {
        let now = self.elapsed();
        self.driver.sendable(now)?;
        send(&mut self.driver.phase.conn).map_err(Error::from)
    }

    /// Queue a message without flushing. A Close starts its timer immediately.
    ///
    /// # Errors
    ///
    /// As [`Self::send`] at admission, before transport I/O.
    pub fn feed<'a>(&mut self, item: impl Into<crate::engine::Outgoing<'a>>) -> Result<(), Error> {
        let item = item.into();
        self.enqueue(|conn| conn.send(item))
    }

    fn queue(
        &mut self,
        send: impl FnOnce(&mut Connection) -> Result<(), crate::engine::SendRefusal>,
    ) -> Result<(), Error> {
        self.enqueue(send)?;
        self.pump(
            &mut Attempts::blocking(self.stream.bounded()),
            Session::drain,
        )
    }

    /// Sends a text message.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] after a Close, [`Error::Send`] for a send that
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
    /// ws.set_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(60)));
    /// assert!(ws.connection().is_open());
    /// ```
    pub fn set_keepalive(&mut self, keepalive: Keepalive) {
        let now = self.elapsed();
        self.driver.phase.conn.set_keepalive(keepalive, now);
    }

    /// Send a message, a prepared broadcast or a fragment.
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// See the [module](crate::blocking).
    pub fn send<'a>(&mut self, item: impl Into<crate::engine::Outgoing<'a>>) -> Result<(), Error> {
        self.feed(item)?;
        self.pump(
            &mut Attempts::blocking(self.stream.bounded()),
            Session::drain,
        )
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
    /// ws.ping(b"t")?;
    /// assert_eq!(ws.get_ref().get_ref(), &[0x89, 0x01, b't']);
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn ping(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.queue(|conn| conn.send_ping(payload))
    }

    /// Starts the closing handshake with a [`CloseCode`](crate::CloseCode), or with a
    /// [`CloseFrame`](crate::CloseFrame) to give a reason as well. Complete it with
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
    /// ws.close(CloseCode::NORMAL)?;
    /// assert_eq!(ws.get_ref().get_ref(), &[0x88, 0x02, 0x03, 0xE8]);
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    pub fn close<'a>(
        &mut self,
        frame: impl Into<crate::engine::CloseFrame<'a>>,
    ) -> Result<(), Error> {
        let frame = frame.into();
        self.driver.sendable(self.elapsed())?;
        self.pump(
            &mut Attempts::blocking(self.stream.bounded()),
            |driver, now, turn| driver.close(now, turn, frame),
        )
    }

    /// Completes the closing handshake, starting it with
    /// [`CloseCode::NORMAL`](crate::CloseCode::NORMAL) if nobody has: reads and drops messages until the
    /// peer's Close. The stream is still there after that. [`shutdown`](Self::shutdown) for a
    /// [`Punctual`] one, and [`shutdown_with`](Self::shutdown_with) for any other, do this and
    /// then end the stream.
    ///
    /// It lasts for the close timeout at most
    /// ([`Keepalive::DEFAULT_CLOSE_TIMEOUT`] by default),
    /// see [Timers](crate::blocking#timers). If the stream has a timeout of its own, call this again after
    /// each [`Error::is_timeout`] or deferral. The first other error ends it.
    ///
    /// Nothing is read before this end's Close is written, or the close
    /// timeout has passed. If the peer may be waiting for room itself, with
    /// a message that nobody takes, call [`read`](Self::read) until it
    /// returns the Close: that reads on while a write would block, and goes on with the
    /// write when it can. That takes the right transport, see [Timeouts](crate::blocking#timeouts).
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &close, Connection::server());
    /// ws.finish()?;
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    // This takes any stream, and says what that means for the time. A sealed trait in place of
    // `Read + Write` would shut out those that keep to the timers and are not of this crate, and
    // `BoundedIo` is a promise that nobody checks. It is asked for only where a stream that breaks
    // it would be read in vain, see `BoundedIo`.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.pump(
            &mut Attempts::blocking(self.stream.bounded()),
            Session::handshake,
        )
    }

    /// As [`shutdown`](Self::shutdown) for a stream that is not [`Punctual`]. `end_output` ends
    /// its output, of every layer: over TLS with a `close_notify`, and then that of the socket. The
    /// second argument specifies how to check a disconnected buffered transport.
    ///
    /// Even after a failed write, the driver can call `end_output` if there are
    /// no unflushed bytes. The earlier failure takes precedence.
    ///
    /// After an [`Interrupted`](io::ErrorKind::Interrupted) `end_output` is called again while
    /// there is time and a turn of attempts remains. On deferral, call this again.
    /// A [`WouldBlock`](io::ErrorKind::WouldBlock) of the stream's own timeout is
    /// returned, and the next call of this goes on, perhaps with another closure. So the stream has
    /// to know how far it got, and not the closure. Any other error is final. The close timeout can
    /// end no wait of a stream that does not take part, see [Timers](crate::blocking#timers).
    ///
    /// # Errors
    ///
    /// As [`shutdown`](Self::shutdown). So a peer that has left is no error behind a complete closing
    /// handshake, and the kinds [`ConnectionReset`](io::ErrorKind::ConnectionReset),
    /// [`BrokenPipe`](io::ErrorKind::BrokenPipe) and [`NotConnected`](io::ErrorKind::NotConnected)
    /// of `end_output` are taken for that then, and so is a
    /// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) that has a code of the system.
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
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(stream), &[], Connection::server());
    /// ws.shutdown_with(|stream, _| stream.shutdown(Shutdown::Write))?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown_with(
        &mut self,
        mut end_output: impl FnMut(&mut S, straumr_host::stream::Confirmation) -> io::Result<()>,
    ) -> Result<(), Error> {
        self.pump_to_the_end(
            &mut Attempts::blocking(self.stream.bounded()),
            Session::finish,
            |stream, goodbye| end_output(stream, goodbye.confirmation()),
        )
    }

    /// Writes everything queued and flushes the stream.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]; a stream that accepts no bytes is `WriteZero`. After a
    /// timeout, what is left stays queued and the next call goes on from
    /// there. [`crate::WsError::CloseTimeout`] when something is left and the close
    /// timeout has passed; [`Error::Closed`] once a read has found the stream
    /// broken.
    ///
    /// # Examples
    ///
    /// See [`send_text`](Self::send_text).
    pub fn flush(&mut self) -> Result<(), Error> {
        self.pump(
            &mut Attempts::blocking(self.stream.bounded()),
            Session::flush,
        )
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
    /// no error. Once both Closes are through, the peer may reset
    /// the connection or leave without a TLS `close_notify`. That says
    /// nothing about whether it had read all: an application that has to know needs an answer in
    /// its own protocol. If the stream has a
    /// timeout of its own, call this again after each [`Error::is_timeout`] or deferral. Any other error is
    /// the end, and is told once, with the output ended if it could be.
    ///
    /// It can follow [`close`](Self::close), [`finish`](Self::finish), and a
    /// [`read`](Self::read) that has given the peer's Close or an error. What `finish` says of a
    /// peer that waits for room itself is true here too.
    ///
    /// # Errors
    ///
    /// As [`finish`](Self::finish), and [`Error::Io`] or
    /// [`crate::WsError::CloseTimeout`] if the output could not be ended.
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
    /// let mut ws = blocking::connect(TimedSocket::new(TcpStream::connect(&addr)?)?, straumr_ws::Destination::new(&addr, "/")?)?;
    /// ws.send_text("last words")?;
    /// ws.shutdown()?;
    /// # server.join().unwrap();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.pump_to_the_end(
            &mut Attempts::blocking(self.stream.bounded()),
            Session::finish,
            |stream, handshake_done| {
                let said = stream.say_goodbye(handshake_done.confirmation());
                if let Err(e) = &said {
                    match after_write(e) {
                        // It is said again, which the socket has to be open for.
                        AfterWrite::Interrupted | AfterWrite::NoRoom | AfterWrite::Deferred => {
                            return said;
                        }
                        AfterWrite::Final => {}
                    }
                }
                // Also behind a goodbye that failed: the peer is to hear of the end at least.
                said.and(
                    stream
                        .shut_output()
                        .and_then(straumr_host::stream::WriteEnd::reported),
                )
            },
        )
    }
}

impl<S: BoundedIo> WebSocket<S> {
    /// The connection, for its state, counters, and limits.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
    /// assert!(ws.connection().is_open());
    /// ```
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.driver.phase.conn
    }

    /// Free idle connection buffers without changing the driver state.
    pub fn release_memory(&mut self) {
        self.driver.phase.conn.release_memory();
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

    /// The stream, mutably (to set timeouts). Direct reads, writes or seeks
    /// bypass framing and invalidate the driver's delivery and flush guarantees.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use straumr_ws::{Connection, blocking::WebSocket};
    ///
    /// let mut ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(Vec::new())), &[], Connection::server());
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
    /// let ws = WebSocket::from_upgraded(straumr_ws::blocking::Untimed(Cursor::new(vec![1])), &[], Connection::server());
    /// assert_eq!(ws.into_inner().0.into_inner(), [1]);
    /// ```
    pub fn into_inner(self) -> S {
        self.stream
    }
}
