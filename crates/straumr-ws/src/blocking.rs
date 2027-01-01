//! A blocking adapter over any `Read + Write` stream: a
//! `TcpStream`, a TLS stream, an in-memory pipe. It drives the sans-IO
//! [`Connection`] for you, the way a `std::net` program expects.
//!
//! ```
//! use std::{net::{TcpListener, TcpStream}, thread};
//! use straumr_ws::{CloseCode, Destination, Error, Message, blocking::{self, TimedSocket}};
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
//! let addr = addr.to_string();
//! let mut ws = blocking::connect(stream, Destination::new(&addr, "/")?)?;
//! ws.send_text("hello")?;
//! assert_eq!(ws.read()?, Message::Text("hello".into()));
//! ws.close(CloseCode::NORMAL)?;
//! // The peer's answer, then the end of the closing handshake.
//! assert_eq!(ws.read()?, Message::Close(Some(straumr_ws::OwnedCloseFrame::new(CloseCode::NORMAL,"").unwrap())));
//! assert!(matches!(ws.read(), Err(Error::Closed)));
//! // The end of the stream. By itself this does all of the above as well.
//! ws.shutdown()?;
//! server.join().expect("server thread")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A read returning `WouldBlock` or `TimedOut` releases unused connection
//! buffers. The client retains its masking batch across these reads. Call
//! [`WebSocket::release_memory`] to free it too.
//!
//! ## Timeouts
//!
//! If all attempts were interrupted or put off, [`crate::InterruptionCause::Deferred`]
//! identifies the error. It carries no timeout. Give control back and use
//! [`Error::interruption`] to resume an open connection on a later turn.
//! An opening consumes its stream. A deferral ends it, with a timeout
//! if its deadline has passed.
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
//! Apart from deferral, a write error other than `WouldBlock` ends the connection.
//! This includes `TimedOut`. The timeout is then the source of a `ConnectionAborted`. That is what
//! a socket on Windows does. There it can fail for good after the timeout of a
//! read as well, although that looks like one to go on from. On Unix a `TimedOut` of the
//! system itself is a dead connection, which ends a read too. Nor do the timeouts of a
//! socket hold on Linux if signals come more often than they pass: a call that is
//! interrupted is made again, with the whole timeout, in the opening handshake as well.
//! On an open WebSocket, a whole turn of interrupted reads returns a deferral.
//!
//! So put a socket that has timeouts into a [`TimedSocket`], with a blocking
//! `straumr_tls::TlsStream` over that if there is one. Its timeouts hold, and it survives
//! them. A read whose timeout passes also says that no message had come, which the
//! [`Keepalive`] goes by. TLS sends before it reads, and only over a
//! `TimedSocket`, or a transport with `straumr_host::stream::transport::TransportWaits`, does it look for input if there is no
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
//! how with `straumr_host::stream::transport::TransportWaits::no_input`. If it has `TransportWaits` and does not say how, the call gives a timeout as soon as
//! nothing can go on. Over a stream without any of that, such as a bare `TcpStream`, the call
//! waits for input alone, and a peer that says nothing until it has the whole message waits as well:
//! there a write timeout needs a read timeout beside it, and a [`flush`](WebSocket::flush) or
//! another read after each.
//!
//! ## Timers
//!
//! The [`Keepalive`], the time to close and the
//! [write timeout](crate::ConnectionOptions::with_write_timeout) run while a call waits. A
//! [`read`](WebSocket::read) sends its Pings and goes on waiting, and none of them needs a timeout
//! on the stream. A read timeout is for a call that is to return before anything comes. A Ping
//! that goes out does not start it over. Bytes that come do, also if they are no message yet.
//!
//! That takes a stream that asks how long it may wait: a `TimedSocket`, also under a blocking
//! `TlsStream`, the stream of `dial`, an upgraded one of `straumr-server` that was taken over, and
//! any with `straumr_host::stream::transport::TransportWaits` that asks `TransportWaits::until`. **Nothing can interrupt a call of any other stream**, such as a bare
//! `TcpStream`. There the timers are looked at between the calls, so give it a read timeout and a
//! write timeout, and call `read` again after each. Allow for them in the
//! [idle timeout](crate::Keepalive::with_idle_timeout).
//!
//! The opening handshake has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), or the time given to
//! [`accept_until`] and [`connect_until`]. Use [`Untimed`] for a client stream whose
//! waits can only be stopped by the stream itself.
//!
//! An upgraded stream of `straumr-server` ends a read early when its server stops. That is an
//! [`crate::InterruptionCause::Recalled`]. [`Error::is_timeout`] also holds for it.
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
//! Close, within its [search](crate::ConnectionOptions::with_close_search). A stream that cannot be
//! interrupted, see [Timers](self#timers), can go on waiting past it.
//!
//! Messages leave in order. A Close queued behind data that the peer does
//! not read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written may still hold what the peer said, and why it left, or that can
//! be on its way. So [`read`](WebSocket::read) goes on for up to a second from the first time that it
//! needs input after that, and never past the close timeout, with everything that comes. Then it
//! gives the failure. The stream must report [`BoundedIo::bounded`]. A stream
//! without this guarantee is never read again after the loss, since
//! that could wait for ever: what was already received is delivered, then the failure.
//! [`finish`](WebSocket::finish) and `shutdown` do not wait for an answer.
//!
//! If the stream or the clock panics, the panic goes on in the call that ran into it, and the
//! connection is over: nothing more is read or written, and later calls give an [`Error::Io`].
//!
//! ## Replies
//!
//! [`read`](WebSocket::read) writes the automatic replies (a Pong, the Close
//! echo). A peer that does not read makes that write wait, as any write
//! does: give the connection a [write timeout](crate::ConnectionOptions::with_write_timeout) if the peer
//! is not trusted. A reply
//! that cannot be written never costs a message already received.

use std::{
    fmt, io,
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};

use straumr_base::time::Clock;
pub use straumr_host::socket::{Socket, TimedSocket};
use straumr_host::{
    SystemClock,
    stream::{
        AfterWrite, Bound, BoundedIo, Exchanged, Operation, Step as Next, after_write, exchange,
        read_past_loss, read_until_loss, without_waiting,
    },
};

use crate::driver::{
    Attempts, Error, Goodbye, OutputOp, ReadFeedback, ReadPlan, Request, Session, Step, Suspension,
};
use crate::engine::{Connection, Keepalive, Message, Received};
use crate::opening::client::ClientHandshake;
use crate::opening::server::AcceptPolicy;

#[cfg(feature = "dial")]
pub use crate::dial::blocking::{Blocking, Dialled, dial};

mod port;
mod pump;
pub use port::Untimed;
mod handshake;
pub use handshake::{accept, accept_until, accept_with, connect, connect_until, connect_with};

pub use straumr_host::stream::Punctual;

/// A WebSocket over a blocking stream.
///
/// # Examples
///
/// See the [module](self) and [`WebSocket::from_upgraded`].
pub struct WebSocket<S: BoundedIo> {
    stream: S,
    driver: Session,
    start: crate::driver::epoch::Epoch,
    clock: Arc<dyn Clock>,
}

/// The reads and the writes of one call.
#[derive(Default)]
struct Operations {
    /// Consecutive interruptions from a caller-supplied blocking stream.
    interruptions: straumr_host::stream::Budget,
    read: Operation,
    write: Operation,
}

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
        let clock = Arc::clone(SystemClock::shared());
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
        clock: Arc<dyn Clock>,
    ) -> Self {
        assert!(
            straumr_host::BlockingClock::supports(clock.as_ref()),
            "a blocking WebSocket needs an independent clock"
        );
        Self::opened(stream, Session::new(connection, leftover), clock)
    }
    pub(crate) fn opened(stream: S, driver: Session, clock: Arc<dyn Clock>) -> Self {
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

    fn bound(&self, limit: Option<crate::driver::Limit>) -> Option<Bound> {
        let limit = limit?;
        Some(Bound {
            cutoff: straumr_base::time::Cutoff::from_engine(
                Arc::clone(&self.clock),
                self.start
                    .deadline(Duration::from_millis(limit.at.as_u64())),
            ),
            write: limit.write,
            transport: straumr_host::stream::TransportTimeout::Keep,
        })
    }

    fn elapsed(&self) -> Duration {
        self.start
            .elapsed(straumr_base::time::now(self.clock.as_ref()))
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
        receive: impl FnMut(&mut Session, Duration, &mut Attempts<true>) -> Suspension<T>,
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
    /// See the [module](self).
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
    /// see [Timers](self#timers). If the stream has a timeout of its own, call this again after
    /// each [`Error::is_timeout`] or deferral. The first other error ends it.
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
    /// end no wait of a stream that does not take part, see [Timers](self#timers).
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

#[test]
fn blocking_read_returns_after_a_turn_of_interruptions() {
    #[derive(Default)]
    struct Cuts(usize);
    impl Read for Cuts {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            assert!(self.0 <= straumr_host::stream::Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        }
    }
    impl Write for Cuts {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("no message")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut ws = WebSocket::from_upgraded(Untimed(Cuts::default()), &[], Connection::server());
    let error = ws.read().unwrap_err();
    assert_eq!(
        error.interruption(),
        Some(crate::Interruption {
            resume: crate::driver::Resume::RetryRead,
            cause: crate::driver::InterruptionCause::Deferred
        })
    );
    assert!(matches!(error, Error::Io(e) if matches!(after_write(&e), AfterWrite::Deferred)));
    assert_eq!(ws.get_ref().0.0, straumr_host::stream::Budget::LIMIT);
}

/// While its output is stuck too. The deferral needs no mark: it ends the call with its timeouts,
/// and nothing in it makes the read again.
#[test]
fn a_deferral_between_both_directions_ends_the_call() {
    struct Stuck(straumr_host::stream::transport::TransportWaits, usize);
    impl Read for Stuck {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            assert!(self.1 <= straumr_host::stream::Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        }
    }
    impl Write for Stuck {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.no_room())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl BoundedIo for Stuck {
        fn bounded(&self) -> bool {
            true
        }
    }
    let stream = Stuck(
        straumr_host::stream::transport::TransportWaits::default(),
        0,
    );
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    ws.feed(Message::from("x")).unwrap();
    for _ in 0..2 {
        ws.get_mut().1 = 0;
        let error = ws.read().unwrap_err();
        assert_eq!(
            error.interruption().map(|why| why.cause),
            Some(crate::driver::InterruptionCause::Deferred)
        );
        assert_eq!(ws.get_ref().1, straumr_host::stream::Budget::LIMIT);
    }
}

#[test]
fn interrupted_output_yields_without_losing_the_frame() {
    use straumr_host::stream::Budget;
    struct Cuts {
        flush: bool,
        calls: usize,
        resume: bool,
        sent: Vec<u8>,
    }
    impl Cuts {
        fn cut(&mut self) -> io::Result<()> {
            if self.resume {
                return Ok(());
            }
            self.calls += 1;
            assert!(self.calls <= Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        }
    }
    impl Read for Cuts {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
    impl Write for Cuts {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !self.flush {
                self.cut()?;
            }
            self.sent.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.flush { self.cut() } else { Ok(()) }
        }
    }
    for flush in [false, true] {
        let stream = Cuts {
            flush,
            calls: 0,
            resume: false,
            sent: Vec::new(),
        };
        let mut ws = WebSocket::from_upgraded(Untimed(stream), &[], Connection::server());
        let error = ws.send_text("x").unwrap_err();
        assert_eq!(
            error.interruption(),
            Some(crate::Interruption {
                resume: crate::driver::Resume::FlushAccepted,
                cause: crate::driver::InterruptionCause::Deferred
            })
        );
        assert!(matches!(error, Error::Io(e) if matches!(after_write(&e), AfterWrite::Deferred)));
        assert_eq!(ws.get_ref().calls, Budget::LIMIT);
        assert_eq!(ws.get_ref().sent.len(), if flush { 3 } else { 0 });
        ws.get_mut().calls = 0;
        assert!(matches!(
            ws.both_ways(
                &mut Attempts::blocking(false),
                straumr_host::stream::Look::BothWays
            ),
            Next::Interrupted
        ));
        ws.get_mut().resume = true;
        ws.flush().unwrap();
        assert_eq!(ws.get_ref().sent, [0x81, 1, b'x']);
    }
}

#[test]
fn interrupted_end_of_output_can_be_resumed() {
    let close = [0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8];
    let stream = io::Cursor::new(Vec::new());
    let mut ws = WebSocket::from_upgraded(Untimed(stream), &close, Connection::server());
    let mut calls = 0;
    let error = ws
        .shutdown_with(|_, _| {
            calls += 1;
            assert!(calls <= straumr_host::stream::Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        })
        .unwrap_err();
    assert_eq!(calls, straumr_host::stream::Budget::LIMIT);
    assert_eq!(
        error.interruption(),
        Some(crate::Interruption {
            resume: crate::driver::Resume::Teardown,
            cause: crate::driver::InterruptionCause::Deferred
        })
    );
    ws.shutdown_with(|_, _| Ok(())).unwrap();
}
