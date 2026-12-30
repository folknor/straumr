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
//! read as well, although that looks like one to go on from. Nor do the timeouts of a
//! socket hold on Linux if signals come more often than they pass: a call that is
//! interrupted is made again, with the whole timeout, in the opening handshake as well.
//! On an open WebSocket, a whole turn of interrupted reads returns a deferral.
//!
//! So put a socket that has timeouts into a [`TimedSocket`], with a blocking
//! `straumr_tls::TlsStream` over that if there is one. Its timeouts hold, and it survives
//! them. A read whose timeout passes also says that no message had come, which the
//! [`Keepalive`] goes by. TLS sends before it reads, and only over a
//! `TimedSocket`, or a transport with `straumr_time::TransportWaits`, does it look for input if there is no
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
//! how with `straumr_time::TransportWaits::no_input`. If it has `TransportWaits` and does not say how, the call gives a timeout as soon as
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
//! any with `straumr_time::TransportWaits` that asks `TransportWaits::until`. **Nothing can interrupt a call of any other stream**, such as a bare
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
//! Close, within [`Limits::close_search`](crate::Limits::close_search). A stream that cannot be
//! interrupted, see [Timers](self#timers), can go on waiting past it.
//!
//! Messages leave in order. A Close queued behind data that the peer does
//! not read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written may still hold what the peer said, and why it left, or that can
//! be on its way. So [`read`](WebSocket::read) goes on for up to a second from the first time that it
//! needs input after that, and never past the close timeout, with everything that comes. Then it
//! gives the failure. That takes a stream which keeps to the time: any that [`accept`], [`connect`]
//! or `dial` was given, and any other [`BoundedIo`] after
//! [`with_bounded_reads`](WebSocket::with_bounded_reads). Any other stream is not read again, since
//! that could wait for ever: what was already received is delivered, then the failure.
//! [`finish`](WebSocket::finish) and `shutdown` do not wait for an answer.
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
    task::Poll,
    time::Duration,
};

use straumr_time::{
    Bound, BoundedIo, Clock, Deadline, Exchanged, Operation, Step as Next, SystemClock, exchange,
    read_past_loss, read_until_loss, without_waiting,
};
pub use straumr_time::{Socket, TimedSocket};

use crate::{
    AcceptPolicy, ClientHandshake, Connection,
    close::CloseCode,
    driver::{Attempts, OutputOp, Pump, ReadFeedback, ReadPlan, Request, Step, Suspension},
    error::Error,
    keepalive::Keepalive,
    message::{Message, Received},
};

#[cfg(feature = "dial")]
pub use crate::dial::blocking::{Stream, dial};

mod handshake;
pub use handshake::{
    accept, accept_until, accept_with, connect, connect_over, connect_until, connect_with,
};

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
pub trait Punctual: BoundedIo + Sealed {}
pub(crate) use sealed::Sealed;
mod sealed {
    use super::{Read, Socket, TimedSocket, io};

    pub trait Sealed {
        /// Ends the output of each TLS layer. After a `WouldBlock` it can be called again.
        fn say_goodbye(&mut self, handshake_done: bool) -> io::Result<()>;
        /// Ends that of the socket.
        fn shut_output(&self) -> io::Result<()>;
        /// Reads from the socket itself, past any TLS, which is of no use after that.
        fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize>;
    }

    impl<S: Socket> Sealed for TimedSocket<S> {
        fn say_goodbye(&mut self, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn shut_output(&self) -> io::Result<()> {
            match self.shutdown(std::net::Shutdown::Write) {
                // A raw socket has no buffered layer left to flush.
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
        fn say_goodbye(&mut self, handshake_done: bool) -> io::Result<()> {
            self.close()?;
            self.get_mut().say_goodbye(handshake_done)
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

/// A WebSocket over a blocking stream.
///
/// # Examples
///
/// See the [module](self) and [`WebSocket::from_upgraded`].
pub struct WebSocket<S> {
    stream: S,
    driver: Pump,
    start: crate::keepalive::Epoch,
    clock: Arc<dyn Clock>,
    /// Asks the stream whether a read of it ends in time. Without this it is taken to wait for
    /// ever.
    bounded: Option<fn(&S) -> bool>,
}

/// The reads and the writes of one call.
#[derive(Default)]
struct Operations {
    /// Consecutive interruptions from a caller-supplied blocking stream.
    interruptions: straumr_time::Budget,
    read: Operation,
    write: Operation,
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
            straumr_time::BlockingClock::supports(clock.as_ref()),
            "a blocking WebSocket needs an independent clock"
        );
        Self {
            stream,
            start: crate::keepalive::Epoch::new(&connection, straumr_time::now(clock.as_ref())),
            driver: Pump::new(connection, leftover),

            clock,
            bounded: None,
        }
    }

    /// Has [`read`](Self::read) wait a second for what the peer still says once the stream can send
    /// nothing any more: see [The end](self#the-end). [`accept`], [`connect`] and `dial` turn it on
    /// by themselves. It is for a stream that was upgraded elsewhere, such as those of
    /// `straumr-server`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::{TcpListener, TcpStream};
    /// use straumr_ws::{Connection, blocking::{TimedSocket, WebSocket}};
    ///
    /// # let listener = TcpListener::bind("127.0.0.1:0")?;
    /// # let _peer = TcpStream::connect(listener.local_addr()?)?;
    /// let stream = TimedSocket::new(listener.accept()?.0)?;
    /// let ws = WebSocket::from_upgraded(stream, &[], Connection::server()).with_bounded_reads();
    /// # assert!(ws.connection().is_open());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn with_bounded_reads(mut self) -> Self
    where
        S: BoundedIo,
    {
        self.bounded = Some(S::bounded);
        self
    }

    /// Asked each time, since the stream can change, also by way of [`get_mut`](Self::get_mut).
    fn is_bounded(&self) -> bool {
        self.bounded.is_some_and(|bounded| bounded(&self.stream))
    }

    fn elapsed(&self) -> Duration {
        self.start.elapsed(straumr_time::now(self.clock.as_ref()))
    }

    fn pump<T>(
        &mut self,
        turn: &mut Attempts,
        step: impl FnMut(&mut Pump, Duration, &mut Attempts) -> Suspension<T>,
    ) -> Result<T, Error> {
        self.pump_to_the_end(turn, step, |_, _| {
            unreachable!("only `shutdown` ends the stream")
        })
    }

    /// As `pump`, with a way to end the output of the stream.
    fn pump_to_the_end<T>(
        &mut self,
        turn: &mut Attempts,
        mut step: impl FnMut(&mut Pump, Duration, &mut Attempts) -> Suspension<T>,
        mut end_output: impl FnMut(&mut S, bool) -> io::Result<()>,
    ) -> Result<T, Error> {
        let mut calls = Operations::default();
        loop {
            let now = self.elapsed();
            turn.set_bounded(self.is_bounded());
            match Step::from(step(&mut self.driver, now, turn)) {
                Step::Done(result) => return result,
                Step::Need(Request::Output(OutputOp::Write)) => {
                    let result = self.put_out(&mut calls, turn, now, |stream, conn| {
                        stream.write(conn.output())
                    });
                    let result = resume_output(turn, crate::IoOperation::Write, result)?;
                    self.driver.wrote(self.elapsed(), turn, result);
                }
                Step::Need(Request::Output(OutputOp::Flush)) => {
                    let result = self.put_out(&mut calls, turn, now, |stream, _| stream.flush());
                    let result = resume_output(turn, crate::IoOperation::Flush, result)?;
                    self.driver.flushed(self.elapsed(), turn, result);
                }
                Step::Need(Request::Read(plan @ (ReadPlan::Frame | ReadPlan::Search(_)))) => {
                    let bound = self.bound(turn, now, straumr_time::Way::Read);
                    let result = calls
                        .read
                        .within(bound, || self.take_in(turn, plan.max()))
                        .unwrap_or_else(ReadFeedback::Failed);
                    let result = self.unless_due(&mut calls, result);
                    self.heard(turn, plan, result)?;
                }
                Step::Need(Request::Read(ReadPlan::Discard)) => {
                    let bound = self.bound(turn, now, straumr_time::Way::Read);
                    let mut chunk = [0; crate::tuning::STACK_READ];
                    let read = calls.read.within_io(bound, || {
                        straumr_base::Transfer::Read
                            .count(chunk.len(), self.stream.read(&mut chunk))
                    });
                    let result = self.unless_due(&mut calls, ReadFeedback::of(read));
                    self.heard(turn, ReadPlan::Discard, result)?;
                }
                Step::Need(Request::Shutdown) => {
                    let bound = self.bound(turn, now, straumr_time::Way::Read);
                    let bound = bound.map(|bound| Bound {
                        write: straumr_time::WritePolicy::FinalAttempt,
                        ..bound
                    });
                    let result = calls.write.within_io(bound, || {
                        end_output(&mut self.stream, self.driver.conn.handshake_done())
                    });
                    let result = calls.interruptions.observe(result);
                    let result = resume_output(turn, crate::IoOperation::Shutdown, result)?;
                    turn.cut = result.as_ref().is_err_and(|e| calls.write.resume_paced(e));
                    turn.shutdown = Some(Poll::Ready(result));
                }
                Step::Need(Request::Wait(_)) => self.exchange(&mut calls, turn, now)?,
            }
        }
    }

    /// What a read came to, for the driver. Every read comes by here, for the one that says
    /// nothing of the peer and is the caller's alone.
    fn heard(
        &mut self,
        turn: &mut Attempts,
        plan: ReadPlan,
        read: ReadFeedback,
    ) -> Result<(), Error> {
        let read = match read {
            ReadFeedback::Failed(error) if read_interrupted(&error) => {
                return Err(turn.interrupted(crate::IoOperation::Read, error));
            }
            other => other,
        };
        self.driver.read(self.elapsed(), turn, plan, read);
        Ok(())
    }

    /// Until when the next call of the stream may wait, for the timers of the connection.
    fn bound(&self, turn: &Attempts, now: Duration, way: straumr_time::Way) -> Option<Bound> {
        let limit = self.driver.limit(now, turn, way)?;
        let at = Duration::from_millis(limit.at.as_u64());
        Some(Bound {
            cutoff: straumr_time::Cutoff::from_engine(
                Arc::clone(&self.clock),
                self.start.deadline(at),
            ),
            write: limit.write,
            transport: straumr_time::TransportTimeout::Keep,
        })
    }

    /// One write or flush, begun at `now`.
    fn put_out<T>(
        &mut self,
        calls: &mut Operations,
        turn: &mut Attempts,
        now: Duration,
        call: impl FnOnce(&mut S, &mut Connection) -> io::Result<T>,
    ) -> io::Result<T> {
        let bound = self.bound(turn, now, straumr_time::Way::Write);
        (turn.begun, turn.cut) = (now, false);
        let result = calls
            .write
            .within_io(bound, || call(&mut self.stream, &mut self.driver.conn));
        if let Err(error) = &result {
            turn.cut = calls.write.resume_paced(error);
        }
        calls.interruptions.observe(result)
    }

    /// Tells the time of a timer from a timeout of the stream, and has the next read go on with that
    /// if this one was not over.
    fn unless_due(&self, calls: &mut Operations, read: ReadFeedback) -> ReadFeedback {
        if matches!(&read, ReadFeedback::Failed(e) if e.kind() == io::ErrorKind::Interrupted) {
            if let Err(error) = calls.interruptions.retry() {
                return ReadFeedback::Failed(error);
            }
        } else {
            calls.interruptions = straumr_time::Budget::default();
        }
        match read {
            ReadFeedback::Timeout(error) if calls.read.resume_paced(&error) => {
                ReadFeedback::Due(error)
            }
            ReadFeedback::News(error) => {
                calls.read.resume(&error);
                ReadFeedback::News(error)
            }
            read => read,
        }
    }

    /// One read of the stream. What it says of the output is seen to here, before anybody can
    /// take the read for silence.
    fn take_in(&mut self, turn: &mut Attempts, max: Option<usize>) -> ReadFeedback {
        let bounded = self.is_bounded();
        let known = self.driver.conn.write_failure().is_some();
        let buf = self.driver.conn.read_buf();
        if buf.is_empty() {
            // Poll the engine for the pending allocation error before any I/O.
            return ReadFeedback::NoRoom;
        }
        let size = max.map_or(buf.len(), |limit| limit.min(buf.len()));
        let mut read =
            || straumr_base::Transfer::Read.count(size, self.stream.read(&mut buf[..size]));
        let (read, loss) = match (bounded, known) {
            (false, _) => (read(), None),
            (true, false) => read_until_loss(read),
            (true, true) => read_past_loss(read),
        };
        let read = ReadFeedback::of(read);
        match read {
            ReadFeedback::Bytes(n) => {
                let now = self.elapsed();
                self.driver
                    .conn
                    .at(now)
                    .commit(n)
                    .expect("checked read window");
            }
            // Each read that finds nothing gives the buffer back, and the next one makes another.
            // That is bounded by the calls of the stream, and costs little beside one that goes to
            // the system. To read onto the stack first, as the Tokio driver does, would save the
            // allocation alone: `Read` wants memory that is initialized, and it would have to be
            // wiped as well.
            ReadFeedback::Failed(ref e) if read_interrupted(e) => {
                self.driver.conn.release_buffers();
            }
            ReadFeedback::Timeout(_) => {
                self.driver.conn.release_buffers();
            }
            _ => {}
        }
        let failure = match &read {
            ReadFeedback::Failed(e) if !read_interrupted(e) => Some(e),
            _ => None,
        };
        if let Some(loss) = straumr_time::simultaneous_loss(loss, failure) {
            self.driver.lost(self.elapsed(), turn, loss);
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
        let Some(no_room) = turn.stuck.take().or_else(|| turn.latest.take_timeout()) else {
            unreachable!("an exchange follows a write that timed out")
        };
        let bound = self.bound(turn, now, straumr_time::Way::Read);
        let ended = calls
            .read
            .within(bound, || {
                exchange(&no_room, |last| self.both_ways(turn, last))
            })
            .unwrap_or_else(Exchanged::Failed);
        let read = match ended {
            // Nothing is stuck any more, or nothing more is to be sent.
            Exchanged::Done(Ok(None)) => return Ok(()),
            Exchanged::Done(Ok(Some(read))) => read,
            Exchanged::Done(Err(error)) => return Err(error),
            Exchanged::Deferred => ReadFeedback::Failed(straumr_time::deferred()),
            Exchanged::NotNow(silence) => self.unless_due(calls, ReadFeedback::Timeout(silence)),
            Exchanged::Failed(error) => ReadFeedback::Failed(error),
            Exchanged::Unable => {
                turn.latest = crate::driver::LatestWrite::Timeout(no_room);
                let bound = self.bound(turn, now, straumr_time::Way::Read);
                let read = calls
                    .read
                    .within(bound, || self.take_in(turn, None))
                    .unwrap_or_else(ReadFeedback::Failed);
                let read = self.unless_due(calls, read);
                if matches!(read, ReadFeedback::Due(_)) {
                    // The output has its next turn, whose time may be what is over.
                    turn.latest = crate::driver::LatestWrite::Ready;
                }
                return self.heard(turn, ReadPlan::Frame, read);
            }
        };
        turn.stuck = Some(no_room);
        self.heard(turn, ReadPlan::Frame, read)
    }

    /// One operation in each direction. The output comes first, so that a peer that
    /// never stops sending does not keep it back, and the read last, since only that
    /// tells silence.
    fn both_ways(
        &mut self,
        turn: &mut Attempts,
        last: bool,
    ) -> Next<Result<Option<ReadFeedback>, Error>> {
        let mut now = self.elapsed();
        let Some(offer) = self.driver.offer(now) else {
            return Next::Done(Ok(None));
        };
        let mut moved = false;
        let mut interrupted = false;
        if !last {
            turn.begun = now;
            let flush = match offer {
                OutputOp::Write => false,
                OutputOp::Flush => true,
            };
            let result = if flush {
                self.stream.flush().map(|()| 0)
            } else {
                self.stream.write(self.driver.conn.output())
            };
            let op = if flush {
                crate::IoOperation::Flush
            } else {
                crate::IoOperation::Write
            };
            let result = match resume_output(turn, op, result) {
                Ok(result) => result,
                Err(error) => return Next::Done(Err(error)),
            };
            interrupted = matches!(&result, Err(e) if e.kind() == io::ErrorKind::Interrupted);
            moved =
                !interrupted && !matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock);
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
                return Next::Done(Ok(None));
            }
        }
        let read = self.take_in(turn, None);
        if matches!(read, ReadFeedback::Timeout(_) | ReadFeedback::News(_))
            && self.driver.conn.write_failure().is_some()
        {
            // It has just come out that there is nothing more to send. The read for the rest is
            // one of its own, with the time that there is for that.
            return Next::Done(Ok(None));
        }
        match read {
            ReadFeedback::Timeout(_) if interrupted => Next::Interrupted,
            ReadFeedback::Timeout(_) if moved => Next::Again,
            ReadFeedback::Timeout(_) => Next::Blocked,
            ReadFeedback::Failed(e) if e.kind() == io::ErrorKind::Interrupted => {
                let now = self.elapsed();
                self.driver
                    .read(now, turn, ReadPlan::Frame, ReadFeedback::Failed(e));
                // That can have ended the connection.
                match self.driver.offer(now) {
                    Some(_) => Next::Interrupted,
                    None => Next::Done(Ok(None)),
                }
            }
            read => Next::Done(Ok(Some(read))),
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
    /// connection is gone unless [`Error::interruption`] says how to resume.
    ///
    /// # Examples
    ///
    /// See [`from_upgraded`](Self::from_upgraded).
    pub fn read(&mut self) -> Result<Message, Error> {
        self.receive(Pump::message)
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
        self.receive(|pump, now, attempts| pump.receive_into(now, attempts, into))
    }

    fn receive<T>(
        &mut self,
        receive: impl FnMut(&mut Pump, Duration, &mut Attempts) -> Suspension<T>,
    ) -> Result<T, Error> {
        let mut turn = Attempts::blocking();
        let message = self.pump(&mut turn, receive)?;
        // Automatic replies are best effort. A write failure stays in the
        // driver, and cannot take back a message already delivered. Nor does it
        // wait once more for output that is known to be stuck.
        if self.driver.conn.buffered_output() > 0 {
            let mut reply = || drop(self.pump(&mut Attempts::reply(), Pump::drain));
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

    fn enqueue(
        &mut self,
        send: impl FnOnce(&mut Connection) -> Result<(), crate::SendRefusal>,
    ) -> Result<(), Error> {
        let now = self.elapsed();
        self.driver.sendable(now)?;
        send(&mut self.driver.conn).map_err(Error::from)
    }

    /// Queue a message without flushing. A Close starts its timer immediately.
    ///
    /// # Errors
    ///
    /// As [`Self::send`] at admission, before transport I/O.
    pub fn queue_message(&mut self, message: &Message) -> Result<(), Error> {
        self.enqueue(|conn| conn.send(message))
    }

    /// Queue a prepared broadcast for the next flush.
    ///
    /// # Errors
    ///
    /// As [`Connection::send_prepared`], or the driver has stopped sending.
    pub fn queue_prepared(&mut self, message: &crate::PreparedMessage) -> Result<(), Error> {
        self.enqueue(|conn| conn.send_prepared(message))
    }

    /// Queue a text fragment for the next flush.
    ///
    /// # Errors
    ///
    /// As [`Connection::send_text_fragment`], or the driver has stopped sending.
    pub fn queue_text_fragment(&mut self, text: &str, fin: bool) -> Result<(), Error> {
        self.enqueue(|conn| conn.send_text_fragment(text, fin))
    }

    /// Queue a binary fragment for the next flush.
    ///
    /// # Errors
    ///
    /// As [`Connection::send_binary_fragment`], or the driver has stopped sending.
    pub fn queue_binary_fragment(&mut self, data: &[u8], fin: bool) -> Result<(), Error> {
        self.enqueue(|conn| conn.send_binary_fragment(data, fin))
    }

    fn queue(
        &mut self,
        send: impl FnOnce(&mut Connection) -> Result<(), crate::SendRefusal>,
    ) -> Result<(), Error> {
        self.enqueue(send)?;
        self.pump(&mut Attempts::blocking(), Pump::drain)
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
        let now = self.elapsed();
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
    /// let mut ws = WebSocket::from_upgraded(Cursor::new(Vec::new()), &close, Connection::server());
    /// ws.finish()?;
    /// # Ok::<(), straumr_ws::Error>(())
    /// ```
    // This takes any stream, and says what that means for the time. A sealed trait in place of
    // `Read + Write` would shut out those that keep to the timers and are not of this crate, and
    // `BoundedIo` is a promise that nobody checks. It is asked for only where a stream that breaks
    // it would be read in vain, see `with_bounded_reads`.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.pump(&mut Attempts::blocking(), Pump::finish)
    }

    /// As [`shutdown`](Self::shutdown) for a stream that is not [`Punctual`]. `end_output` ends
    /// its output, of every layer: over TLS with a `close_notify`, and then that of the socket. For
    /// an upgraded stream of `straumr-server` that is its `close`.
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
    /// let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    /// ws.shutdown_with(|stream| stream.shutdown(Shutdown::Write))?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown_with(
        &mut self,
        mut end_output: impl FnMut(&mut S) -> io::Result<()>,
    ) -> Result<(), Error> {
        self.pump_to_the_end(&mut Attempts::blocking(), Pump::end, |stream, _| {
            end_output(stream)
        })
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
        self.pump(&mut Attempts::blocking(), Pump::flush)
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
    /// let mut ws = blocking::connect(TimedSocket::new(TcpStream::connect(&addr)?)?, &addr, "/")?;
    /// ws.send_text("last words")?;
    /// ws.shutdown()?;
    /// # server.join().unwrap();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown(&mut self) -> Result<(), Error> {
        self.pump_to_the_end(
            &mut Attempts::blocking(),
            Pump::end,
            |stream, handshake_done| {
                let said = stream.say_goodbye(handshake_done);
                // It is said again, which the socket has to be open for.
                if matches!(&said, Err(e) if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) || straumr_time::is_deferred(e))
                {
                    return said;
                }
                // Also behind a goodbye that failed: the peer is to hear of the end at least.
                said.and(stream.shut_output())
            },
        )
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

    /// Free idle connection buffers without changing the driver state.
    pub fn release_memory(&mut self) {
        self.driver.conn.release_memory();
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

fn read_interrupted(error: &io::Error) -> bool {
    straumr_time::is_recalled(error) || straumr_time::is_deferred(error)
}

// Let the caller resume before the driver records a failed write.
fn resume_output<T>(
    turn: &Attempts,
    op: crate::IoOperation,
    result: io::Result<T>,
) -> Result<io::Result<T>, Error> {
    match result {
        Err(e) if straumr_time::is_deferred(&e) => Err(turn.interrupted(op, e)),
        other => Ok(other),
    }
}

#[test]
fn blocking_read_returns_after_a_turn_of_interruptions() {
    #[derive(Default)]
    struct Cuts(usize);
    impl Read for Cuts {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            assert!(self.0 <= straumr_time::Budget::LIMIT);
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
    let mut ws = WebSocket::from_upgraded(Cuts::default(), &[], Connection::server());
    let error = ws.read().unwrap_err();
    assert_eq!(
        error.interruption(),
        Some(crate::Interruption {
            resume: crate::Resume::RetryRead,
            cause: crate::InterruptionCause::Deferred
        })
    );
    assert!(matches!(error, Error::Io(e) if straumr_time::is_deferred(&e)));
    assert_eq!(ws.get_ref().0, straumr_time::Budget::LIMIT);
}

#[test]
fn interrupted_output_yields_without_losing_the_frame() {
    use straumr_time::Budget;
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
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        let error = ws.send_text("x").unwrap_err();
        assert_eq!(
            error.interruption(),
            Some(crate::Interruption {
                resume: crate::Resume::FlushAccepted,
                cause: crate::InterruptionCause::Deferred
            })
        );
        assert!(matches!(error, Error::Io(e) if straumr_time::is_deferred(&e)));
        assert_eq!(ws.get_ref().calls, Budget::LIMIT);
        assert_eq!(ws.get_ref().sent.len(), if flush { 3 } else { 0 });
        ws.get_mut().calls = 0;
        assert!(matches!(
            ws.both_ways(&mut Attempts::blocking(), false),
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
    let mut ws = WebSocket::from_upgraded(stream, &close, Connection::server());
    let mut calls = 0;
    let error = ws
        .shutdown_with(|_| {
            calls += 1;
            assert!(calls <= straumr_time::Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        })
        .unwrap_err();
    assert_eq!(calls, straumr_time::Budget::LIMIT);
    assert_eq!(
        error.interruption(),
        Some(crate::Interruption {
            resume: crate::Resume::Teardown,
            cause: crate::InterruptionCause::Deferred
        })
    );
    ws.shutdown_with(|_| Ok(())).unwrap();
}
