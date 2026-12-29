//! The async driver (feature `tokio`), over any `AsyncRead + AsyncWrite`: a
//! `TcpStream`, a TLS stream, an in-memory pipe.
//!
//! ```
//! use straumr_ws::{CloseCode, Message, tokio as ws};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let (client, server) = tokio::io::duplex(1024);
//! let server = tokio::spawn(async move {
//!     let mut ws = ws::accept(server).await?;
//!     while let Some(Ok(message)) = ws.recv().await {
//!         if message.is_data() {
//!             ws.send(message).await?;
//!         }
//!     }
//!     Ok::<(), straumr_ws::Error>(())
//! });
//!
//! let mut ws = ws::connect(client, "a.example", "/").await?;
//! ws.send("hello").await?;
//! assert_eq!(ws.recv().await.transpose()?, Some(Message::text("hello")));
//! ws.close(CloseCode::NORMAL, "bye").await?;
//! ws.finish().await?;
//! server.await??;
//! # Ok(())
//! # }
//! ```
//!
//! ## Cancellation
//!
//! Every future here can be dropped at any await, in a `select!` or under a
//! `timeout`, and the connection goes on. Two things to know:
//!
//! - [`feed`](WebSocket::feed) either queued the message or did not touch the
//!   connection. [`send`](WebSocket::send) is `feed` and then
//!   [`flush`](WebSocket::flush): dropped in the second half, the message is
//!   queued and goes out with the next write, so sending it again sends it
//!   twice. A cancelled [`close`](WebSocket::close) is the same: calling it
//!   again gives [`Error::Closed`], and `flush`, a receive, or `finish` goes on.
//! - A message returned by [`recv`](WebSocket::recv) is gone from the
//!   connection; one not returned yet is still there.
//!
//! ## Who drives the connection
//!
//! There is no background task. Receiving does the protocol's work: it writes
//! the Pongs and the Close echo, and runs the timers of the
//! [`Keepalive`]. A connection nobody receives on answers
//! nothing and times nothing out. So a long send belongs next to a receive,
//! not in front of one: [`split`](WebSocket::split) gives the two halves to
//! two tasks, or to two branches of a `select!`.
//!
//! [`recv`](WebSocket::recv) returns the peer's Close once the echo is
//! written (and, for a server, the stream shut down), or the close timeout
//! passed. A caller can drop the connection as soon as it sees it.
//!
//! Idle time is judged when a read finds nothing. A read that the stream puts
//! off (tokio does that to a task that has used its share of a turn) says
//! nothing about the peer, so an idle timeout waits for one that was made.
//!
//! A send to a peer that has stopped reading waits for as long as the stream does. Give the
//! connection a [write timeout](crate::Connection::with_write_timeout), in the
//! [`AcceptPolicy`] or the [`ClientHandshake`], and it ends with
//! [`WsError::WriteTimeout`] instead, whichever half finds out. That
//! is no `timeout` around a [`send`](WebSocket::send), which would leave the message queued. It covers what
//! a receive writes too. [`set_keepalive`](WebSocket::set_keepalive) changes the other
//! timers of an open connection.
//!
//! Linux does not say so if the peer of a Unix socket has shut down reading and keeps the
//! socket, so a send over `tokio::net::UnixStream` waits then too. Put the socket into the
//! `UnixStream` of this module first, and TLS over that. `dial` does it by itself.
//!
//! ## The end
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing more is handed
//! to the stream, though a TLS stream may still send what it took before;
//! receiving drops messages and looks only for the peer's Close, within
//! [`Limits::close_search`](crate::Limits::close_search). If shutdown could flush abandoned
//! bytes, drop the stream to tear it down. Otherwise the driver can still
//! try shutdown at expiry.
//!
//! Messages leave in order. A Close queued behind data that the peer does not
//! read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written may still hold what the peer said, and why
//! it left, or that can be on its way. So after a write failure receiving goes on for up to a
//! second from the first time that it needs input, and never past the close timeout, with everything
//! that comes. Then it reports the failure. [`finish`](WebSocket::finish) does not wait for an answer.
//!
//! If the stream or the clock panics, the panic goes on in the call that ran into
//! it, and the connection is over. The other half is woken and gets an
//! [`Error::Io`]. A Close of the peer that was waiting for its echo comes before
//! that, and an error that was waiting to be told comes instead of it. Neither the
//! stream nor the clock is used after that.
//!
//! ## Memory
//!
//! A connection waiting for input holds no buffers. One that is sending holds
//! up to [`Limits::send_ahead`](crate::Limits::send_ahead) bytes of queued messages, or one message when that is larger: a
//! [`feed`](WebSocket::feed) that does not fit waits. A Pong waits behind what
//! is queued.
//!
//! ## `Stream` and `Sink`
//!
//! [`WebSocket`], [`RecvHalf`], and [`SendHalf`] implement
//! `futures_core::Stream` and `futures_sink::Sink<Message>`. The methods do
//! the same, without another crate.
//!
//! If the receiver is polling, `SendHalf::start_send` can buffer one item
//! until that poll ends. The buffer retains at most the output budget in data
//! storage or one bounded control payload. The engine then
//! tries to queue the item. A Close starts
//! its deadline at that point, with the rules then in force. A refusal
//! (including a peer Close that got there first) reaches the next sending
//! operation, even after [`RecvHalf::reunite`]. Flush to learn the outcome.

use std::{
    fmt,
    future::poll_fn,
    io,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, Wake, Waker, ready},
    time::{Duration, Instant},
};
use straumr_base::{
    RankedGuard, nothing_locked,
    panics::{contain, discard},
    wakers::{CallerWaker, wake_all},
};

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use straumr_time::TokioClock;
#[cfg(unix)]
pub use straumr_time::UnixStream;
use straumr_time::{Asked, Clock, Deadline, ask, ask_past_loss};
use sync_wrapper::SyncWrapper;

use crate::locks::{ParkedLock, SlotsLock};
use crate::reports::Reports;
use crate::{
    AcceptPolicy, ClientHandshake, Limits, Role, State, Stats,
    close::CloseCode,
    conn::{Connection, Polled},
    driver::{Attempts, Driver, OutputOp, ReadFeedback, ReadPlan, Request, Step, Suspension},
    error::{Error, WsError},
    keepalive::{Keepalive, Millis},
    message::{Message, Received},
    prepared::PreparedMessage,
};

#[cfg(feature = "dial")]
pub use crate::dial::tokio::{Stream, dial};

use crate::tuning::{STACK_READ, TURN};

// ---------------------------------------------------------------------------
// Wakers

/// The two sides that can wait on one connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Recv,
    Send,
}

impl Side {
    const fn index(self) -> usize {
        match self {
            Self::Recv => 0,
            Self::Send => 1,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::Recv => Self::Send,
            Self::Send => Self::Recv,
        }
    }
}

mod wakers;
use wakers::Wakers;

/// What one poll may use, and what it must tell.
// Only the task that owns the core can make a turn.
struct Turn<'a, 'b> {
    cx: &'a mut Context<'b>,
    wakers: &'a Wakers,
    split: bool,
    side: Side,
    budget: usize,
    /// This side used its budget or has newly queued output to drive.
    again: bool,
    /// The other side may have something to do now.
    tell_other: bool,
}

impl Turn<'_, '_> {
    /// A concurrent setter can lose the clock even inside a stream or
    /// sleep callback. Hand the core back for abort before another call.
    fn active(&self) -> Poll<()> {
        if self.split && self.wakers.interrupted() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    /// Takes one transport call from the budget. When it is spent the task goes
    /// on in another poll.
    fn spend(&mut self) -> Poll<()> {
        ready!(self.active());
        if self.budget == 0 {
            self.again = true;
            return Poll::Pending;
        }
        self.budget -= 1;
        Poll::Ready(())
    }

    /// A receiver makes room for the sender. A sender can finish the
    /// receiver's held echo. Ordinary send progress leaves a receiver
    /// waiting for input asleep. Of output that is given up both halves hear
    /// at the end of the poll, however it came to that.
    fn wrote(&mut self, driver: &Driver) {
        self.tell_other |= self.side == Side::Recv || !driver.conn.is_open();
    }

    /// Runs one read, and tells whether a `Pending` from it only puts the read
    /// off: the stream says so, or asked for another poll within the call without a
    /// word. In either case the task is woken, now or after the poll.
    ///
    /// If somebody `listens` for what the peer says, the read goes on past the loss of the output,
    /// which is given too. Otherwise the stream ends it by itself.
    fn watch_read<T>(
        &mut self,
        listens: bool,
        read: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> (Poll<io::Result<T>>, bool, Option<io::Error>) {
        let before = self.wakers.take_fired();
        let (asked, loss) = if listens {
            ask_past_loss(self.cx, read)
        } else {
            (ask(self.cx, read), None)
        };
        let again = self.wakers.restore_fired(before);
        match asked {
            Asked::Ready(result) => (Poll::Ready(result), again, loss),
            Asked::Nothing => (Poll::Pending, again, loss),
            Asked::PutOff => (Poll::Pending, true, loss),
        }
    }
}

// ---------------------------------------------------------------------------
// The connection and its stream

struct Timer {
    /// What the sleep is armed for, not always what a side wants.
    at: Instant,
    /// Only reached through `&mut`: the wrapper keeps a [`WebSocket`] `Sync`
    /// without asking that of a clock's sleep, and adds nothing to its size,
    /// which every idle connection pays for.
    // Arm owns the shared early-wake and rearm rules. Core chooses the
    // earlier interest and charges the turn for each additional poll.
    sleep: SyncWrapper<straumr_time::Arm>,
}

struct Core<S> {
    stream: S,
    driver: Driver,
    refusal: Option<Error>,
    /// The stream says that it is shut down: the peer closed first. TLS can
    /// mean its goodbye by that, and then its flush says so too.
    shut_already: bool,
    /// A poll did. The driver is at its end, and the clock may be what panicked.
    panicked: Option<crate::DriverAborted>,
    clock: Arc<dyn Clock>,
    start: crate::keepalive::Epoch,
    timer: Option<Timer>,
    /// Both halves share the timer for the earlier deadline.
    wanted: [Option<Instant>; 2],
}

impl<S> Core<S> {
    fn retire_timer(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.sleep.into_inner().retire();
        }
    }

    fn abort(&mut self, cause: crate::DriverAborted) -> Option<Timer> {
        self.driver.abort(cause);
        self.panicked = Some(cause);
        self.wanted = [None; 2];
        self.timer.take()
    }

    fn apply_change(&mut self, wakers: &Wakers) {
        if let Some((rules, now)) = wakers.take_change() {
            self.driver.conn.set_keepalive(rules, now);
        }
    }

    // The clock or the transport may itself have changed the rules. Apply
    // them before a quiet read or a failed write can start or end a timer.
    fn observe(&mut self, turn: &Turn<'_, '_>) -> Duration {
        if turn.active().is_pending() {
            return Duration::ZERO;
        }
        let now = self.elapsed();
        if turn.split {
            self.apply_change(turn.wakers);
        }
        now
    }

    fn enqueue(&mut self, item: &Message, turn: &Turn<'_, '_>) -> Result<(), Error> {
        let now = self.observe(turn);
        self.driver.sendable(now)?;
        Item::Message(item)
            .queue(&mut self.driver.conn, now)
            .map_err(Error::refused)
    }

    fn elapsed(&self) -> Duration {
        if self.panicked.is_some() {
            // Nothing depends on the time any more.
            return Duration::ZERO;
        }
        self.start.elapsed(straumr_time::now(self.clock.as_ref()))
    }

    // A single Cutoff::wait would hide intermediate wakes. At each step
    // either half can be the one polling and either deadline can be due.
    fn poll_sleep(&mut self, at: Option<Millis>, turn: &mut Turn<'_, '_>) -> Poll<()> {
        // The clock and its sleep, which is polled or dropped.
        nothing_locked();
        let (own, other) = (turn.side.index(), turn.side.other().index());
        self.wanted[own] = at.and_then(|ms| {
            self.start
                .deadline(Duration::from_millis(ms.as_u64()))
                .instant()
        });
        while let Some(first) = self.wanted.into_iter().flatten().min() {
            // Keep an earlier timer through a burst of traffic. Its one
            // extra wake costs less than rearming on every message.
            if self.timer.as_ref().is_some_and(|timer| timer.at > first) {
                self.retire_timer();
            }
            ready!(turn.active());
            if self.timer.is_none() {
                // Can come before `first`.
                let reading = straumr_time::now(self.clock.as_ref());
                ready!(turn.active());
                let sleep =
                    straumr_time::Arm::new(self.clock.as_ref(), Deadline::at(first), reading)
                        .expect("finite deadline");
                self.timer = Some(Timer {
                    at: sleep.target(),
                    sleep: SyncWrapper::new(sleep),
                });
            }
            ready!(turn.active());
            let timer = self.timer.as_mut().expect("just armed");
            let pending = timer.sleep.get_mut().poll(turn.cx).is_pending();
            ready!(turn.active());
            let now = straumr_time::now(self.clock.as_ref());
            if pending && now < timer.at {
                return Poll::Pending;
            }
            self.retire_timer();
            // A cancelled operation can leave a deadline behind. Retire
            // both due waits so the other half cannot spin on that timer.
            if self.wanted[other].is_some_and(|at| at <= now) {
                self.wanted[other] = None;
                turn.tell_other = true;
            }
            if self.wanted[own].is_some_and(|at| at <= now) {
                self.wanted[own] = None;
                return Poll::Ready(());
            }
            // The timer was short of what is still wanted. Arm the next one
            // here, since this side may never be polled again. A clock whose
            // sleeps are always ready runs out of budget instead, and then
            // both sides go on.
            if turn.spend().is_pending() {
                turn.tell_other = true;
                return Poll::Pending;
            }
        }
        Poll::Pending
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Core<S> {
    fn pump<T>(
        &mut self,
        turn: &mut Turn<'_, '_>,
        mut step: impl FnMut(&mut Driver, Duration, &mut Attempts) -> Suspension<T>,
    ) -> Poll<Result<T, Error>> {
        let mut attempts = Attempts::default();
        loop {
            let now = self.observe(turn);
            ready!(turn.active());
            match Step::from(step(&mut self.driver, now, &mut attempts)) {
                Step::Done(result) => return Poll::Ready(result),
                Step::Need(Request::Output(OutputOp::Write)) => {
                    ready!(turn.spend());
                    attempts.begun = now;
                    let bytes = self.driver.conn.output();
                    match Pin::new(&mut self.stream).poll_write(turn.cx, bytes) {
                        Poll::Pending => self.no_room(now, turn, &mut attempts),
                        Poll::Ready(result) => {
                            let now = self.observe(turn);
                            self.driver.wrote(now, &mut attempts, result);
                            turn.wrote(&self.driver);
                        }
                    }
                }
                Step::Need(Request::Output(OutputOp::Flush)) => {
                    ready!(turn.spend());
                    attempts.begun = now;
                    match Pin::new(&mut self.stream).poll_flush(turn.cx) {
                        Poll::Pending => self.no_room(now, turn, &mut attempts),
                        Poll::Ready(result) => {
                            let now = self.observe(turn);
                            self.driver.flushed(now, &mut attempts, result);
                            turn.wrote(&self.driver);
                        }
                    }
                }
                Step::Need(Request::Read(plan)) => {
                    let result = self.poll_fill(turn, &mut attempts, plan);
                    let now = self.observe(turn);
                    self.driver.read(now, &mut attempts, plan, result);
                }
                Step::Need(Request::Shutdown) => {
                    let mut stream = Pin::new(&mut self.stream);
                    let mut result = None;
                    if !self.shut_already {
                        ready!(turn.spend());
                        match stream.as_mut().poll_shutdown(turn.cx) {
                            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::NotConnected => {
                                self.shut_already = true;
                            }
                            other => result = Some(other),
                        }
                    }
                    ready!(turn.active());
                    if result.is_none() {
                        ready!(turn.spend());
                    }
                    let result = result.unwrap_or_else(|| match stream.poll_flush(turn.cx) {
                        // Nothing is left to say to the peer, which is not there any more.
                        Poll::Pending if self.driver.handshake_done() => {
                            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
                        }
                        flushed => flushed,
                    });
                    attempts.shutdown = Some(result);
                }
                Step::Need(Request::Wait(at)) => {
                    ready!(self.poll_sleep(at, turn));
                    attempts = Attempts::default();
                }
            }
        }
    }

    fn no_room(&mut self, now: Duration, turn: &mut Turn<'_, '_>, attempts: &mut Attempts) {
        if turn.split {
            self.apply_change(turn.wakers);
        }
        if !self.driver.no_room(now, attempts) {
            attempts.latest = crate::driver::LatestWrite::Pending;
        }
    }

    /// Read into the engine, or into scratch while waiting for EOF.
    fn poll_fill(
        &mut self,
        turn: &mut Turn<'_, '_>,
        attempts: &mut Attempts,
        plan: ReadPlan,
    ) -> ReadFeedback {
        let discard = matches!(plan, ReadPlan::Discard);
        let read_limit = plan.max().unwrap_or(usize::MAX);
        if turn.spend().is_pending() {
            return ReadFeedback::Skipped;
        }
        let conn = &mut self.driver.conn;
        let stream = Pin::new(&mut self.stream);
        let (result, again, loss, n) = if !discard && conn.holds_input() {
            let bytes = conn.read_buf();
            if bytes.is_empty() {
                // Poll the engine for the pending allocation error before any I/O.
                return ReadFeedback::NoRoom;
            }
            let size = read_limit.min(bytes.len());
            let mut buf = ReadBuf::new(&mut bytes[..size]);
            let (result, again, loss) = turn.watch_read(true, |cx| stream.poll_read(cx, &mut buf));
            let n = buf.filled().len();
            if matches!(result, Poll::Ready(Ok(()))) {
                conn.commit(n).expect("ReadBuf bounds the read");
            }
            (result, again, loss, n)
        } else {
            // Most polls of an idle connection find nothing: they must not
            // allocate a buffer to learn that.
            let size = STACK_READ.min(conn.limits().input_buffer()).min(read_limit);
            let mut stack = [const { MaybeUninit::<u8>::uninit() }; STACK_READ];
            let mut buf = ReadBuf::uninit(stack.get_mut(..size).unwrap_or(&mut []));
            let (result, again, loss) =
                turn.watch_read(!discard, |cx| stream.poll_read(cx, &mut buf));
            if !discard && matches!(result, Poll::Ready(Ok(()))) {
                conn.feed_all(buf.filled());
            }
            (result, again, loss, buf.filled().len())
        };
        if let Some(loss) = loss {
            let now = self.observe(turn);
            self.driver.lost(now, attempts, loss);
        }
        match result {
            Poll::Ready(Ok(())) if n == 0 => ReadFeedback::Eof,
            Poll::Ready(Ok(())) => ReadFeedback::Bytes(n),
            Poll::Ready(Err(e)) => ReadFeedback::Failed(e),
            Poll::Pending if again => ReadFeedback::Yielded,
            Poll::Pending => ReadFeedback::Pending,
        }
    }

    fn poll_recv(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Option<Result<Message, Error>>> {
        self.poll_receive(turn, Connection::poll_message, Message::Close)
    }

    fn poll_recv_into(
        &mut self,
        turn: &mut Turn<'_, '_>,
        into: &mut Vec<u8>,
    ) -> Poll<Option<Result<Received, Error>>> {
        self.poll_receive(turn, |conn| conn.poll_into(into), Received::Close)
    }

    fn poll_receive<T>(
        &mut self,
        turn: &mut Turn<'_, '_>,
        mut poll_message: impl FnMut(&mut Connection) -> Result<Polled<T>, WsError>,
        wrap_close: impl Fn(Option<crate::OwnedCloseFrame>) -> T,
    ) -> Poll<Option<Result<T, Error>>> {
        let result = self.pump(turn, |driver, now, attempts| {
            driver.receive(now, attempts, &mut poll_message, &wrap_close)
        });
        match result {
            Poll::Pending => {
                self.driver.conn.release_buffers();
                Poll::Pending
            }
            Poll::Ready(Err(Error::Closed)) => Poll::Ready(None),
            Poll::Ready(result) => {
                // Try to send an automatic reply now. Neither backpressure
                // nor a failed write can take back a delivered message.
                if result.is_ok() {
                    drop(self.poll_flush(turn));
                }
                Poll::Ready(Some(result))
            }
        }
    }

    /// Retry admission after each write. Sink readiness needs an empty
    /// queue, while feed can use room made by a partial write.
    fn poll_admit(
        &mut self,
        item: Option<&Item<'_>>,
        turn: &mut Turn<'_, '_>,
    ) -> Poll<Result<(), Error>> {
        self.pump(turn, |driver, now, attempts| {
            if let Err(e) = driver.sendable(now) {
                return Ok(Err(e));
            }
            let conn = &mut driver.conn;
            let queued = conn.buffered_output();
            if let Some(item) = item {
                if item.is_close()
                    || queued == 0
                    || queued.saturating_add(item.size(conn.role(), conn.limits()))
                        <= conn.limits().send_ahead()
                {
                    match item.queue(conn, now) {
                        Err(WsError::OutputFull) if queued > 0 => {}
                        result => return Ok(result.map_err(Error::refused)),
                    }
                }
            } else if queued == 0 {
                return Ok(Ok(()));
            }
            driver.drain(now, attempts)
        })
    }

    fn poll_flush(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        self.pump(turn, Driver::drain)
    }

    fn poll_close(
        &mut self,
        turn: &mut Turn<'_, '_>,
        code: CloseCode,
        reason: &str,
    ) -> Poll<Result<(), Error>> {
        self.pump(turn, |driver, now, attempts| {
            driver.close(now, attempts, code, reason)
        })
    }

    fn poll_finish(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        self.pump(turn, Driver::finish)
    }
}

/// What is sent.
enum Item<'a> {
    Message(&'a Message),
    Prepared(&'a PreparedMessage),
}

impl Item<'_> {
    /// Exact output space for an accepted item, including client masks.
    fn size(&self, role: Role, limits: &Limits) -> usize {
        use crate::frame::{Fragments, header_len, masks};

        let masked = masks(role);
        let control = |len: usize| len.saturating_add(header_len(len as u64, masked));
        match self {
            Self::Prepared(m) => m.encoded_len(),
            Self::Message(Message::Text(t)) => {
                Fragments::new(Some(crate::MessageKind::Text), true, t.as_bytes(), limits)
                    .encoded_len(masked)
            }
            Self::Message(Message::Binary(b)) => {
                Fragments::new(Some(crate::MessageKind::Binary), true, b, limits)
                    .encoded_len(masked)
            }
            Self::Message(Message::Ping(b) | Message::Pong(b)) => control(b.as_ref().len()),
            Self::Message(Message::Close(frame)) => {
                control(frame.as_ref().map_or(0, |frame| 2 + frame.reason.len()))
            }
        }
    }

    fn queue(&self, conn: &mut Connection, now: Duration) -> Result<(), WsError> {
        conn.enqueue_at(now, |conn| match self {
            Self::Message(m) => conn.send(m),
            Self::Prepared(m) => conn.send_prepared(m),
        })
    }

    fn is_close(&self) -> bool {
        matches!(self, Self::Message(Message::Close(_)))
    }
}

mod handshake;
pub use handshake::{accept, accept_until, accept_with, connect, connect_until, connect_with};

/// That of the runtime this is called in.
fn own_clock() -> io::Result<Arc<dyn Clock>> {
    // budget: fixed: one clock handle
    Ok(Arc::new(TokioClock::try_current()?))
}

// ---------------------------------------------------------------------------
// The public types

/// A WebSocket over an async stream.
///
/// # Examples
///
/// See the [module](self).
pub struct WebSocket<S> {
    /// Boxed, since an `async fn` that is given a socket has room for it twice,
    /// as argument and as local, and so has each one that wraps it.
    core: Box<Core<S>>,
    wakers: Arc<Wakers>,
}

/// The receiving half, from [`WebSocket::split`]. It does the protocol's work:
/// without it being polled, Pings go unanswered and no timeout fires.
///
/// # Examples
///
/// See [`WebSocket::split`].
pub struct RecvHalf<S>(Arc<Shared<S>>);

/// The sending half, from [`WebSocket::split`].
///
/// # Examples
///
/// See [`WebSocket::split`].
pub struct SendHalf<S>(Arc<Shared<S>>);

mod split;
use split::Shared;

impl<S> Drop for RecvHalf<S> {
    fn drop(&mut self) {
        self.0.wakers.forget(Side::Recv);
    }
}

impl<S> Drop for SendHalf<S> {
    fn drop(&mut self) {
        self.0.wakers.forget(Side::Send);
    }
}

impl<S> fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("connection", &self.core.driver.conn)
            .finish_non_exhaustive()
    }
}

impl<S> fmt::Debug for RecvHalf<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvHalf").finish_non_exhaustive()
    }
}

impl<S> fmt::Debug for SendHalf<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendHalf").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// Continues on a stream whose handshake was done elsewhere, such as an
    /// HTTP server's upgrade: `leftover` are the bytes it read past the head,
    /// all of which are taken, and `connection` is
    /// [`AcceptPolicy::connection`] or [`ClientHandshake::connection`]. It
    /// goes on in the runtime this is called in, whose clock it keeps.
    ///
    /// # Panics
    ///
    /// Outside a live runtime with timers.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Message, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), straumr_ws::Error> {
    /// let (_client, stream) = tokio::io::duplex(1024);
    /// // A masked "Hello" that arrived with the request head.
    /// let leftover = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
    /// let mut ws = WebSocket::from_upgraded(stream, &leftover, Connection::server());
    /// assert_eq!(ws.recv().await.transpose()?, Some(Message::text("Hello")));
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_upgraded(stream: S, leftover: &[u8], connection: Connection) -> Self {
        Self::from_upgraded_with_clock(
            stream,
            leftover,
            connection,
            own_clock().expect("a Tokio runtime with timers"),
        )
    }

    /// Continues an upgraded stream with a caller-supplied [`Clock`] for
    /// both elapsed time and wakeups, including after [`Self::split`].
    ///
    /// Clock calls, sleep polls and drops run without driver locks. They
    /// may inspect the other half, but must never block. The clock must
    /// release its own locks before it wakes a task, which may read the clock
    /// at once.
    pub fn from_upgraded_with_clock(
        stream: S,
        leftover: &[u8],
        connection: Connection,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            // budget: fixed: the connection, inline in its box
            core: Box::new(Core {
                stream,
                start: crate::keepalive::Epoch::new(&connection, straumr_time::now(clock.as_ref())),
                driver: Driver::new(connection, leftover),
                refusal: None,
                shut_already: false,
                panicked: None,

                clock,
                timer: None,
                wanted: [None; 2],
            }),
            wakers: Arc::default(),
        }
    }

    /// Splits into halves that two tasks can hold. Both work on one
    /// connection. A competing poll waits for a wake without blocking.
    /// If one half finds that the connection is over, or that nothing more can be
    /// written, the other one is woken, whatever it waits for.
    /// Either half can inspect the last completed poll with `stats` and
    /// `state`. Judge rates from counter changes over time, including while
    /// a receive waits. A fixed frame count would reject legitimate long
    /// fragmented messages and idle connections carrying only Pings.
    /// [`RecvHalf::reunite`] returns access to the stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Connection, Message, PreparedMessage, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (a, b) = tokio::io::duplex(1024);
    /// let server = WebSocket::from_upgraded(a, &[], Connection::server());
    /// let (recv, send) = server.split();
    /// assert_eq!(send.stats().frames_in, 0);
    /// assert_eq!(recv.state(), send.state());
    /// let server = recv.reunite(send).unwrap();
    /// let (mut recv, mut send) = server.split();
    /// let sender = tokio::spawn(async move {
    ///     send.send_prepared(&PreparedMessage::text("tick")).await
    /// });
    /// let receiver = tokio::spawn(async move { recv.recv().await });
    ///
    /// let mut client = WebSocket::from_upgraded(b, &[], Connection::try_client()?);
    /// assert_eq!(client.recv().await.transpose()?, Some(Message::text("tick")));
    /// sender.await??;
    /// client.finish().await?;
    /// assert!(matches!(receiver.await?, Some(Ok(Message::Close(_)))));
    /// # Ok(())
    /// # }
    /// ```
    pub fn split(self) -> (RecvHalf<S>, SendHalf<S>) {
        // budget: fixed: one allocation
        let shared = Arc::new(Shared::new(self));
        (RecvHalf(Arc::clone(&shared)), SendHalf(shared))
    }

    /// Replaces the keepalive and timeout rules of the connection, also while a receive
    /// waits in another task after [`split`](Self::split), where both halves have this.
    /// They count from this call on: see [`Connection::set_keepalive`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_ws::{Connection, Error, Keepalive, WsError, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let (stream, _silent) = tokio::io::duplex(64);
    /// let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    /// // The peer has said how often it will be heard from.
    /// ws.set_keepalive(Keepalive::new().with_idle_timeout(Duration::from_millis(20)));
    /// let end = ws.recv().await;
    /// assert!(matches!(end, Some(Err(Error::Protocol(WsError::IdleTimeout)))));
    /// # }
    /// ```
    pub fn set_keepalive(&mut self, keepalive: Keepalive) {
        // panic: retire the transport before propagating a clock failure.
        let now = match catch_unwind(AssertUnwindSafe(|| self.core.elapsed())) {
            Ok(now) => Millis::from_duration(now),
            Err(panic) => {
                let timer = self.core.abort(crate::DriverAborted::KeepaliveClock);
                self.wakers.fire();
                discard(timer);
                // panic: goes on in the caller, whose clock it came from.
                resume_unwind(panic);
            }
        };
        self.core.driver.conn.set_keepalive(keepalive, now);
        // One that was polled and not dropped waits for what held then.
        self.wakers.fire();
    }

    /// The connection, for its state, counters, and limits.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let (stream, _peer) = tokio::io::duplex(64);
    /// let ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    /// assert!(ws.connection().is_open());
    /// # }
    /// ```
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.core.driver.conn
    }

    /// The stream.
    ///
    /// # Examples
    ///
    /// See [`into_inner`](Self::into_inner).
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.core.stream
    }

    /// The stream, giving up the connection. Input already read is lost.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let (stream, _peer) = tokio::io::duplex(64);
    /// let ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    /// let _: &tokio::io::DuplexStream = ws.get_ref();
    /// let _: tokio::io::DuplexStream = ws.into_inner();
    /// # }
    /// ```
    #[must_use]
    pub fn into_inner(self) -> S {
        self.core.stream
    }

    fn access(&mut self) -> split::Access<'_, S> {
        split::Access::Whole(self)
    }
}

impl<S> RecvHalf<S> {
    fn access(&self) -> split::Access<'_, S> {
        split::Access::Split(&self.0)
    }
}

impl<S> SendHalf<S> {
    fn access(&self) -> split::Access<'_, S> {
        split::Access::Split(&self.0)
    }
}

/// The receiving methods, on the whole socket and on its receiving half.
macro_rules! receiving {
    ($type:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin> $type<S> {
            /// The next message, Ping, Pong, or Close; `None` once the
            /// connection is over. A Ping queues its Pong immediately. If
            /// the stream is busy, the next receive or flush resumes it.
            ///
            /// An error is returned once and ends the connection. The peer's
            /// Close arrives like a message; if the echo could not be written,
            /// the reason follows it.
            ///
            /// # Errors
            ///
            /// [`Error::Protocol`] for a violation or a timeout (this end's
            /// Close was written if it could be), and for a stream that ended
            /// without a Close ([`WsError::UnexpectedEof`]); [`Error::Io`].
            ///
            /// # Examples
            ///
            /// See the [module](self).
            pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
                poll_fn(|cx| self.access().receive(cx, |core, turn| core.poll_recv(turn))).await
            }

            /// As [`recv`](Self::recv), with a data message moved into
            /// `into` (cleared first) rather than returned owned. The
            /// connection keeps `into`'s old allocation for the next message,
            /// so a caller that reuses one buffer allocates nothing per
            /// message. Control messages come owned. Cancelled, it has taken
            /// nothing: a message is moved only when the call returns it.
            ///
            /// # Errors
            ///
            /// As [`recv`](Self::recv).
            pub async fn recv_into(
                &mut self,
                into: &mut Vec<u8>,
            ) -> Option<Result<Received, Error>> {
                poll_fn(|cx| {
                    self.access()
                        .receive(cx, |core, turn| core.poll_recv_into(turn, into))
                })
                .await
            }

            /// Completes the closing handshake, starting it with
            /// [`CloseCode::NORMAL`] if nobody has: drops what still arrives
            /// until the peer's Close, and then until the peer closes the
            /// stream, so that nothing this end wrote is lost to a reset. The
            /// close timeout of the [`Keepalive`] ends the wait, by default
            /// [`DEFAULT_CLOSE_TIMEOUT`](crate::Keepalive::DEFAULT_CLOSE_TIMEOUT). It waits for
            /// the peer as long as that and no longer: a stream the peer never
            /// closes is no error, and neither is one that ends without the
            /// close_notify of TLS (an `UnexpectedEof`), since nothing was to
            /// follow. Nor is it one, once both Closes are through, that the peer has left
            /// and its system answers with a reset. That says nothing about whether it had read
            /// all: an application that has to know needs an answer in its own protocol. A read
            /// that fails otherwise is reported as [`Error::Io`].
            ///
            /// A failure does not cut this short: a peer that broke the protocol
            /// can still be sending, and is to learn why this end gave up. So the
            /// error comes last. Only a write or a shutdown that failed for good
            /// ends the wait for the peer at once.
            ///
            /// # Errors
            ///
            /// As [`recv`](Self::recv), the first failure that it has not returned
            /// yet. If this call is dropped before it returns, `recv` or the next
            /// `finish` has the error, or only `finish` if the stream failed behind
            /// the end of the connection. A shutdown of the stream that takes too
            /// long is [`WsError::CloseTimeout`] if nothing failed before it. Each
            /// later call then tries it once more without waiting, and can fail
            /// again. Otherwise later calls succeed. Drop the stream if shutdown
            /// could flush abandoned bytes.
            ///
            /// # Examples
            ///
            /// See the [module](self).
            pub async fn finish(&mut self) -> Result<(), Error> {
                poll_fn(|cx| {
                    self.access()
                        .receive(cx, |core, turn| core.poll_finish(turn))
                })
                .await
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> futures_core::Stream for $type<S> {
            type Item = Result<Message, Error>;

            fn poll_next(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Message, Error>>> {
                self.get_mut()
                    .access()
                    .receive(cx, |core, turn| core.poll_recv(turn))
            }
        }
    };
}

/// The sending methods, on the whole socket and on its sending half.
macro_rules! sending {
    ($type:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin> $type<S> {
            async fn feed_item(&mut self, item: Item<'_>) -> Result<(), Error> {
                poll_fn(|cx| {
                    self.access()
                        .send(cx, |core, turn| core.poll_admit(Some(&item), turn))
                })
                .await
            }

            /// Queues a message, waiting for room, and writes it later: with
            /// the next [`flush`](Self::flush) or receive. Dropped before it
            /// returns, it has queued nothing.
            ///
            /// # Errors
            ///
            /// [`Error::Closed`] after a Close; [`Error::Io`] once the stream
            /// failed; [`Error::Protocol`] with
            /// [`WsError::OutputFull`] for a message larger than
            /// [`Limits::max_output`](crate::Limits::max_output).
            ///
            /// # Examples
            ///
            /// ```
            /// use straumr_ws::{Connection, tokio::WebSocket};
            ///
            /// # #[tokio::main(flavor = "current_thread")]
            /// # async fn main() -> Result<(), straumr_ws::Error> {
            /// let (stream, _peer) = tokio::io::duplex(64);
            /// let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
            /// ws.feed("one").await?;
            /// ws.feed("two").await?;
            /// ws.flush().await?; // one write for both
            /// # Ok(())
            /// # }
            /// ```
            pub async fn feed(&mut self, message: impl Into<Message>) -> Result<(), Error> {
                self.feed_item(Item::Message(&message.into())).await
            }

            /// Writes everything queued.
            ///
            /// # Errors
            ///
            /// [`Error::Io`]; [`WsError::CloseTimeout`] while closing;
            /// [`WsError::WriteTimeout`].
            ///
            /// # Examples
            ///
            /// See [`feed`](Self::feed).
            pub async fn flush(&mut self) -> Result<(), Error> {
                poll_fn(|cx| self.access().send(cx, |core, turn| core.poll_flush(turn))).await
            }

            /// Sends a message: [`feed`](Self::feed), then
            /// [`flush`](Self::flush). Do not send it again because this was
            /// cancelled: it may be queued already.
            ///
            /// # Errors
            ///
            /// As [`feed`](Self::feed) and [`flush`](Self::flush).
            ///
            /// # Examples
            ///
            /// See the [module](self).
            pub async fn send(&mut self, message: impl Into<Message>) -> Result<(), Error> {
                self.feed(message).await?;
                self.flush().await
            }

            /// Sends a message encoded once for many receivers (servers only).
            ///
            /// # Errors
            ///
            /// As [`send`](Self::send).
            ///
            /// # Examples
            ///
            /// See [`WebSocket::split`].
            pub async fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), Error> {
                self.feed_item(Item::Prepared(message)).await?;
                self.flush().await
            }

            /// Starts the closing handshake: queues a Close and writes it. The
            /// close timeout runs from this call. The peer may still be
            /// sending: keep receiving until `None`, or call `finish`.
            ///
            /// # Errors
            ///
            /// [`Error::Closed`] if the connection is already closing;
            /// [`Error::Protocol`] for a code or reason that may not be sent;
            /// [`Error::Io`].
            ///
            /// # Examples
            ///
            /// See the [module](self).
            pub async fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), Error> {
                let mut started = false;
                poll_fn(|cx| {
                    self.access().send(cx, |core, turn| {
                        // Reject a second explicit close, but resume our own.
                        if !started {
                            let now = core.observe(turn);
                            core.driver.sendable(now)?;
                            started = true;
                        }
                        core.poll_close(turn, code, reason)
                    })
                })
                .await
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> futures_sink::Sink<Message> for $type<S> {
            type Error = Error;

            /// Ready once nothing is queued: a `Sink` cannot say how large the
            /// next item is. Any item that `max_output` allows then has room,
            /// whatever Pongs and Pings the connection queues meanwhile; it is
            /// refused if the connection ends first.
            fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut()
                    .access()
                    .send(cx, |core, turn| core.poll_admit(None, turn))
            }

            fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
                self.get_mut().access().start_send(item)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut()
                    .access()
                    .send(cx, |core, turn| core.poll_flush(turn))
            }

            /// Writes a Close ([`CloseCode::NORMAL`]) if none was sent. It does
            /// not wait for the peer's.
            fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut().access().send(cx, |core, turn| {
                    core.poll_close(turn, CloseCode::NORMAL, "")
                })
            }
        }
    };
}

receiving!(WebSocket);
sending!(WebSocket);
receiving!(RecvHalf);
sending!(SendHalf);

// The stream is never pinned in place: every method asks for `S: Unpin`.
impl<S> Unpin for WebSocket<S> {}

#[cfg(test)]
#[test]
fn observer_can_access_the_other_half_after_a_turn() {
    use ::tokio::io::{DuplexStream, Join, duplex, join};
    use std::cell::{Cell, RefCell};

    struct Nested(bool);

    impl AsyncRead for Nested {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.0 {
                self.0 = true;
                let (writer, peer) = duplex(64);
                drop(peer);
                let stream = join(&b"BAD / HTTP/1.1\r\nHost: test\r\n\r\n"[..], writer);
                assert!(matches!(
                    pin!(accept(stream)).poll(cx),
                    Poll::Ready(Err(Error::Request(_)))
                ));
                SEEN.with_borrow(|seen| assert!(seen.is_empty()));
            }
            Poll::Pending
        }
    }
    type Other = SendHalf<Join<Nested, DuplexStream>>;
    struct Inspect;
    // own clock: it looks from inside each reading, sleep and drop.
    impl Clock for Inspect {
        fn now(&self) -> Instant {
            inspect();
            ::tokio::time::Instant::now().into_std()
        }
        fn sleep_until(&self, _: Instant) -> straumr_time::Sleep {
            inspect();
            struct Alarm;
            impl Drop for Alarm {
                fn drop(&mut self) {
                    inspect();
                    DROPPED.set(true);
                }
            }
            let alarm = Alarm;
            Box::pin(poll_fn(move |_| {
                let _ = &alarm;
                inspect();
                Poll::Pending
            }))
        }
    }
    fn inspect() {
        OTHER.with_borrow(|slot| {
            if let Some(half) = slot {
                assert!(half.0.unlocked());
                assert_eq!(half.state(), State::Open);
                READS.set(READS.get() + 1);
            }
        });
    }

    thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
        static DROPPED: Cell<bool> = const { Cell::new(false) };
        static OTHER: RefCell<Option<Other>> =
            const { RefCell::new(None) };
        static SEEN: RefCell<Vec<straumr_diagnostics::Event>> = const { RefCell::new(Vec::new()) };
    }
    fn observe(event: straumr_diagnostics::Event) {
        OTHER.with_borrow(|slot| {
            if let Some(half) = slot {
                assert!(half.0.unlocked());
                assert_eq!(half.stats(), Stats::default());
                SEEN.with_borrow_mut(|seen| seen.push(event));
            }
        });
    }

    straumr_test_support::observe(observe, || {
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let (stream, _peer) = ::tokio::io::duplex(64);
        let conn = Connection::server()
            .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(60)));
        let (mut recv, send) = WebSocket::from_upgraded_with_clock(
            join(Nested(false), stream),
            &[],
            conn,
            Arc::new(Inspect),
        )
        .split();
        OTHER.with(|slot| *slot.borrow_mut() = Some(send));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
        assert!(READS.get() >= 3);
        assert!(matches!(
            SEEN.take().as_slice(),
            [straumr_diagnostics::Event::WsRefusalWriteFailed {
                connection: 1..,
                kind: io::ErrorKind::BrokenPipe,
            }]
        ));
        assert!(!DROPPED.get());
        const NUMBER: u64 = u64::MAX;
        let ready = recv.access().receive(&mut cx, |_, _| {
            for &report in Reports::ALL {
                report.send(NUMBER);
                let inner = Reports::begin();
                report.send(NUMBER);
                inner.finish();
            }
            SEEN.with_borrow(|seen| assert!(seen.is_empty()));
            OTHER.with(|slot| assert!(slot.borrow().is_some()));
            Poll::Ready(())
        });
        assert!(ready.is_ready());
        assert!(DROPPED.get());
        OTHER.take();
        let seen = SEEN.take();
        assert_eq!(seen.len(), Reports::ALL.len() * 2);
        for &report in Reports::ALL {
            let known = seen.iter().filter(|&&e| e == report.event(NUMBER));
            let unknown = seen.iter().filter(|&&e| e == report.event(0));
            let expected = match report.event(0) == report.event(NUMBER) {
                true => 4,
                false => 2,
            };
            assert_eq!(known.count() + unknown.count(), expected);
        }
    });
}
