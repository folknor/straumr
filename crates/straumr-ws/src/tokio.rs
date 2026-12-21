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
//! [`Keepalive`](crate::Keepalive). A connection nobody receives on answers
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
//! ## The end
//!
//! One deadline, the close timeout of the keepalive, runs from the first of
//! this end's Close, the peer's, and a failure. Past it nothing is written;
//! receiving drops messages and looks only for the peer's Close, in at most
//! 1024 reads and 1 MiB. Shutting the stream down is the one thing still
//! tried then, once.
//!
//! Messages leave in order. A Close queued behind data that the peer does not
//! read may never leave, and the deadline ends the wait for it.
//!
//! A stream that cannot be written may still hold what the peer said, and why
//! it left: receiving returns what can be read at once, and then the failure.
//!
//! ## Memory
//!
//! A connection waiting for input holds no buffers. One that is sending holds
//! at most 64 KiB of queued messages, or one message when that is larger: a
//! [`feed`](WebSocket::feed) that does not fit waits. A Pong waits behind what
//! is queued.
//!
//! ## `Stream` and `Sink`
//!
//! [`WebSocket`], [`RecvHalf`], and [`SendHalf`] implement
//! `futures_core::Stream` and `futures_sink::Sink<Message>`. The methods do
//! the same, without another crate.

use std::{
    fmt,
    future::{Future, poll_fn},
    io,
    mem::MaybeUninit,
    ops::DerefMut,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Wake, Waker, ready},
    time::Duration,
};

use ::tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop::has_budget_remaining,
    time::{Instant, Sleep, sleep_until},
};

use crate::{
    close::CloseCode,
    conn::{Connection, Drain, GiveUp, Polled},
    ending::Ending,
    error::{Error, WsError, again},
    handshake::{ClientHandshake, HeadReader, ServerHandshake},
    keepalive::{Millis, Tick},
    message::{Message, Received},
    policy::{AcceptPolicy, Acceptor},
    prepared::PreparedMessage,
};

#[cfg(feature = "dial")]
pub use crate::dial::tokio::{Stream, dial};

/// One read into a connection that holds no buffer.
const STACK_READ: usize = 4096;
/// Transport calls one poll may make before it lets other tasks run.
const BUDGET: u32 = 64;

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

/// Who waits. A stream remembers one waker per direction, but both sides
/// write (the receiving one its Pongs) and share a timer, so the stream is
/// always polled with a waker that stands for both sides.
///
/// No waker is called, cloned, or dropped with a lock held: that is the
/// caller's code, and it may come straight back.
#[derive(Default)]
struct Wakers {
    slots: Mutex<Slots>,
}

#[derive(Default)]
struct Slots {
    recv: Option<Waker>,
    send: Option<Waker>,
    /// A poll is running: a wake is recorded, and delivered when it ends.
    polling: bool,
    fired: bool,
}

impl Slots {
    fn slot(&mut self, side: Side) -> &mut Option<Waker> {
        match side {
            Side::Recv => &mut self.recv,
            Side::Send => &mut self.send,
        }
    }
}

impl Wakers {
    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn forget(&self, side: Side) {
        let old = self.lock().slot(side).take();
        drop(old);
    }

    fn fire(&self) {
        let mut slots = self.lock();
        if slots.polling {
            slots.fired = true;
            return;
        }
        let woken = [slots.recv.take(), slots.send.take()];
        drop(slots);
        woken.into_iter().flatten().for_each(Waker::wake);
    }
}

impl Wake for Wakers {
    fn wake(self: Arc<Self>) {
        self.fire();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.fire();
    }
}

/// One poll of the connection by `side`. `lock` gives access to it; the lock
/// is released before anyone is woken.
///
/// Locks are taken in one order, connection then wakers. The flag that defers
/// wakes is cleared while the connection is still locked, and the wakers stay
/// locked until it is not: a wake from another thread either lands in `fired`
/// or finds the connection free.
fn drive<S, G, R>(
    wakers: &Arc<Wakers>,
    side: Side,
    cx: &mut Context<'_>,
    lock: impl FnOnce() -> G,
    run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
) -> Poll<R>
where
    G: DerefMut<Target = Core<S>>,
{
    let mine = cx.waker().clone();
    let both = Waker::from(Arc::clone(wakers));
    let mut core = lock();
    // A new poll waits for what it finds, not for what the last one did.
    core.wanted[side.index()] = None;
    let replaced = {
        let mut slots = wakers.lock();
        slots.polling = true;
        slots.slot(side).replace(mine)
    };
    let mut turn = Turn {
        cx: &mut Context::from_waker(&both),
        wakers,
        side,
        budget: BUDGET,
        spent: false,
        tell_other: false,
    };
    let result = run(&mut core, &mut turn);
    let (spent, tell_other) = (turn.spent, turn.tell_other);

    let mut slots = wakers.lock();
    slots.polling = false;
    let fired = core::mem::take(&mut slots.fired);
    // A spent budget is this side's to go on with; the other side waits for
    // the stream, or for something to have changed.
    let own = (fired || spent || result.is_ready())
        .then(|| slots.slot(side).take())
        .flatten();
    let other = (fired || tell_other)
        .then(|| slots.slot(side.other()).take())
        .flatten();
    drop(core);
    drop(slots);

    drop(replaced);
    if let Some(own) = own {
        // Ready needs no wake; the slot is only emptied.
        if result.is_pending() {
            own.wake();
        }
    }
    if let Some(other) = other {
        other.wake();
    }
    result
}

/// What one poll may use, and what it must tell.
// A turn is valid only inside the driver while it holds the connection lock.
struct Turn<'a, 'b> {
    cx: &'a mut Context<'b>,
    wakers: &'a Wakers,
    side: Side,
    budget: u32,
    /// The budget ran out: this side is woken to go on.
    spent: bool,
    /// The other side may have something to do now.
    tell_other: bool,
}

impl Turn<'_, '_> {
    /// Takes one transport call from the budget. When it is spent the task goes
    /// on in another poll.
    fn spend(&mut self) -> Poll<()> {
        if self.budget == 0 {
            self.spent = true;
            return Poll::Pending;
        }
        self.budget -= 1;
        Poll::Ready(())
    }

    /// Runs one read, and tells whether a `Pending` from it only puts the read
    /// off: the stream asked for another poll within the call, or tokio holds
    /// the task back, which then wakes it after the poll.
    fn watch_read<T>(&mut self, read: impl FnOnce(&mut Context<'_>) -> T) -> (T, bool) {
        let before = core::mem::take(&mut self.wakers.lock().fired);
        let result = read(self.cx);
        let mut slots = self.wakers.lock();
        let again = slots.fired;
        slots.fired |= before;
        (result, again || !has_budget_remaining())
    }
}

// ---------------------------------------------------------------------------
// The connection and its stream

/// Delivery of the outcome while the engine's deadline runs through
/// the last read, flush and shutdown.
enum Phase {
    Open,
    /// This end sent a Close; messages still arrive until the peer's.
    Closing,
    /// The peer's Close arrived, or the connection failed. Nothing more will
    /// be read; `outcome` is delivered once this end's last bytes are out.
    Ending(Result<Message, Error>),
    /// `outcome` was delivered. What went wrong while getting the last bytes
    /// out is the last thing to report.
    Ended(Option<Error>),
}

struct Core<S> {
    stream: S,
    conn: Connection,
    start: Instant,
    /// Boxed and there only while a deadline exists, so an idle connection
    /// without a keepalive does not pay for it.
    sleep: Option<Pin<Box<Sleep>>>,
    phase: Phase,
    ending: Ending,
    /// When each side wants to be woken, by [`Side::index`]. They share the
    /// timer, which runs for the earlier.
    wanted: [Option<Instant>; 2],
    /// The stream took bytes it was not yet asked to flush.
    unflushed: bool,
    /// Why writing stopped. It stays: each side reports it.
    write_failed: Option<io::Error>,
    read_done: bool,
    shut: bool,
}

/// A turn of writing.
enum Wrote {
    /// Everything is written and flushed.
    Nothing,
    Some,
    /// Something is left, and the deadline has passed.
    Late,
}

/// What a read came to.
enum Filled {
    /// 0 at the end of the stream.
    Bytes(usize),
    /// The budget is spent: the stream was not asked.
    Skipped,
    /// The stream was asked, and puts the answer off.
    Yielded,
    /// There is nothing to read.
    Nothing,
    Failed(io::Error),
}

impl<S> Core<S> {
    fn new(stream: S, leftover: &[u8], mut conn: Connection) -> Self {
        // Starts the idle clock; nothing can be due yet.
        let _initial_event = conn.on_time(Millis(0));
        conn.feed_all(leftover);
        let ending = Ending::new(conn.limits().close_search());
        Self {
            stream,
            conn,
            start: Instant::now(),
            sleep: None,
            phase: Phase::Open,
            ending,
            wanted: [None; 2],
            unflushed: false,
            write_failed: None,
            read_done: false,
            shut: false,
        }
    }

    fn start_deadline(&mut self) {
        self.conn.start_ending(self.start.elapsed());
    }

    /// `None` too for a timeout that is too long for the clock.
    fn deadline(&self) -> Option<Instant> {
        self.at(self.conn.close_deadline()?)
    }

    fn at(&self, at: Millis) -> Option<Instant> {
        self.start.checked_add(Duration::from_millis(at.as_u64()))
    }

    fn expired(&self) -> bool {
        self.conn.ending_expired(self.start.elapsed())
    }

    /// Enters [`Phase::Ending`]. A write that failed is the first failure, and
    /// the one to report.
    fn end(&mut self, outcome: Result<Message, Error>, turn: &mut Turn<'_, '_>) {
        self.start_deadline();
        let outcome = match (&self.write_failed, outcome) {
            (Some(e), Err(_)) => Err(Error::Io(again(e))),
            (_, outcome) => outcome,
        };
        self.phase = Phase::Ending(outcome);
        // A sender waiting for room will get none.
        turn.tell_other = true;
    }

    /// Enters [`Phase::Ended`].
    fn over(&mut self, failure: Option<Error>, turn: &mut Turn<'_, '_>) -> Phase {
        self.start_deadline();
        turn.tell_other = true;
        core::mem::replace(&mut self.phase, Phase::Ended(failure))
    }

    /// Gives up receiving: for the write that failed if one did, else for `e`.
    fn give_up(
        &mut self,
        e: Error,
        turn: &mut Turn<'_, '_>,
    ) -> Poll<Option<Result<Message, Error>>> {
        let _ = self.over(None, turn);
        let e = self
            .write_failed
            .as_ref()
            .map_or(e, |e| Error::Io(again(e)));
        self.conn.give_up(match e {
            Error::Io(_) => GiveUp::Transport,
            _ => GiveUp::CloseTimeout,
        });
        Poll::Ready(Some(Err(e)))
    }

    /// Whether this end may still queue a message.
    fn sendable(&self) -> Result<(), Error> {
        if let Some(e) = &self.write_failed {
            return Err(Error::Io(again(e)));
        }
        match self.phase {
            Phase::Open if self.conn.is_open() => Ok(()),
            _ => Err(Error::Closed),
        }
    }

    /// Waits for `deadline` at the latest. `Ready` when it has passed.
    fn poll_sleep(&mut self, deadline: Option<Instant>, turn: &mut Turn<'_, '_>) -> Poll<()> {
        let (own, other) = (turn.side.index(), turn.side.other().index());
        self.wanted[own] = deadline;
        loop {
            let Some(first) = self.wanted.into_iter().flatten().min() else {
                self.sleep = None;
                return Poll::Pending;
            };
            // budget: fixed: one timer
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(sleep_until(first)));
            // A timer that fires too early is looked at again then: moving it
            // with every message would cost more than the odd extra wake.
            if sleep.is_elapsed() || sleep.deadline() > first {
                sleep.as_mut().reset(first);
            }
            ready!(sleep.as_mut().poll(turn.cx));
            // Both times are looked at, so that one whose side is gone does
            // not keep the timer firing.
            let now = Instant::now();
            let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
            if due(self.wanted[other]) {
                self.wanted[other] = None;
                turn.tell_other = true;
            }
            if due(self.wanted[own]) {
                self.wanted[own] = None;
                return Poll::Ready(());
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Core<S> {
    /// One transport call towards an empty output queue. An error stops all
    /// writing, and so does the deadline.
    fn poll_write(&mut self, turn: &mut Turn<'_, '_>) -> Poll<io::Result<Wrote>> {
        if let Some(e) = &self.write_failed {
            return Poll::Ready(Err(again(e)));
        }
        let flush = self.conn.buffered_output() == 0;
        if flush && !self.unflushed {
            return Poll::Ready(Ok(Wrote::Nothing));
        }
        if self.expired() {
            // The receiving side has the end to come to.
            turn.tell_other |= turn.side == Side::Send;
            return Poll::Ready(Ok(Wrote::Late));
        }
        ready!(turn.spend());
        let result = if flush {
            match ready!(Pin::new(&mut self.stream).poll_flush(turn.cx)) {
                Ok(()) => {
                    self.unflushed = false;
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
                Err(e) => Err(e),
            }
        } else {
            let queued = self.conn.output();
            match ready!(Pin::new(&mut self.stream).poll_write(turn.cx, queued)) {
                Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.conn.advance_output(n);
                    self.unflushed = true;
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
                Err(e) => Err(e),
            }
        };
        // A sender may be waiting for the room this made, and the receiving
        // side for the last byte to leave.
        if turn.side == Side::Recv || matches!(self.phase, Phase::Ending(_)) {
            turn.tell_other = true;
        }
        Poll::Ready(match result {
            Ok(()) => Ok(Wrote::Some),
            Err(e) => {
                turn.tell_other = true;
                self.write_failed = Some(again(&e));
                self.start_deadline();
                Err(e)
            }
        })
    }

    /// One transport call that makes room in the queue.
    fn poll_room(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        Poll::Ready(match ready!(self.poll_write(turn)) {
            Ok(Wrote::Nothing | Wrote::Some) => Ok(()),
            Ok(Wrote::Late) => Err(WsError::CloseTimeout.into()),
            Err(e) => Err(Error::Io(e)),
        })
    }

    /// Everything queued, written and flushed.
    fn poll_drain(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        while self.conn.buffered_output() > 0 || self.unflushed {
            ready!(self.poll_room(turn))?;
        }
        Poll::Ready(Ok(()))
    }

    /// One read into the engine.
    fn poll_fill(&mut self, turn: &mut Turn<'_, '_>, read_limit: usize) -> Filled {
        if turn.spend().is_pending() {
            return Filled::Skipped;
        }
        let stream = Pin::new(&mut self.stream);
        let (result, again, n) = if self.conn.holds_input() {
            let bytes = self.conn.read_buf();
            let size = read_limit.min(bytes.len());
            let mut buf = ReadBuf::new(&mut bytes[..size]);
            let (result, again) = turn.watch_read(|cx| stream.poll_read(cx, &mut buf));
            let n = buf.filled().len();
            if matches!(result, Poll::Ready(Ok(()))) {
                self.conn.commit(n);
            }
            (result, again, n)
        } else {
            // Most polls of an idle connection find nothing: they must not
            // allocate a buffer to learn that.
            let size = STACK_READ
                .min(self.conn.limits().input_buffer())
                .min(read_limit);
            let mut stack = [const { MaybeUninit::<u8>::uninit() }; STACK_READ];
            let mut buf = ReadBuf::uninit(stack.get_mut(..size).unwrap_or(&mut []));
            let (result, again) = turn.watch_read(|cx| stream.poll_read(cx, &mut buf));
            if matches!(result, Poll::Ready(Ok(()))) {
                self.conn.feed_all(buf.filled());
            }
            (result, again, buf.filled().len())
        };
        match result {
            Poll::Ready(Ok(())) => Filled::Bytes(n),
            Poll::Ready(Err(e)) => Filled::Failed(e),
            Poll::Pending if again => Filled::Yielded,
            Poll::Pending => Filled::Nothing,
        }
    }

    fn poll_recv(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Option<Result<Message, Error>>> {
        self.poll_receive(turn, Connection::poll_message, core::convert::identity)
    }

    fn poll_recv_into(
        &mut self,
        turn: &mut Turn<'_, '_>,
        into: &mut Vec<u8>,
    ) -> Poll<Option<Result<Received, Error>>> {
        self.poll_receive(turn, |conn| conn.poll_into(into), Received::Control)
    }

    fn poll_receive<T>(
        &mut self,
        turn: &mut Turn<'_, '_>,
        mut poll_message: impl FnMut(&mut Connection) -> Result<Polled<T>, WsError>,
        wrap_close: impl FnOnce(Message) -> T,
    ) -> Poll<Option<Result<T, Error>>> {
        // Something was read in this poll. Before that, time that passed may
        // be the caller's: its input is still in the stream.
        let mut read = false;
        // The stream put a read off: it is not asked again in this poll, and
        // wakes this side by itself.
        let mut put_off = false;
        loop {
            match &mut self.phase {
                Phase::Open | Phase::Closing => {}
                Phase::Ending(_) => {
                    return self.poll_end(turn).map(|r| Some(r.map(wrap_close)));
                }
                Phase::Ended(failure) => return Poll::Ready(failure.take().map(Err)),
            }
            let late = self.expired();
            // The close search discards data, so it must leave the caller's buffer alone.
            let polled = if late {
                self.conn.poll_close_search()
            } else {
                poll_message(&mut self.conn)
            };
            match polled {
                Ok(Polled::Close(message)) => {
                    self.end(Ok(message), turn);
                    continue;
                }
                // Only the peer's Close is still looked for.
                Ok(Polled::Discarded) => continue,
                Ok(Polled::Message(message)) => {
                    // An unfinished message may be overdue behind this one.
                    // The connection fails now; the caller hears of it next.
                    if let Err(e) = self.conn.check_progress(self.start.elapsed()) {
                        self.end(Err(e.into()), turn);
                    }
                    // The Pong leaves now if it can. A failure or a wait is
                    // found again by the next poll.
                    drop(self.poll_drain(turn));
                    return Poll::Ready(Some(Ok(message)));
                }
                // Frames that complete no message must not keep the clock
                // from being looked at. Past the deadline the search has its
                // own bound, and a frame that is overdue may stand in front
                // of the Close.
                Ok(Polled::NeedInput) if read && !late => {
                    if let Err(e) = self.conn.check_progress(self.start.elapsed()) {
                        self.end(Err(e.into()), turn);
                        continue;
                    }
                }
                Ok(Polled::NeedInput) => {}
                Ok(Polled::Closed) => {
                    let _ = self.over(None, turn);
                    continue;
                }
                Err(e) => {
                    self.end(Err(e.into()), turn);
                    continue;
                }
            }
            if late && self.ending.exhausted() {
                return self
                    .give_up(WsError::CloseTimeout.into(), turn)
                    .map(|r| r.map(|r| r.map(wrap_close)));
            }

            // A write and a read take turns, so that neither a slow reader
            // nor a busy sender on the other side holds up the other way. A
            // write that fails does not stop the reading: what the peer said
            // before it left may be there.
            let wrote = matches!(self.poll_write(turn), Poll::Ready(Ok(Wrote::Some)));
            let filled = if put_off {
                Filled::Yielded
            } else {
                let limit = if late {
                    self.ending.remaining()
                } else {
                    usize::MAX
                };
                self.poll_fill(turn, limit)
            };
            match filled {
                Filled::Bytes(0) => {
                    self.read_done = true;
                    self.conn.feed_eof();
                    continue;
                }
                Filled::Bytes(n) => {
                    read = true;
                    if late {
                        self.ending.searched(n);
                    }
                    continue;
                }
                Filled::Failed(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if late {
                        self.ending.searched(0);
                    }
                    continue;
                }
                Filled::Failed(e) => {
                    self.read_done = true;
                    return self
                        .give_up(Error::Io(e), turn)
                        .map(|r| r.map(|r| r.map(wrap_close)));
                }
                // This side is woken to go on.
                Filled::Skipped => return Poll::Pending,
                Filled::Yielded => {
                    if late && !put_off {
                        self.ending.searched(0);
                    }
                    put_off = true;
                }
                // Only now: whatever the stream held was read and parsed, so a
                // caller that was slow to come back is not an idle peer.
                Filled::Nothing => {
                    let now = self.start.elapsed();
                    if self.write_failed.is_some() || self.conn.ending_expired(now) {
                        return self
                            .give_up(WsError::CloseTimeout.into(), turn)
                            .map(|r| r.map(|r| r.map(wrap_close)));
                    }
                    match self.conn.tick(now) {
                        Ok(Tick::PingQueued) => continue,
                        Ok(Tick::Nothing) => {}
                        Err(e) => {
                            self.end(Err(e.into()), turn);
                            continue;
                        }
                    }
                }
            }
            if wrote {
                continue;
            }
            let deadline = self.conn.next_deadline().and_then(|at| self.at(at));
            if self.poll_sleep(deadline, turn).is_ready() && !put_off {
                continue;
            }
            self.conn.release_buffers();
            return Poll::Pending;
        }
    }

    /// Gets this end's last bytes out, then delivers the outcome.
    fn poll_end(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<Message, Error>> {
        let failure = loop {
            match self.poll_drain(turn) {
                // Tried once even past the deadline: it is how a connection
                // ends.
                Poll::Ready(Ok(())) => match self.poll_shutdown(Drain::Drained, turn) {
                    Poll::Ready(result) => break result.err().map(Error::Io),
                    Poll::Pending if turn.spent => return Poll::Pending,
                    Poll::Pending if self.expired() => break Some(WsError::CloseTimeout.into()),
                    Poll::Pending => {}
                },
                Poll::Ready(Err(e)) => {
                    if self.write_failed.is_some() {
                        self.conn.give_up(GiveUp::Transport);
                    } else {
                        self.conn.expire_transport();
                    }
                    break Some(e);
                }
                Poll::Pending if turn.spent => return Poll::Pending,
                Poll::Pending => {}
            }
            ready!(self.poll_sleep(self.deadline(), turn));
        };
        // A connection that failed has said so: that its last bytes did not
        // leave either is no news.
        let failure = failure.filter(|_| matches!(self.phase, Phase::Ending(Ok(_))));
        self.conn.release_memory();
        if self.wanted == [None, None] {
            self.sleep = None;
        }
        match self.over(failure, turn) {
            Phase::Ending(outcome) => Poll::Ready(outcome),
            // Only called while ending.
            _ => Poll::Ready(Err(Error::Closed)),
        }
    }

    /// Do what is due now. A clean client may still need EOF in poll_linger.
    fn poll_shutdown(&mut self, drain: Drain, turn: &mut Turn<'_, '_>) -> Poll<io::Result<()>> {
        if self.expired() {
            self.conn.expire_transport();
        }
        if !self.conn.transport_end(drain) {
            return Poll::Ready(Ok(()));
        }
        while !self.shut {
            ready!(turn.spend());
            match ready!(Pin::new(&mut self.stream).poll_shutdown(turn.cx)) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted && !self.expired() => {}
                // The peer closed first: nothing is left to shut down.
                Err(e) if e.kind() != io::ErrorKind::NotConnected => return Poll::Ready(Err(e)),
                _ => self.shut = true,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Queues `item` once there is room for it.
    fn poll_feed(&mut self, item: &Item<'_>, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        loop {
            self.sendable()?;
            let queued = self.conn.buffered_output();
            // A Close is small, has room of its own, and starts the deadline
            // that bounds the wait for what is in front of it.
            if item.is_close()
                || queued == 0
                || queued.saturating_add(item.size(&self.conn)) <= self.conn.limits().send_ahead()
            {
                match item.queue(&mut self.conn) {
                    Ok(()) => {
                        if item.is_close() {
                            self.closing(turn);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    // The caller's own `max_output` is below what is queued.
                    Err(WsError::OutputFull) if queued > 0 => {}
                    Err(e) => return Poll::Ready(Err(Error::refused(e))),
                }
            }
            ready!(self.poll_room(turn))?;
        }
    }

    /// This end's Close is queued: its deadline starts now, not when it is
    /// written.
    fn closing(&mut self, turn: &mut Turn<'_, '_>) {
        self.phase = Phase::Closing;
        self.start_deadline();
        turn.tell_other = true;
    }

    fn poll_flush(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        loop {
            if self.conn.buffered_output() == 0 && !self.unflushed {
                return Poll::Ready(Ok(()));
            }
            if let Some(e) = &self.write_failed {
                return Poll::Ready(Err(Error::Io(again(e))));
            }
            // The connection is over, or must be: what is left stays here.
            if matches!(self.phase, Phase::Ended(_)) {
                return Poll::Ready(Err(Error::Closed));
            }
            if let Poll::Ready(result) = self.poll_drain(turn) {
                return Poll::Ready(result);
            }
            // While open, only the caller bounds this; a Close has a deadline.
            if matches!(self.phase, Phase::Open) || turn.spent {
                return Poll::Pending;
            }
            ready!(self.poll_sleep(self.deadline(), turn));
        }
    }

    /// The rest of the closing handshake, after the outcome was delivered:
    /// whatever still arrives is thrown away until the peer closes the
    /// stream, and a client closes after that. The deadline, which runs since
    /// the connection began to end, bounds it; a peer that never lets go of
    /// the stream is no error.
    fn poll_linger(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        let mut scratch = [const { MaybeUninit::<u8>::uninit() }; STACK_READ];
        // A shutdown can flush bytes abandoned on a failed or late write.
        if self.unflushed {
            return Poll::Ready(Ok(()));
        }
        while !self.read_done && self.write_failed.is_none() && !self.expired() {
            if turn.spend().is_pending() {
                return Poll::Pending;
            }
            let mut buf = ReadBuf::uninit(&mut scratch);
            match Pin::new(&mut self.stream).poll_read(turn.cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().is_empty() {
                        self.read_done = true;
                        self.conn.feed_eof();
                    }
                }
                // The outcome was delivered. Record the transport failure
                // without reporting a second error.
                Poll::Ready(Err(e)) if e.kind() != io::ErrorKind::Interrupted => {
                    self.read_done = true;
                    self.conn.give_up(GiveUp::Transport);
                }
                Poll::Ready(Err(_)) => {}
                Poll::Pending => ready!(self.poll_sleep(self.deadline(), turn)),
            }
        }
        let drain = if self.write_failed.is_some() || self.conn.buffered_output() > 0 {
            Drain::Abandoned
        } else {
            Drain::Drained
        };
        loop {
            match self.poll_shutdown(drain, turn) {
                Poll::Ready(result) => return Poll::Ready(result.map_err(Error::Io)),
                Poll::Pending if turn.spent => return Poll::Pending,
                Poll::Pending if self.expired() => {
                    return Poll::Ready(Err(WsError::CloseTimeout.into()));
                }
                Poll::Pending => ready!(self.poll_sleep(self.deadline(), turn)),
            }
        }
    }

    /// See [`WebSocket::finish`]. An error ends the wait, so that it is
    /// returned and never held by a future that may be dropped.
    fn poll_finish(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        if matches!(self.phase, Phase::Open) && self.conn.is_open() && self.write_failed.is_none() {
            self.conn.close(CloseCode::NORMAL, "")?;
            self.closing(turn);
        }
        loop {
            match ready!(self.poll_recv(turn)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(e)),
                None => break,
            }
        }
        self.poll_linger(turn)
    }
}

/// What is sent.
enum Item<'a> {
    Message(&'a Message),
    Prepared(&'a PreparedMessage),
    Close(CloseCode, &'a str),
}

impl Item<'_> {
    /// The most bytes it can take in the output queue.
    fn size(&self, conn: &Connection) -> usize {
        let payload = match self {
            Self::Prepared(m) => return m.len(),
            Self::Message(Message::Text(t)) => t.len(),
            Self::Message(Message::Binary(b)) => b.len(),
            Self::Message(_) | Self::Close(..) => 125,
        };
        let frame = usize::try_from(conn.limits().send_frame()).unwrap_or(usize::MAX);
        let headers = (payload / frame + 1).saturating_mul(crate::frame::MAX_HEADER_LEN);
        payload.saturating_add(headers)
    }

    fn queue(&self, conn: &mut Connection) -> Result<(), WsError> {
        match self {
            Self::Message(m) => conn.send(m),
            Self::Prepared(m) => conn.send_prepared(m),
            Self::Close(code, reason) => conn.close(*code, reason),
        }
    }

    fn is_close(&self) -> bool {
        matches!(self, Self::Close(..) | Self::Message(Message::Close(_)))
    }
}

// ---------------------------------------------------------------------------
// Opening

async fn read_some<S: AsyncRead + Unpin>(stream: &mut S, into: &mut Vec<u8>) -> io::Result<()> {
    poll_fn(|cx| {
        let mut chunk = [const { MaybeUninit::<u8>::uninit() }; crate::head::HEAD_CHUNK];
        let mut buf = ReadBuf::uninit(&mut chunk);
        ready!(Pin::new(&mut *stream).poll_read(cx, &mut buf))?;
        if buf.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        // budget: max_head: the callers stop at `MAX_HEAD`
        // (`HeadTooLarge`), so this holds at most that plus one read.
        into.extend_from_slice(buf.filled());
        Poll::Ready(Ok(()))
    })
    .await
}

async fn write_all<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> io::Result<()> {
    crate::head::send(
        stream,
        bytes,
        |stream, cx, bytes| Pin::new(stream).poll_write(cx, bytes),
        |stream, cx| Pin::new(stream).poll_flush(cx),
    )
    .await
}

/// Accepts a WebSocket on `stream` with the default policy
/// ([`AcceptPolicy::new`]: same-origin): reads the request head, writes the
/// `101` or the refusal, and returns the connection.
///
/// There is no timeout on the peer's request: wrap this in
/// `tokio::time::timeout`.
///
/// # Errors
///
/// [`Error::Io`]; [`Error::Handshake`] after the refusal was written.
///
/// # Examples
///
/// See the [module](self).
pub async fn accept<S>(stream: S) -> Result<WebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Ok(accept_with(stream, &AcceptPolicy::new()).await?.0)
}

/// As [`accept`] with a policy; also returns the request, for routing on its
/// target.
///
/// # Errors
///
/// As [`accept`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy, ClientHandshake, tokio as ws};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let (client, server) = tokio::io::duplex(1024);
/// let policy = AcceptPolicy::new().with_protocols(&["jmap"])?;
/// let offer = ClientHandshake::try_new()?
///     .with_protocols(&["jmap"])
///     .with_header("authorization", b"Bearer t");
/// let (accepted, connected) = tokio::join!(
///     ws::accept_with(server, &policy),
///     ws::connect_with(client, "a.example", "/ws", &offer),
/// );
/// assert_eq!(accepted?.1.target(), "/ws");
/// assert_eq!(connected?.1.as_deref(), Some("jmap"));
/// # Ok(())
/// # }
/// ```
pub async fn accept_with<S>(
    mut stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, ServerHandshake), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut acceptor = Acceptor::with_policy(policy.clone());
    let mut buf = Vec::new();
    loop {
        read_some(&mut stream, &mut buf).await?;
        match acceptor.reply(&buf) {
            Ok(None) => {}
            Ok(Some(accepted)) => {
                write_all(&mut stream, &accepted.response).await?;
                let ws = WebSocket::from_upgraded(stream, &[], accepted.connection);
                return Ok((ws, accepted.handshake));
            }
            Err((refused, response)) => {
                // Best effort: the refusal is the error that matters.
                if let Err(error) = write_all(&mut stream, &response).await {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::WsRefusalWriteFailed { kind: error.kind() }
                    );
                }
                return Err(Error::Handshake(refused));
            }
        }
    }
}

/// Opens a WebSocket over `stream` as a client: writes the request for `path`
/// on `host` with a fresh nonce, verifies the `101`, and returns the
/// connection. [`WsUrl`](crate::WsUrl) takes both out of a URL.
///
/// # Errors
///
/// [`Error::Io`], [`Error::Handshake`].
///
/// # Examples
///
/// See the [module](self).
pub async fn connect<S>(stream: S, host: &str, path: &str) -> Result<WebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handshake = ClientHandshake::try_new()?;
    Ok(connect_with(stream, host, path, &handshake).await?.0)
}

/// As [`connect`] with a prepared [`ClientHandshake`] (subprotocols, `Origin`,
/// extra headers, limits, keepalive); also returns the selected subprotocol.
/// Make a new handshake for each connection: its nonce is for one.
///
/// # Errors
///
/// As [`connect`].
///
/// # Examples
///
/// See [`accept_with`].
pub async fn connect_with<S>(
    mut stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(WebSocket<S>, Option<String>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    handshake.write_request(host, path, &mut buf)?;
    write_all(&mut stream, &buf).await?;
    buf.clear();
    let mut reader = HeadReader::new();
    loop {
        read_some(&mut stream, &mut buf).await?;
        if let Some((verified, len)) = reader.upgrade(handshake, &buf)? {
            // budget: max_head: a protocol this client offered
            let protocol = verified.protocol.map(String::from);
            let connection = handshake.connection()?;
            let leftover = buf.get(len..).unwrap_or(&[]);
            return Ok((
                WebSocket::from_upgraded(stream, leftover, connection),
                protocol,
            ));
        }
    }
}

/// Accepts an upgrade within one absolute deadline, including the reply.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`accept_with`].
///
/// # Examples
///
/// See [`accept_with`].
pub async fn accept_until<S>(
    stream: S,
    policy: &AcceptPolicy,
    deadline: Instant,
) -> Result<(WebSocket<S>, ServerHandshake), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    opening_until(deadline, accept_with(stream, policy)).await
}

/// Opens a client handshake within one absolute deadline.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`connect_with`].
///
/// # Examples
///
/// See [`connect_with`].
pub async fn connect_until<S>(
    stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    deadline: Instant,
) -> Result<(WebSocket<S>, Option<String>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    opening_until(deadline, connect_with(stream, host, path, handshake)).await
}

async fn opening_until<T>(
    deadline: Instant,
    opening: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut).into());
    }
    ::tokio::time::timeout_at(deadline, opening)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

// ---------------------------------------------------------------------------
// The public types

/// A WebSocket over an async stream.
///
/// # Examples
///
/// See the [module](self).
pub struct WebSocket<S> {
    core: Core<S>,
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

struct Shared<S> {
    core: Mutex<Core<S>>,
    wakers: Arc<Wakers>,
}

impl<S> Shared<S> {
    fn lock(&self) -> MutexGuard<'_, Core<S>> {
        self.core.lock().unwrap_or_else(|poisoned| {
            let mut core = poisoned.into_inner();
            core.start_deadline();
            core.conn.give_up(GiveUp::Transport);
            core.phase = Phase::Ended(Some(Error::Closed));
            self.core.clear_poison();
            core
        })
    }
}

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
            .field("connection", &self.core.conn)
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
    /// [`AcceptPolicy::connection`] or [`ClientHandshake::connection`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Message, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), straumr_ws::Error> {
    /// let (_client, stream) = tokio::io::duplex(1024);
    /// // A masked "Hello" that arrived with the request head.
    /// let leftover = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
    /// let mut ws = WebSocket::from_upgraded(stream, &leftover, AcceptPolicy::new().connection());
    /// assert_eq!(ws.recv().await.transpose()?, Some(Message::text("Hello")));
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_upgraded(stream: S, leftover: &[u8], connection: Connection) -> Self {
        Self {
            core: Core::new(stream, leftover, connection),
            wakers: Arc::default(),
        }
    }

    /// Splits into halves that two tasks can hold. Both work on one
    /// connection, locked only within a poll.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Connection, Message, PreparedMessage, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (a, b) = tokio::io::duplex(1024);
    /// let server = WebSocket::from_upgraded(a, &[], AcceptPolicy::new().connection());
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
        let shared = Arc::new(Shared {
            core: Mutex::new(self.core),
            wakers: self.wakers,
        });
        (RecvHalf(Arc::clone(&shared)), SendHalf(shared))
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
        &self.core.conn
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

    fn drive<R>(
        &mut self,
        side: Side,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
    ) -> Poll<R> {
        let core = &mut self.core;
        drive(&self.wakers, side, cx, move || core, run)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RecvHalf<S> {
    fn drive<R>(
        &mut self,
        side: Side,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
    ) -> Poll<R> {
        drive(&self.0.wakers, side, cx, || self.0.lock(), run)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SendHalf<S> {
    fn drive<R>(
        &mut self,
        side: Side,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
    ) -> Poll<R> {
        drive(&self.0.wakers, side, cx, || self.0.lock(), run)
    }
}

/// The receiving methods, on the whole socket and on its receiving half.
macro_rules! receiving {
    ($type:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin> $type<S> {
            /// The next message, Ping, Pong, or Close; `None` once the
            /// connection is over. Pings are already answered.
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
                poll_fn(|cx| self.drive(Side::Recv, cx, |core, turn| core.poll_recv(turn))).await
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
                    self.drive(Side::Recv, cx, |core, turn| core.poll_recv_into(turn, into))
                })
                .await
            }

            /// Completes the closing handshake, starting it with
            /// [`CloseCode::NORMAL`] if nobody has: drops what still arrives
            /// until the peer's Close, and then until the peer closes the
            /// stream, so that nothing this end wrote is lost to a reset. All
            /// of it within the close timeout of the
            /// [`Keepalive`](crate::Keepalive), 5 s by default. It waits for
            /// the peer as long as that and no longer: a stream the peer never
            /// closes is no error.
            ///
            /// # Errors
            ///
            /// As [`recv`](Self::recv), for what it has not returned yet. An
            /// error ends the call; another one shuts the stream down.
            ///
            /// # Examples
            ///
            /// See the [module](self).
            pub async fn finish(&mut self) -> Result<(), Error> {
                poll_fn(|cx| self.drive(Side::Recv, cx, |core, turn| core.poll_finish(turn))).await
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> futures_core::Stream for $type<S> {
            type Item = Result<Message, Error>;

            fn poll_next(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Message, Error>>> {
                self.get_mut()
                    .drive(Side::Recv, cx, |core, turn| core.poll_recv(turn))
            }
        }
    };
}

/// The sending methods, on the whole socket and on its sending half.
macro_rules! sending {
    ($type:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin> $type<S> {
            async fn feed_item(&mut self, item: Item<'_>) -> Result<(), Error> {
                poll_fn(|cx| self.drive(Side::Send, cx, |core, turn| core.poll_feed(&item, turn)))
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
            /// [`Error::Io`]; [`WsError::CloseTimeout`] while closing.
            ///
            /// # Examples
            ///
            /// See [`feed`](Self::feed).
            pub async fn flush(&mut self) -> Result<(), Error> {
                poll_fn(|cx| self.drive(Side::Send, cx, |core, turn| core.poll_flush(turn))).await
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
                self.feed_item(Item::Close(code, reason)).await?;
                self.flush().await
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> futures_sink::Sink<Message> for $type<S> {
            type Error = Error;

            /// Ready once nothing is queued: a `Sink` cannot say how large the
            /// next item is. Any item that `max_output` allows then has room,
            /// whatever Pongs and Pings the connection queues meanwhile; it is
            /// refused if the connection ends first.
            fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut().drive(Side::Send, cx, |core, turn| {
                    loop {
                        core.sendable()?;
                        if core.conn.buffered_output() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        ready!(core.poll_room(turn))?;
                    }
                })
            }

            fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
                let mut cx = Context::from_waker(Waker::noop());
                let queued = self.get_mut().drive(Side::Send, &mut cx, |core, turn| {
                    // Not `poll_feed`: the sink was ready, or the caller broke
                    // its contract and `max_output` is the only bound.
                    Poll::Ready(core.sendable().and_then(|()| {
                        let item = Item::Message(&item);
                        item.queue(&mut core.conn).map_err(Error::refused)?;
                        if item.is_close() {
                            core.closing(turn);
                        }
                        Ok(())
                    }))
                });
                match queued {
                    Poll::Ready(result) => result,
                    Poll::Pending => Ok(()),
                }
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut()
                    .drive(Side::Send, cx, |core, turn| core.poll_flush(turn))
            }

            /// Writes a Close ([`CloseCode::NORMAL`]) if none was sent. It does
            /// not wait for the peer's.
            fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut().drive(Side::Send, cx, |core, turn| {
                    if core.sendable().is_ok() {
                        core.conn.close(CloseCode::NORMAL, "")?;
                        core.closing(turn);
                    }
                    core.poll_flush(turn)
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
