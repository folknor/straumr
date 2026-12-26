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
//! it left. After a write failure, receiving gives the reactor one more turn when
//! a read finds nothing, and again after each input that came. Then it reports the
//! failure.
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

use std::{
    fmt,
    future::poll_fn,
    io,
    mem::MaybeUninit,
    ops::DerefMut,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Wake, Waker, ready},
    time::{Duration, Instant},
};

use ::tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop::has_budget_remaining,
};

pub use straumr_time::TokioClock;
use straumr_time::{Clock, Cutoff, Deadline, Sleep, over};
use sync_wrapper::SyncWrapper;

use crate::{
    AcceptPolicy, ClientHandshake, ServerHandshake,
    close::CloseCode,
    conn::{Connection, Polled},
    ending::{Attempts, Driver, ReadFeedback, Request, Step, elapsed},
    error::{Error, WsError},
    keepalive::{Keepalive, Millis},
    message::{Message, Received},
    opening::{self, OpeningIo, RefusingIo, Unopened},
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

    /// The other half's next poll then lets this one's timer go. The
    /// connection is not locked: a half can be dropped from inside a poll
    /// that holds it.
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
        let (recv, send) = (slots.recv.take(), slots.send.take());
        drop(slots);
        run_both(|| wake(recv), || wake(send));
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

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Runs both, whatever the first does: the second is the other half's only wake,
/// while the first can be that of a task that is long gone. The first panic goes on.
fn run_both(first: impl FnOnce(), second: impl FnOnce()) {
    match catch_unwind(AssertUnwindSafe(first)) {
        Ok(()) => second(),
        Err(panic) => {
            contain(second);
            resume_unwind(panic);
        }
    }
}

/// Runs what may panic where another panic is already on its way.
fn contain(work: impl FnOnce()) {
    if let Err(panic) = catch_unwind(AssertUnwindSafe(work))
        && let Err(again) = catch_unwind(AssertUnwindSafe(|| drop(panic)))
    {
        std::mem::forget(again);
    }
}

// A synchronous turn can be nested by a transport. Restore the enclosing
// turn before calling user code. Count repeated Pings without allocating
// an event per frame while the connection is locked.
use straumr_diagnostics::Event as Diagnostic;

const EVENTS: [Diagnostic; 5] = [
    Diagnostic::WsPongSuppressed,
    Diagnostic::WsCloseTimeout,
    Diagnostic::WsIdleTimeout,
    Diagnostic::EntropyUnavailable,
    Diagnostic::WsWriteTimeout,
];

thread_local! {
    static PENDING: std::cell::Cell<Option<[usize; EVENTS.len()]>> = const {
        std::cell::Cell::new(None)
    };
}

pub(super) fn defer(event: Diagnostic) -> bool {
    PENDING.with(|slot| {
        let Some(mut counts) = slot.get() else {
            return false;
        };
        let Some(index) = EVENTS.iter().position(|&item| item == event) else {
            return false;
        };
        if let Some(count) = counts.get_mut(index) {
            *count = count.saturating_add(1);
        }
        slot.set(Some(counts));
        true
    })
}

struct Reports(Option<[usize; EVENTS.len()]>);

impl Reports {
    fn begin() -> Self {
        Self(PENDING.replace(Some([0; EVENTS.len()])))
    }

    fn finish(self) {
        let counts = PENDING.get().unwrap_or_default();
        drop(self);
        for (event, count) in EVENTS.into_iter().zip(counts) {
            for _ in 0..count {
                // To the enclosing turn, if there is one: it holds a lock still.
                crate::report_engine(event);
            }
        }
    }
}

impl Drop for Reports {
    fn drop(&mut self) {
        PENDING.set(self.0);
    }
}

/// One poll of the connection by `side`. `lock` gives access to it; the lock
/// is released before anyone is woken.
///
/// Locks are taken in one order, connection then wakers. The flag that defers
/// wakes is cleared while the connection is still locked, and the wakers stay
/// locked until it is not: a wake from another thread either lands in `fired`
/// or finds the connection free.
///
/// The stream, the clock and its sleeps are the caller's code too, and may panic.
/// That ends the connection, and it goes on from here only after the same steps: a
/// flag left standing, or a lock, would leave the other half asleep for good.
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
    let reports = Reports::begin();
    let mut core = lock();
    // A new poll waits for what it finds, not for what the last one did.
    core.wanted[side.index()] = None;
    let replaced = {
        let mut slots = wakers.lock();
        slots.polling = true;
        // Without a waker the other side is gone, was cancelled, or has been
        // woken and will say again what it waits for. Its old deadline would
        // only keep this side busy.
        if slots.slot(side.other()).is_none() {
            core.wanted[side.other().index()] = None;
        }
        slots.slot(side).replace(mine)
    };
    let mut turn = Turn {
        cx: &mut Context::from_waker(&both),
        wakers,
        side,
        budget: TURN,
        spent: false,
        tell_other: false,
    };
    // Both halves need to learn of a Close or a failure even when the
    // transport itself has no wake to give.
    let state = core.driver.conn.state();
    // Out here, so that a panic after it does not drop it under the lock.
    let mut result = Poll::Pending;
    let caught = catch_unwind(AssertUnwindSafe(|| {
        result = run(&mut core, &mut turn);
        if core.wanted == [None, None] {
            core.timer = None;
        }
    }));
    if let Err(panic) = caught {
        core.driver.abort();
        core.panicked = true;
        core.wanted = [None; 2];
        let timer = core.timer.take();
        let mut slots = wakers.lock();
        slots.polling = false;
        slots.fired = false;
        let own = slots.slot(side).take();
        let other = slots.slot(side.other()).take();
        drop(core);
        drop(slots);
        // Whatever else goes wrong, this panic is the one to tell.
        contain(|| reports.finish());
        contain(|| wake(other));
        contain(|| drop(own));
        contain(|| drop(replaced));
        contain(|| drop(timer));
        contain(|| drop(result));
        resume_unwind(panic);
    }
    turn.tell_other |= state != core.driver.conn.state();
    // This side may have used up the timer both waited on and stopped before
    // it armed the next: the other one has to arm its own.
    if core.timer.is_none() && core.wanted[side.other().index()].is_some() {
        turn.tell_other = true;
    }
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

    // Ready needs no wake; the slot is only emptied.
    let (own, done) = if result.is_pending() {
        (own, None)
    } else {
        (None, own)
    };
    let mine = || run_both(|| drop(done), || wake(own));
    let notify = || run_both(|| drop(replaced), || run_both(mine, || wake(other)));
    run_both(notify, || reports.finish());
    result
}

/// What one poll may use, and what it must tell.
// A turn is valid only inside the driver while it holds the connection lock.
struct Turn<'a, 'b> {
    cx: &'a mut Context<'b>,
    wakers: &'a Wakers,
    side: Side,
    budget: usize,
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

    /// A receiver makes room for the sender. A sender can finish the
    /// receiver's held echo or fail the stream. Ordinary send progress
    /// leaves a receiver waiting for input asleep.
    fn wrote(&mut self, driver: &Driver) {
        self.tell_other |=
            self.side == Side::Recv || !driver.conn.is_open() || driver.output_abandoned();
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

struct Timer {
    /// What the sleep is armed for, not always what a side wants.
    at: Instant,
    /// Only reached through `&mut`: the wrapper keeps a [`WebSocket`] `Sync`
    /// without asking that of a clock's sleep, and adds nothing to its size,
    /// which every idle connection pays for.
    sleep: SyncWrapper<Sleep>,
}

struct Core<S> {
    stream: S,
    driver: Driver,
    /// The stream says that it is shut down: the peer closed first. TLS can
    /// mean its goodbye by that, and then its flush says so too.
    shut_already: bool,
    /// A pending read after a failed write has given the reactor a turn, and
    /// nothing was read since.
    retried_read: bool,
    /// A poll did. The driver is at its end, and the clock may be what panicked.
    panicked: bool,
    clock: Arc<dyn Clock>,
    start: Instant,
    timer: Option<Timer>,
    /// Both halves share the timer for the earlier deadline.
    wanted: [Option<Instant>; 2],
}

impl<S> Core<S> {
    fn elapsed(&self) -> Duration {
        if self.panicked {
            // Nothing depends on the time any more.
            return Duration::ZERO;
        }
        elapsed(self.start, self.clock.now())
    }

    // A single Cutoff::wait would hide intermediate wakes. At each step
    // either half can be the one polling and either deadline can be due.
    fn poll_sleep(&mut self, at: Option<Millis>, turn: &mut Turn<'_, '_>) -> Poll<()> {
        let (own, other) = (turn.side.index(), turn.side.other().index());
        self.wanted[own] = at.and_then(|ms| {
            Deadline::after(self.start, Duration::from_millis(ms.as_u64())).instant()
        });
        while let Some(first) = self.wanted.into_iter().flatten().min() {
            // Keep an earlier timer through a burst of traffic. Its one
            // extra wake costs less than rearming on every message.
            if self.timer.as_ref().is_some_and(|timer| timer.at > first) {
                self.timer = None;
            }
            let timer = self.timer.get_or_insert_with(|| {
                // Can come before `first`.
                let at = Deadline::at(first).wake(self.clock.now()).unwrap_or(first);
                Timer {
                    at,
                    sleep: SyncWrapper::new(self.clock.sleep_until(at)),
                }
            });
            let pending = timer.sleep.get_mut().as_mut().poll(turn.cx).is_pending();
            let now = self.clock.now();
            if pending && now < timer.at {
                return Poll::Pending;
            }
            self.timer = None;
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
        mut step: impl FnMut(&mut Driver, Duration, &mut Attempts) -> Step<T>,
    ) -> Poll<Result<T, Error>> {
        let mut attempts = Attempts::default();
        loop {
            let now = self.elapsed();
            match step(&mut self.driver, now, &mut attempts) {
                Ok(result) => return Poll::Ready(result),
                Err(Request::Write) => {
                    ready!(turn.spend());
                    attempts.begun = now;
                    let bytes = self.driver.conn.output();
                    match Pin::new(&mut self.stream).poll_write(turn.cx, bytes) {
                        Poll::Pending => self.no_room(now, turn, &mut attempts),
                        Poll::Ready(result) => {
                            self.driver.wrote(self.elapsed(), &mut attempts, result);
                            turn.wrote(&self.driver);
                        }
                    }
                }
                Err(Request::Flush) => {
                    ready!(turn.spend());
                    attempts.begun = now;
                    match Pin::new(&mut self.stream).poll_flush(turn.cx) {
                        Poll::Pending => self.no_room(now, turn, &mut attempts),
                        Poll::Ready(result) => {
                            self.driver.flushed(self.elapsed(), &mut attempts, result);
                            turn.wrote(&self.driver);
                        }
                    }
                }
                Err(Request::Read { max, discard }) => {
                    let result = self.poll_fill(turn, max.unwrap_or(usize::MAX), discard);
                    self.driver
                        .read(self.elapsed(), &mut attempts, max.is_some(), result);
                }
                Err(Request::Exchange) => {
                    unreachable!("a write that is polled has no timeout")
                }
                Err(Request::Shutdown) => {
                    ready!(turn.spend());
                    let mut stream = Pin::new(&mut self.stream);
                    let mut result = None;
                    if !self.shut_already {
                        match stream.as_mut().poll_shutdown(turn.cx) {
                            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::NotConnected => {
                                self.shut_already = true;
                            }
                            other => result = Some(other),
                        }
                    }
                    let result = result.unwrap_or_else(|| stream.poll_flush(turn.cx));
                    attempts.shutdown = Some(result);
                }
                Err(Request::Wait(at)) => {
                    ready!(self.poll_sleep(at, turn));
                    attempts = Attempts::default();
                }
            }
        }
    }

    fn no_room(&mut self, now: Duration, turn: &mut Turn<'_, '_>, attempts: &mut Attempts) {
        if self.driver.no_room(now, attempts) {
            // The state of the connection need not change with it, and the other half may
            // wait for nothing else.
            turn.tell_other = true;
        } else {
            attempts.write_pending = true;
        }
    }

    /// Read into the engine, or into scratch while waiting for EOF.
    fn poll_fill(
        &mut self,
        turn: &mut Turn<'_, '_>,
        read_limit: usize,
        discard: bool,
    ) -> ReadFeedback {
        if turn.spend().is_pending() {
            return ReadFeedback::Skipped;
        }
        let conn = &mut self.driver.conn;
        let stream = Pin::new(&mut self.stream);
        let (result, again, n) = if !discard && conn.holds_input() {
            let bytes = conn.read_buf();
            if bytes.is_empty() {
                // Poll the engine for the pending allocation error before any I/O.
                return ReadFeedback::Bytes(0);
            }
            let size = read_limit.min(bytes.len());
            let mut buf = ReadBuf::new(&mut bytes[..size]);
            let (result, again) = turn.watch_read(|cx| stream.poll_read(cx, &mut buf));
            let n = buf.filled().len();
            if matches!(result, Poll::Ready(Ok(()))) {
                conn.commit(n);
            }
            (result, again, n)
        } else {
            // Most polls of an idle connection find nothing: they must not
            // allocate a buffer to learn that.
            let size = STACK_READ.min(conn.limits().input_buffer()).min(read_limit);
            let mut stack = [const { MaybeUninit::<u8>::uninit() }; STACK_READ];
            let mut buf = ReadBuf::uninit(stack.get_mut(..size).unwrap_or(&mut []));
            let (result, again) = turn.watch_read(|cx| stream.poll_read(cx, &mut buf));
            if !discard && matches!(result, Poll::Ready(Ok(()))) {
                conn.feed_all(buf.filled());
            }
            (result, again, buf.filled().len())
        };
        match result {
            Poll::Ready(Ok(())) if n == 0 => ReadFeedback::Eof,
            Poll::Ready(Ok(())) => {
                self.retried_read = false;
                ReadFeedback::Bytes(n)
            }
            Poll::Ready(Err(e)) => ReadFeedback::Failed(e),
            Poll::Pending if again => ReadFeedback::Yielded,
            Poll::Pending if !self.retried_read && self.driver.write_failure().is_some() => {
                // The write can fail before the reactor learns of a Close
                // already in the socket. Do not wait for a socket wake, and
                // do this once until something is read, so that it ends.
                self.retried_read = true;
                if std::pin::pin!(::tokio::task::yield_now())
                    .poll(turn.cx)
                    .is_pending()
                {
                    ReadFeedback::Yielded
                } else {
                    ReadFeedback::Pending
                }
            }
            Poll::Pending => ReadFeedback::Pending,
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
        wrap_close: impl Fn(Message) -> T,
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
                    || queued.saturating_add(item.size(conn)) <= conn.limits().send_ahead()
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
    fn size(&self, conn: &Connection) -> usize {
        use crate::frame::{Fragments, Opcode, header_len};

        let masked = conn.role() == crate::Role::Client;
        let control = |len: usize| len.saturating_add(header_len(len as u64, masked));
        match self {
            Self::Prepared(m) => m.len(),
            Self::Message(Message::Text(t)) => {
                Fragments::new(Opcode::Text, true, t.as_bytes(), conn.limits()).encoded_len(masked)
            }
            Self::Message(Message::Binary(b)) => {
                Fragments::new(Opcode::Binary, true, b, conn.limits()).encoded_len(masked)
            }
            Self::Message(Message::Ping(b) | Message::Pong(b)) => control(b.as_ref().len()),
            Self::Message(Message::Close(frame)) => {
                control(frame.as_ref().map_or(0, |frame| 2 + frame.reason.len()))
            }
        }
    }

    fn queue(&self, conn: &mut Connection, now: Duration) -> Result<(), WsError> {
        match self {
            Self::Message(m) => conn.send(m),
            Self::Prepared(m) => conn.send_prepared(m),
        }?;
        if self.is_close() {
            // feed and Sink::start_send can return without driving a flush.
            conn.start_ending(now);
        }
        Ok(())
    }

    fn is_close(&self) -> bool {
        matches!(self, Self::Message(Message::Close(_)))
    }
}

// ---------------------------------------------------------------------------
// Opening

/// A stream that is polled waits with `Pending`. What it calls a timeout itself
/// is its end, and not that of the deadline of the opening.
struct TokioIo<'a, S>(&'a mut S, &'a Cutoff);

impl<S: AsyncRead + AsyncWrite + Unpin> OpeningIo for TokioIo<'_, S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(chunk);
        ready!(Pin::new(&mut *self.0).poll_read(cx, &mut buf)).map_err(over)?;
        Poll::Ready(Ok(buf.filled().len()))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, bytes).map_err(over)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx).map_err(over)
    }

    fn cutoff(&self) -> Option<&Cutoff> {
        Some(self.1)
    }

    fn on_tokio(&self) -> bool {
        true
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RefusingIo for TokioIo<'_, S> {
    fn poll_end_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }

    fn poll_discard(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.poll_read(cx, chunk)
    }
}

/// Accepts a WebSocket on `stream` with the default policy
/// ([`AcceptPolicy::new`]: same-origin): reads the request head, writes the
/// `101` or the refusal, and returns the connection.
///
/// All of it has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), and so have [`accept_with`],
/// [`connect`] and [`connect_with`]. Use [`accept_until`] or [`connect_until`] for any other
/// time, or for none.
///
/// These four run on the clock of the runtime they are called in, and panic outside
/// one. [`accept_until`] and [`connect_until`] run on that of their deadline.
///
/// After a refusal this shuts `stream` down and throws away what still comes, until the
/// client closes too. Otherwise the system could reset the connection, and the client might
/// lose the refusal. That takes a second and a mebibyte at most, both within the
/// time for the opening. A client that goes on sending past that can still see a reset, and so
/// can any if this future is dropped before it is done.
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
///     .with_protocols(&["jmap"])?
///     .with_header("authorization", b"Bearer t")?;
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
    stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, ServerHandshake), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_until(stream, policy, &by_default()).await
}

/// Accepts an upgrade within one absolute deadline, including the reply. The
/// connection goes on with the clock of the deadline.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`accept_with`].
///
/// # Examples
///
/// ```
/// use std::{sync::Arc, time::Duration};
/// use straumr_ws::{AcceptPolicy, Cutoff, tokio as ws};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let (_silent, server) = tokio::io::duplex(1024);
/// let clock = Arc::new(ws::TokioClock::current());
/// let deadline = Cutoff::after(clock, Duration::from_millis(10));
/// let accepted = ws::accept_until(server, &AcceptPolicy::new(), &deadline).await;
/// assert!(accepted.unwrap_err().is_timeout());
/// # }
/// ```
pub async fn accept_until<S>(
    mut stream: S,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, ServerHandshake), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let late = || io::Error::from(io::ErrorKind::TimedOut);
    // Only this race decides what the caller hears. A refusal that came out of it stands,
    // whatever becomes of the time after that.
    let opened = {
        let mut io = TokioIo(&mut stream, deadline);
        let opening = pin!(opening::accept(&mut io, policy));
        deadline.race(opening, Unopened::Failed(late())).await
    };
    let accepted = match opened {
        Ok(accepted) => accepted,
        Err(Unopened::Failed(error)) => return Err(error.into()),
        Err(Unopened::Refused(refused, response)) => {
            let mut io = TokioIo(&mut stream, deadline);
            let sent = deadline.race(opening::send(&mut io, &response), late());
            if opening::told(&sent.await) {
                let end = deadline.within(crate::tuning::GOODBYE_TIME);
                let mut io = TokioIo(&mut stream, &end);
                let goodbye = async {
                    opening::goodbye(&mut io).await;
                    Ok(())
                };
                let _late: Result<(), ()> = end.race(goodbye, ()).await;
            }
            return Err(Error::Request(refused));
        }
    };
    let ws = WebSocket::from_upgraded_with_clock(
        stream,
        &[],
        accepted.connection,
        Arc::clone(deadline.clock()),
    );
    Ok((ws, accepted.handshake))
}

fn by_default() -> Cutoff {
    Cutoff::after(own_clock(), crate::OPENING_TIMEOUT)
}

/// That of the runtime this is called in.
fn own_clock() -> Arc<dyn Clock> {
    // budget: fixed: one clock handle
    Arc::new(TokioClock::current())
}

/// Opens a WebSocket over `stream` as a client: writes the request for `path`
/// on `host` with a fresh nonce, verifies the `101`, and returns the
/// connection. [`WsUrl`](crate::WsUrl) takes both out of a URL. The time for it is that
/// of [`accept`].
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over, [`Error::Refused`], [`Error::Response`], [`Error::Config`] or
/// [`Error::Protocol`] if the random source fails.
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
    stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(WebSocket<S>, Option<String>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_until(stream, host, path, handshake, &by_default()).await
}

async fn connect_on<S>(
    mut stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Option<String>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (connection, protocol) =
        opening::connect(&mut TokioIo(&mut stream, deadline), host, path, handshake).await?;
    let ws =
        WebSocket::from_upgraded_with_clock(stream, &[], connection, Arc::clone(deadline.clock()));
    Ok((ws, protocol))
}

/// Opens a client handshake within one absolute deadline. The connection goes
/// on with the clock of the deadline.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`connect_with`].
///
/// # Examples
///
/// See [`accept_until`].
pub async fn connect_until<S>(
    stream: S,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Option<String>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let opening = pin!(connect_on(stream, host, path, handshake, deadline));
    deadline.race(opening, too_late()).await
}

fn too_late() -> Error {
    io::Error::from(io::ErrorKind::TimedOut).into()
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

struct Shared<S> {
    core: Mutex<Core<S>>,
    wakers: Arc<Wakers>,
    /// Those of the connection, to read the time without the lock.
    clock: Arc<dyn Clock>,
    start: Instant,
}

impl<S> Shared<S> {
    fn lock(&self) -> MutexGuard<'_, Core<S>> {
        // `drive` lets no panic pass while it holds this.
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_keepalive(&self, keepalive: Keepalive) {
        // The clock is the caller's code, and stays out of the lock.
        let now = elapsed(self.start, self.clock.now());
        let mut core = self.lock();
        core.driver
            .conn
            .set_keepalive(keepalive, Millis::from_duration(now));
        drop(core);
        // A receiver may wait without any timer, or with one that is no longer right.
        self.wakers.fire();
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
    /// Outside a runtime.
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
        Self::from_upgraded_with_clock(stream, leftover, connection, own_clock())
    }

    /// Continues an upgraded stream with a caller-supplied [`Clock`] for
    /// both elapsed time and wakeups, including after [`Self::split`].
    ///
    /// Calls run under the connection lock, and so do the polls and the drop
    /// of a sleep: none may block or reenter the connection. The clock must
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
                driver: Driver::new(connection, leftover),
                shut_already: false,
                retried_read: false,
                panicked: false,
                start: clock.now(),
                clock,
                timer: None,
                wanted: [None; 2],
            }),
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
            clock: Arc::clone(&self.core.clock),
            start: self.core.start,
            core: Mutex::new(*self.core),
            wakers: self.wakers,
        });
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
        let now = Millis::from_duration(self.core.elapsed());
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

    fn drive<R>(
        &mut self,
        side: Side,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
    ) -> Poll<R> {
        let core = &mut *self.core;
        drive(&self.wakers, side, cx, move || core, run)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RecvHalf<S> {
    /// As [`WebSocket::set_keepalive`], for both halves.
    pub fn set_keepalive(&mut self, keepalive: Keepalive) {
        self.0.set_keepalive(keepalive);
    }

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
    /// As [`WebSocket::set_keepalive`], for both halves.
    pub fn set_keepalive(&mut self, keepalive: Keepalive) {
        self.0.set_keepalive(keepalive);
    }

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
            /// stream, so that nothing this end wrote is lost to a reset. The
            /// close timeout of the [`Keepalive`] ends the wait, by default
            /// [`DEFAULT_CLOSE_TIMEOUT`](crate::Keepalive::DEFAULT_CLOSE_TIMEOUT). It waits for
            /// the peer as long as that and no longer: a stream the peer never
            /// closes is no error, and neither is one that ends without the
            /// close_notify of TLS (an `UnexpectedEof`), since nothing was to
            /// follow. A read that fails otherwise is reported as
            /// [`Error::Io`].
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
                poll_fn(|cx| {
                    self.drive(Side::Send, cx, |core, turn| {
                        core.poll_admit(Some(&item), turn)
                    })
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
                let mut started = false;
                poll_fn(|cx| {
                    self.drive(Side::Send, cx, |core, turn| {
                        // Reject a second explicit close, but resume our own.
                        if !started {
                            core.driver.sendable(core.elapsed())?;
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
                    .drive(Side::Send, cx, |core, turn| core.poll_admit(None, turn))
            }

            fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
                let mut cx = Context::from_waker(Waker::noop());
                let queued = self.get_mut().drive(Side::Send, &mut cx, |core, _| {
                    let now = core.elapsed();
                    core.driver.sendable(now)?;
                    Poll::Ready(
                        Item::Message(&item)
                            .queue(&mut core.driver.conn, now)
                            .map_err(Error::refused),
                    )
                });
                match queued {
                    Poll::Ready(result) => result,
                    Poll::Pending => unreachable!("start_send never polls the transport"),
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
fn nested_turns_restore_the_outer_diagnostics() {
    let outer = Reports::begin();
    assert!(defer(Diagnostic::WsPongSuppressed));
    let inner = Reports::begin();
    assert_eq!(PENDING.get(), Some([0; EVENTS.len()]));
    drop(inner);
    assert_eq!(PENDING.get(), Some([1, 0, 0, 0, 0]));
    drop(outer);
    assert!(PENDING.get().is_none());
}

#[cfg(test)]
#[test]
fn observer_can_access_the_other_half_after_a_turn() {
    use std::cell::RefCell;

    thread_local! {
        static OTHER: RefCell<Option<SendHalf<::tokio::io::DuplexStream>>> =
            const { RefCell::new(None) };
    }
    fn observe(event: Diagnostic) {
        if event == Diagnostic::WsPongSuppressed {
            OTHER.with(|slot| {
                if let Some(half) = slot.borrow_mut().take() {
                    assert!(half.0.core.try_lock().is_ok());
                }
            });
        }
    }

    straumr_diagnostics::set_observer(observe).unwrap();
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (stream, _peer) = ::tokio::io::duplex(64);
    let (mut recv, send) = WebSocket::from_upgraded(stream, &[], Connection::server()).split();
    OTHER.with(|slot| *slot.borrow_mut() = Some(send));
    let mut cx = Context::from_waker(Waker::noop());
    let ready = recv.drive(Side::Recv, &mut cx, |_, _| {
        crate::report_engine(Diagnostic::WsPongSuppressed);
        OTHER.with(|slot| assert!(slot.borrow().is_some()));
        Poll::Ready(())
    });
    assert!(ready.is_ready());
    OTHER.with(|slot| assert!(slot.borrow().is_none()));
}
