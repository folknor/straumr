//! What a parked session has sent and its peer has not taken yet. It waits
//! here and not on a thread. The queue is the last thing before the socket,
//! below TLS, so a record that has begun is never interrupted.
//!
//! Sending the queue is the business of a [`Pump`], which waits on the poller
//! for room and runs whether or not the session does: a session that sends and
//! then waits for something else has sent. These hold, under the lock:
//!
//! - There is a pump from the first byte in the queue on, counting the one that
//!   a thread is about to register. Only the pump sends the end of the queue,
//!   and only it lets go of the connection that waits (`settle`).
//! - The first failure is final. It is recorded under the lock that found it,
//!   and the queue goes with it. The pump is still there then, with nothing to
//!   send. No call of the session begins after that.
//! - Only the thread that calls the session fills it, during the call
//!   (`caller`). Whoever else has the stream, on another thread or after the
//!   session, writes to the socket and waits for it as usual.
//! - The connection waits for input only once no call is in progress and the
//!   queue is empty, and nothing can fill it then. So the poller has the
//!   socket once at most, for input or for room.
//!
//! No call to the poller, no job and nothing of the application's runs under
//! the lock, and that goes for the clock it configured too: that may come back
//! here, or wait for somebody who does. So each step is judged by a time that
//! was asked for before the lock was taken, and the time of the queue, which
//! begins anew for each block the peer takes, is set in a step of its own
//! ([`Outbox::date`]).
//!
//! Whoever finds a failure may be any thread of the application's. It ends the
//! socket and has the poller see to the rest: the connection is never run or
//! dropped there.
//!
//! The pump drains on a worker so a large queue cannot hold up the poller.
//! When a session fills its own queue, its thread helps send: a parked session
//! is told of no `WouldBlock` for a write, since nobody would call it again.
//!
//! A pump that waits does not hold the outbox. The connection does, and once
//! that is gone neither the socket nor the bytes stay behind for a thread to
//! come by.
// Every parked session hangs on this, so it must not end in a panic: docs/lints.md.
#![deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
use super::{
    endpoint::{Endpoint, PACE, SAMPLE},
    park::{Interest, Poller, Recheck, Times, WakeReason},
};
use crate::ConnectionKey;
use crate::tuning::streaming::DEEPEST_CAUSE;
use crate::{
    Cancelled,
    locks::OutboxLock,
    threads::Job,
    time::{Budget, Deadline, Halt, Transfer},
};
use std::{
    collections::VecDeque,
    error::Error,
    fmt,
    io::{self, ErrorKind},
    net::Shutdown,
    sync::{Arc, Weak},
    thread::{self, ThreadId},
    time::Instant,
};
#[cfg(test)]
use straumr_base::nothing_locked;
use straumr_base::time::Clock;
use straumr_base::{RankedGuard, Signal, panics::let_go};
use straumr_host::{Sleeper, Watched, stream::transport::Vain};

pub(crate) struct Outbox {
    socket: Endpoint,
    /// The connection's in the poller, too.
    key: ConnectionKey,
    poller: Weak<Poller>,
    /// Not the slot: a pump that is late to look must not keep it taken.
    limits: crate::life::Limits,
    limit: usize,
    state: OutboxLock<State>,
    /// The queue is empty, or never will be, or nothing more is taken.
    settled: Signal,
}

/// Why a parked session still needs a read without a readiness event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Deferred {
    Output,
    Interrupted,
}

pub(crate) struct State {
    queue: VecDeque<u8>,
    pumping: bool,
    /// The thread the session is being called on.
    caller: Option<ThreadId>,
    /// It has read since the call began.
    admitted: bool,
    /// It was refused a read, and has had none since.
    deferred: Option<Deferred>,
    /// The write side is to be shut behind the queue, and takes no more.
    fin: bool,
    /// It is shut.
    shut: bool,
    /// Nobody waits for the queue any more.
    over: bool,
    /// How long the peer may take nothing.
    timeout: straumr_base::time::Timeout,
    /// The queue keeps its allowance until it drains.
    pace: crate::pace::Pace,
    /// Changes at a new queue or a new block, invalidating a clock
    /// sample made outside the lock.
    progress: u64,
    /// Why the queue was not sent.
    failed: Option<Failure>,
    /// The connection, waiting for the end of the queue.
    after: Option<Job>,
}

impl Watched for Outbox {
    type State = State;
    fn lock(&self) -> RankedGuard<'_, State> {
        self.state.lock()
    }
    fn changed(&self) -> &Signal {
        &self.settled
    }
}

/// What became of an offer to the socket.
enum Offer {
    /// It took some, so [`Outbox::date`] is next, unless that was all.
    Moved,
    /// It had no room, and nobody has set the time for that yet.
    Undated,
    /// It had no room, and there is time left.
    Full,
}

/// What a finished call of the session has left.
pub(crate) enum Rest {
    Queued,
    Sent,
    Failed(Halt),
}

impl Outbox {
    pub(crate) fn capacity(limit: usize) -> usize {
        limit.max(crate::tuning::streaming::OUTBOX_MIN)
    }

    pub fn new(
        (socket, key): (Endpoint, ConnectionKey),
        poller: &Arc<Poller>,
        limits: crate::life::Limits,
        (limit, timeout): (usize, straumr_base::time::Timeout),
    ) -> Arc<Self> {
        Arc::new(Self {
            socket,
            key,
            poller: Arc::downgrade(poller),
            limits,
            limit: Self::capacity(limit),
            state: OutboxLock::new(State {
                queue: VecDeque::new(),
                pumping: false,
                caller: None,
                admitted: false,
                deferred: None,
                fin: false,
                shut: false,
                over: false,
                timeout,
                pace: crate::pace::Pace::new(timeout),
                progress: 0,
                failed: None,
                after: None,
            }),
            settled: Signal::new(),
        })
    }

    fn lock(&self) -> RankedGuard<'_, State> {
        self.state.lock()
    }

    /// For what is queued once the queue has been empty.
    pub fn set_timeout(&self, timeout: straumr_base::time::Timeout) {
        self.lock().timeout = timeout;
    }

    /// The session is about to be called, on this thread. Not if its output
    /// has failed, which may have happened on another one just now.
    pub fn begin(&self) -> Transfer<()> {
        let mut state = self.lock();
        state.usable()?;
        state.caller = Some(thread::current().id());
        state.admitted = false;
        Ok(())
    }

    /// The connection is over because of `error`, whatever becomes of the
    /// stream that found it. Returns the failure that counts, the first.
    pub fn fail(&self, error: Halt) -> Halt {
        let now = self.now();
        self.fail_locked(self.lock(), error, now)
    }
    fn fail_locked(
        &self,
        mut state: RankedGuard<'_, State>,
        error: Halt,
        now: straumr_base::time::Reading,
    ) -> Halt {
        let (first, counts, lost) = self.record(&mut state, error, now);
        drop(state);
        let_go(lost);
        if first {
            self.end();
        }
        counts
    }
    /// Whether this is the first failure, as of `now`, the failure that counts, and `error`
    /// if that is another. Call [`end`](Self::end) after the first, and drop the other two,
    /// without the lock: an error can be the application's.
    fn record(
        &self,
        state: &mut State,
        error: Halt,
        now: straumr_base::time::Reading,
    ) -> (bool, Halt, Option<Halt>) {
        if let Err(earlier) = state.usable() {
            return (false, earlier, Some(error));
        }
        // A budget cut short by the time of the connection looks like one that
        // ran out by itself. A cancellation says why, and nothing that came since does.
        let (error, lost) = match self.cutoff(now) {
            Err(reason) if !matches!(error, Halt::Over(_)) => (reason.into(), Some(error)),
            _ => (error, None),
        };
        let failure = Failure(Arc::new(error));
        let counts = failure.error();
        state.failed = Some(failure);
        state.queue = VecDeque::new();
        self.settled.notify_all();
        (true, counts, lost)
    }
    /// After a failure. The stream may live on somewhere, so its socket is not
    /// closed by that, and the peer is not to wait for the rest. Whoever is on
    /// the poller finds out: the pump, or the connection.
    fn end(&self) {
        self.socket.end();
        if let Some(poller) = self.poller.upgrade() {
            poller.hurry(self.key.id);
        }
    }

    /// It is not called now. From here on nothing fills an empty queue.
    pub fn rest(&self) -> Rest {
        let mut state = self.lock();
        state.caller = None;
        match &state.failed {
            Some(failure) => Rest::Failed(failure.error()),
            None if state.over => Rest::Failed(ErrorKind::ConnectionAborted.into()),
            None if state.pumping => Rest::Queued,
            None => Rest::Sent,
        }
    }

    /// Run `job` once the queue is sent or has failed. It comes back if that
    /// has happened already.
    pub fn wait(&self, job: Job) -> Option<Job> {
        let mut state = self.lock();
        if !state.pumping || state.failed.is_some() || state.over {
            return Some(job);
        }
        debug_assert!(state.after.is_none(), "one connection waits");
        state.after = Some(job);
        None
    }

    /// Whether sending has failed for good.
    pub fn check(&self) -> Transfer<()> {
        self.lock().usable()
    }

    pub fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.limits.clock().as_ref())
    }

    /// Whether the peer has taken all that was sent and queued.
    pub fn has_left(&self) -> bool {
        !self.lock().pumping && self.socket.has_left()
    }

    /// Whether an instant of this clock is one of its own.
    pub fn keeps(&self, clock: &straumr_base::Shared<dyn Clock>) -> bool {
        straumr_base::time::same_time(clock, self.limits.clock())
    }
    /// See [`Clocks::look`](crate::Clocks::look).
    pub fn look(&self) -> straumr_base::time::Remaining {
        crate::clock::look(self.limits.clock().as_ref())
    }

    /// The socket may already be ready. Try again on a timer.
    pub fn interrupted(&self) {
        self.lock().deferred = Some(Deferred::Interrupted);
    }
    pub fn deferred(&self) -> Option<Deferred> {
        self.lock().deferred
    }

    /// Give a session the identity of the failure its own outbox recorded.
    pub fn reported(&self, error: Halt) -> io::Error {
        let failed = self.lock().failed.clone();
        match failed {
            Some(failure) => failure.told(),
            None => error.into_error(),
        }
    }
    /// Whether the session passed its own output failure back.
    pub fn is_behind(&self, error: &io::Error) -> bool {
        // The error is the application's code, which is not to run under the
        // lock.
        let failed = self.lock().failed.clone();
        failed.is_some_and(|failed| failed.is_behind(error))
    }

    /// Whether a read may go ahead. A peer that takes nothing is not heard, or
    /// it could have any amount queued for it. The first read of a call may in
    /// any case: a protocol that judges the silence of its peer has to look
    /// for input first.
    pub fn hear(&self) -> Transfer<bool> {
        let mut state = self.lock();
        state.usable()?;
        if state.pumping && state.admitted {
            state.deferred = Some(Deferred::Output);
            return Ok(false);
        }
        state.admitted = true;
        state.deferred = None;
        Ok(true)
    }

    /// How much a call may queue now, or anything for a write outside of one.
    /// It waits while the queue is full. This thread then sends as well,
    /// because there may be none for the pump, but leaves the end to it.
    ///
    /// Once it helps it goes on for as long as the socket takes any, and not only until there
    /// is room. Where the peer takes a little at a time, a session that has more to send would
    /// otherwise find the queue full again with each write.
    ///
    /// The queue keeps the time it was given, and this wait has its own, which
    /// is what the timeout is now, per block drained.
    pub fn room(&self) -> Transfer<usize> {
        let mut vain = Vain::new(PACE);
        let mut interruptions = straumr_host::stream::Budget::default();
        let mut stall = Stall::default();
        // It goes on for as long as the socket takes any.
        let mut helping = false;
        loop {
            let now = self.now();
            let mut state = self.lock();
            state.usable()?;
            if state.fin {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if !state.called_here() {
                return Ok(usize::MAX);
            }
            let len = state.queue.len();
            if len < self.limit && !(helping && len > 1) {
                return Ok(self.limit - len);
            }
            let (end, moved) = stall.end(len, now, state.timeout);
            if end.passed(now).unwrap_or(true) {
                return Err(self.fail_locked(state, Halt::Budget(Budget::Write), now));
            }
            let left =
                match self.offer(&mut state, 1, now) {
                    Ok(Offer::Moved | Offer::Undated) => {
                        drop(state);
                        self.date();
                        vain.moved();
                        helping = true;
                        continue;
                    }
                    Ok(Offer::Full) if len < self.limit => return Ok(self.limit - len),
                    Ok(Offer::Full) => {
                        // Nobody adds to it meanwhile.
                        if moved {
                            // Another thread may have had the room.
                            vain.moved();
                        }
                        let window = state.pace.end().left(now).unwrap_or(
                            straumr_base::time::Remaining::For(std::time::Duration::ZERO),
                        );
                        crate::time::left(end, now, Budget::Write).and_then(|left| {
                            Ok(self.cutoff(now)?.min(window).min(left).capped(SAMPLE))
                        })
                    }
                    Err(error) => Err(error),
                };
            let left = match left {
                Ok(left) => left,
                Err(error) => return Err(self.fail_locked(state, error, now)),
            };
            drop(state);
            // Without what it took to get here, for the lock for one.
            let left =
                left.saturating_sub(self.now().saturating_duration_since(now).unwrap_or(left));
            if left.is_zero() {
                continue;
            }
            if vain.failed() {
                // real-time: it is about a thread that would spin.
                thread::sleep(PACE.min(left));
                continue;
            }
            // real-time: it is about a thread that would spin.
            let start = Instant::now();
            let woke = match self.socket.wait_for_room(left) {
                Ok(woke) => woke,
                Err(error) if error.kind() == ErrorKind::Interrupted => {
                    if interruptions.retry().is_err() {
                        interruptions = straumr_host::stream::Budget::default();
                        // real-time: a full turn of interrupted waits must not spin.
                        thread::sleep(PACE.min(left).saturating_sub(start.elapsed()));
                    }
                    continue;
                }
                Err(error) => {
                    let now = self.now();
                    return Err(self.fail_locked(self.lock(), error.into(), now));
                }
            };
            // real-time: as above.
            vain.waited(woke, start.elapsed());
            interruptions = straumr_host::stream::Budget::default();
        }
    }

    /// Send `data` or queue it, and never wait, in a call of the session. The
    /// count is short only if the socket fails. Outside of a call this waits
    /// for the queue, until `end` at most, and leaves the write to the caller.
    pub fn push(self: &Arc<Self>, data: &[u8], end: Deadline) -> Transfer<Option<usize>> {
        let mut now = self.now();
        // Before the state, which is let go of first.
        let mut sleeper: Option<Sleeper<Arc<Self>>> = None;
        let mut state = loop {
            let state = self.lock();
            state.usable()?;
            if state.fin {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if state.called_here() {
                break state;
            }
            // However the wait ended, and before anything is written.
            let outer = self.cutoff(now)?;
            let left = match crate::time::left(end, now, Budget::Write) {
                Ok(left) => left.min(outer),
                Err(error) => return Err(self.fail_locked(state, error, now)),
            };
            if !state.pumping {
                return Ok(None);
            }
            drop(state);
            let sleeper = sleeper.get_or_insert_with(|| {
                Sleeper::new(
                    Arc::clone(self),
                    straumr_host::BlockingClock::require(self.limits.clock().clone()),
                )
            });
            // real-time: a stop can cut the time short, and tells nobody here.
            let look = Instant::now() + SAMPLE;
            let _late = sleeper.sleep(
                Deadline::after(now, left.timeout()),
                Some(straumr_host::SystemWake::at(look)),
                |state| state.pumping && !state.fin && !state.over && state.failed.is_none(),
            );
            sleeper.begin();
            now = self.now();
        };
        let mut sent = 0;
        if !state.pumping {
            state.pace.settle(|| self.socket.has_left());
        }
        while !state.pumping && sent < data.len() {
            let wrote = state
                .usable()
                .and_then(|()| Ok(self.cutoff(now)?))
                .and_then(|_| self.send_now(&data[sent..]).map_err(Halt::from));
            match wrote {
                Ok(Some(n)) => {
                    state.pace.moved(n);
                    sent += n;
                }
                Ok(None) => break,
                Err(error) if sent > 0 => {
                    // A failure recorded while we sampled the clock can carry
                    // an application cause. Return the short count unlocked.
                    drop(state);
                    drop(error);
                    return Ok(Some(sent));
                }
                Err(error) => return Err(error),
            }
            if sent < data.len() {
                // The clock is not asked under the lock, and the next try is judged by the
                // time that it is made at. It costs little beside the write that has just
                // been cut short.
                drop(state);
                now = self.now();
                state = self.lock();
                // The rest finds out why.
                if state.fin {
                    return Ok(Some(sent));
                }
            }
        }
        if sent == data.len() {
            return Ok(Some(sent));
        }
        state.queue.extend(&data[sent..]);
        if !state.pumping {
            state.pumping = true;
            let timeout = state.timeout;
            state.pace.set_timeout(timeout);
            state.next_block();
            // It is there before anything can go wrong with the time.
            let pump = Pump {
                outbox: Arc::downgrade(self),
                paused: false,
                done: false,
            };
            drop(state);
            pump.arm(self);
        }
        Ok(Some(data.len()))
    }

    /// Shut the write side behind whatever is queued.
    pub fn finish(&self) -> Transfer<()> {
        let mut state = self.lock();
        state.usable()?;
        state.fin = true;
        // Whoever waits for the queue may write no more.
        self.settled.notify_all();
        if !state.pumping && !state.shut {
            crate::goodbye::WriteEnd::send(|| self.socket.shutdown(Shutdown::Write))?;
            state.shut = true;
        }
        Ok(())
    }

    /// The connection is gone, and what is queued with it.
    fn abandon(&self) {
        let mut state = self.lock();
        state.caller = None;
        if !state.pumping {
            return;
        }
        state.over = true;
        state.queue = VecDeque::new();
        self.settled.notify_all();
        drop(state);
        // One that is running or about to be registered sees the mark.
        if let Some(poller) = self.poller.upgrade() {
            poller.forget(self.key.id);
        }
    }

    /// What is left of the time that ends the connection however fast the peer
    /// reads.
    fn cutoff(
        &self,
        now: straumr_base::time::Reading,
    ) -> Result<straumr_base::time::Remaining, Cancelled> {
        let (now, end) = self.limits.sample(|| now)?;
        Ok(end.left(now).unwrap_or(straumr_base::time::Remaining::For(
            std::time::Duration::ZERO,
        )))
    }

    /// A full turn of interrupted sends leaves the bytes on the queue.
    /// Both the pump and its helper pace repeated reports of room.
    fn send_now(&self, bytes: &[u8]) -> io::Result<Option<usize>> {
        match self.socket.try_write(bytes) {
            Err(error) if crate::time::interrupted(&error) => Ok(None),
            result => result,
        }
    }

    /// Offer the socket the queue but for the last `keep` bytes, once. There are
    /// more than that. At expiry only completing the block or emptying
    /// the queue can save it.
    fn offer(
        &self,
        state: &mut State,
        keep: usize,
        now: straumr_base::time::Reading,
    ) -> Transfer<Offer> {
        self.cutoff(now)?;
        let (front, _) = state.queue.as_slices();
        let front = &front[..front.len().min(state.queue.len() - keep)];
        if let Some(n) = self.send_now(front)? {
            state.sent(n, now)?;
            return Ok(Offer::Moved);
        }
        if state.pace.since().is_none() {
            return Ok(Offer::Undated);
        }
        if state.pace.end().passed(now).unwrap_or(true) {
            return Err(Halt::Budget(Budget::Write));
        }
        Ok(Offer::Full)
    }

    /// When the peer's time for the queue is up. If it has taken a block since that
    /// was set, it is set anew, by a time asked for after that. Whoever comes by
    /// does this, for the one that saw it may have been kept from it.
    fn date(&self) -> Deadline {
        loop {
            let seen = {
                let state = self.lock();
                if state.queue.is_empty() || state.pace.since().is_some() {
                    return state.pace.end();
                }
                state.progress
            };
            let now = self.now();
            let mut state = self.lock();
            // Only the first to do it for this progress may.
            if state.progress == seen && !state.queue.is_empty() {
                state.pace.watch(true, now);
            }
        }
    }
}

/// Nobody adds to the queue during this call, so a shorter queue tells
/// exactly how much the peer took, even if the pump helped.
#[derive(Default)]
struct Stall(Option<(usize, crate::pace::Pace)>);
impl Stall {
    fn end(
        &mut self,
        len: usize,
        now: straumr_base::time::Reading,
        timeout: straumr_base::time::Timeout,
    ) -> (Deadline, bool) {
        let first = self.0.is_none();
        let (before, pace) = self
            .0
            .get_or_insert_with(|| (len, crate::pace::Pace::new(timeout)));
        let moved = *before - len;
        *before = len;
        pace.moved(moved);
        pace.watch(true, now);
        (pace.end(), first || moved > 0)
    }
}

impl State {
    fn sent(&mut self, n: usize, now: straumr_base::time::Reading) -> Transfer<()> {
        self.queue.drain(..n);
        let full = self.pace.moved(n);
        if self.queue.is_empty() {
            // Nobody waits for the peer. Whether it owes anything for the next queue is settled
            // as that begins.
            self.pace.watch(false, now);
        } else if full {
            self.next_block();
        } else if self.pace.end().passed(now).unwrap_or(true) {
            return Err(Halt::Budget(Budget::Write));
        }
        Ok(())
    }
    fn next_block(&mut self) {
        self.progress = self.progress.wrapping_add(1);
    }
    fn called_here(&self) -> bool {
        self.caller == Some(thread::current().id())
    }
    fn usable(&self) -> Transfer<()> {
        if let Some(failure) = &self.failed {
            return Err(failure.error());
        }
        if self.over {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

/// Why the output of a session was not sent. It is the payload of the error
/// that everybody gets, and is known again behind whatever wraps that.
#[derive(Clone)]
pub(crate) struct Failure(pub(crate) Arc<Halt>);

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("Failure");
        match &*self.0 {
            Halt::Lost(e) => out.field("source", e),
            Halt::Over(reason) => out.field("source", reason),
            Halt::Budget(budget) => out.field("budget", budget),
            Halt::CalledBack => out.field("called_back", &true),
        }
        .finish()
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the output of the session was not sent")
    }
}
impl Error for Failure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.0 {
            Halt::Lost(e) => Some(&**e),
            Halt::Over(reason) => Some(reason),
            Halt::CalledBack | Halt::Budget(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for Failure {}

impl Failure {
    fn error(&self) -> Halt {
        match &*self.0 {
            Halt::Over(r) => Halt::Over(*r),
            Halt::CalledBack => Halt::CalledBack,
            Halt::Budget(b) => Halt::Budget(*b),
            Halt::Lost(e) => Halt::from(io::Error::new(e.kind(), self.clone())),
        }
    }
    /// Keep the identity of this failure across a session callback.
    pub fn told(&self) -> io::Error {
        let kind = match &*self.0 {
            Halt::Over(_) => ErrorKind::ConnectionAborted,
            other => other.kind(),
        };
        io::Error::new(kind, self.clone())
    }
    /// Only the very same failure counts, even for equal cancellations.
    fn is_behind(&self, error: &io::Error) -> bool {
        let matches = |error: &(dyn Error + 'static)| {
            error
                .downcast_ref::<Self>()
                .is_some_and(|failure| Arc::ptr_eq(&failure.0, &self.0))
        };
        let mut next: Option<&(dyn Error + 'static)> = Some(error);
        // The session's error is at depth zero. Its stream error is
        // identified by its payload, even at the last allowed depth.
        for depth in 0..=DEEPEST_CAUSE {
            let Some(error) = next else { break };
            let payload = error.downcast_ref().and_then(io::Error::get_ref);
            if matches(error) || payload.is_some_and(|inner| matches(inner)) {
                return true;
            }
            if depth == DEEPEST_CAUSE {
                break;
            }
            // Neither of these names what it holds as its source.
            next = if let Some(held) = error.downcast_ref::<Arc<io::Error>>() {
                Some(&**held)
            } else if let Some(held) = payload {
                Some(held)
            } else {
                error.source()
            };
        }
        false
    }
}

/// The connection's hold on its outbox. Without it nothing more is sent.
pub(crate) struct Owner(pub Arc<Outbox>);
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

/// The duty to send the queue. There is one while there is a queue, and it
/// passes between the poller and the threads. Dropped, it gives up, and with
/// it goes the connection that waits: that holds the outbox itself, so nobody
/// else would let go of it.
struct Pump {
    outbox: Weak<Outbox>,
    /// The socket had no room although it was woken, and is being given time.
    paused: bool,
    done: bool,
}

impl Pump {
    /// Wait on the poller for room, or until the peer's time is up.
    fn arm(self, outbox: &Outbox) {
        // Without a poller the server has ended.
        let Some(poller) = outbox.poller.upgrade() else {
            return;
        };
        let stop = outbox.limits.deadline();
        let end = stop
            .map(|end| crate::time::first(outbox.date(), end))
            .unwrap_or_else(|_| Deadline::At(outbox.now()));
        let interest = if self.paused {
            Interest::Later
        } else {
            Interest::Room
        };
        let times = Times {
            end,
            ..Times::default()
        };
        let socket = outbox.socket.clone();
        poller.park(
            outbox.key,
            socket,
            interest,
            times,
            Box::new(move |reason| self.run(reason == WakeReason::Finished)),
            || {
                let (over, failed) = {
                    let state = outbox.lock();
                    (state.over, state.failed.is_some())
                };
                if over {
                    Recheck::Forget
                } else if failed {
                    Recheck::Hurry
                } else if outbox.limits.deadline() != stop {
                    Recheck::Recall
                } else {
                    Recheck::Keep
                }
            },
        );
    }

    /// Send what there is room for. If this is the `last` time, whatever is left
    /// then has failed, and the connection that waits hears of it.
    fn run(mut self, last: bool) {
        // The connection is gone.
        let Some(outbox) = self.outbox.upgrade() else {
            return;
        };
        let mut progress = false;
        let mut failed = false;
        let mut errors = None;
        let state = loop {
            let now = outbox.now();
            let mut state = outbox.lock();
            if state.over {
                return;
            }
            // The queue goes with a failure, so that comes first.
            if state.failed.is_some() {
                break state;
            }
            let offered = if state.queue.is_empty() {
                Ok(Offer::Moved)
            } else {
                outbox.offer(&mut state, 0, now)
            };
            let sent = offered.and_then(|offer| {
                if state.queue.is_empty() && state.fin {
                    crate::goodbye::WriteEnd::send(|| outbox.socket.shutdown(Shutdown::Write))?;
                    state.shut = true;
                }
                Ok(offer)
            });
            let error = match sent {
                Ok(_) if state.queue.is_empty() => break state,
                Ok(Offer::Full) if last => {
                    let cut = outbox.limits.drain().err();
                    cut.unwrap_or(Cancelled::Forced).into()
                }
                Ok(Offer::Full) => {
                    drop(state);
                    // Every other time at most, or a peer that takes nothing
                    // would be asked again and again.
                    self.paused = !progress && !self.paused;
                    self.arm(&outbox);
                    return;
                }
                Ok(offer) => {
                    drop(state);
                    progress |= matches!(offer, Offer::Moved);
                    outbox.date();
                    continue;
                }
                Err(error) => error,
            };
            let (first, counts, lost) = outbox.record(&mut state, error, now);
            failed = first;
            errors = Some((counts, lost));
            break state;
        };
        // Before anybody can start the next one.
        self.done = true;
        let after = settle(&outbox, state);
        let_go(errors);
        if failed {
            outbox.end();
        }
        // The connection may end in there, and its socket with it.
        drop(outbox);
        if let Some(job) = after {
            job();
        }
    }
}

/// There is no pump any more. Returns the connection that waits for that.
fn settle(outbox: &Outbox, mut state: RankedGuard<'_, State>) -> Option<Job> {
    state.pumping = false;
    // An idle connection keeps no memory for it.
    state.queue = VecDeque::new();
    outbox.settled.notify_all();
    state.after.take()
}

impl Drop for Pump {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let Some(outbox) = self.outbox.upgrade() else {
            return;
        };
        // If the server has cut the connection off, that is why. No clock is
        // asked, in what may be an unwinding.
        let cut = outbox.limits.drain().err();
        let mut state = outbox.lock();
        if let Some(reason) = cut
            && !state.over
            && state.failed.is_none()
        {
            state.failed = Some(Failure(Arc::new(reason.into())));
        }
        state.over = true;
        drop(settle(&outbox, state));
    }
}

#[cfg(test)]
mod tests;
