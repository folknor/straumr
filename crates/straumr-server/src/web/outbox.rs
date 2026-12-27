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
//! begins anew with whatever the peer takes, is set in a step of its own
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
use super::{
    park::{Interest, Key, Poller, Reason, Times},
    sync::Job,
};
use crate::{
    Cancelled,
    blocking::{
        ShutdownHandle,
        endpoint::{Endpoint, SAMPLE},
    },
    exchange::BLOCK,
    failure::shown,
    time::{Deadline, cancelled, expired},
};
use std::{
    collections::VecDeque,
    error::Error,
    fmt,
    io::{self, ErrorKind},
    net::Shutdown,
    sync::{Arc, MutexGuard, Weak},
    thread::{self, ThreadId},
    time::{Duration, Instant},
};
use straumr_base::{Lock, Signal};
use straumr_time::Clock;

pub(crate) struct Outbox {
    socket: Endpoint,
    /// The connection's in the poller, too.
    key: Key,
    poller: Weak<Poller>,
    /// Not the slot: a pump that is late to look must not keep it taken.
    stop: ShutdownHandle,
    total: Deadline,
    clock: Arc<dyn Clock>,
    limit: usize,
    state: Lock<State>,
    /// The queue is empty, or never will be.
    settled: Signal,
}

struct State {
    queue: VecDeque<u8>,
    pumping: bool,
    /// The thread the session is being called on.
    caller: Option<ThreadId>,
    /// It has read since the call began.
    admitted: bool,
    /// It was refused a read, and has had none since.
    deferred: bool,
    /// The write side is to be shut behind the queue, and takes no more.
    fin: bool,
    /// It is shut.
    shut: bool,
    /// Nobody waits for the queue any more.
    over: bool,
    /// How long the peer may take nothing.
    timeout: Duration,
    /// The same for what is queued now. It stays as it is for as long as there
    /// is a queue, so `end` only ever moves away.
    window: Duration,
    end: Deadline,
    /// Counts what the peer has taken, and the queues there were.
    progress: u64,
    /// `end` knows of the last of that. Nobody is late before.
    dated: bool,
    /// Why the queue was not sent.
    failed: Option<Failure>,
    /// The connection, waiting for the end of the queue.
    after: Option<Job>,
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
    Failed(io::Error),
}

impl Outbox {
    pub(super) fn capacity(limit: usize) -> usize {
        limit.max(BLOCK)
    }

    pub fn new(
        (socket, key): (Endpoint, Key),
        poller: &Arc<Poller>,
        stop: ShutdownHandle,
        total: Deadline,
        clock: Arc<dyn Clock>,
        (limit, timeout): (usize, Duration),
    ) -> Arc<Self> {
        Arc::new(Self {
            socket,
            key,
            poller: Arc::downgrade(poller),
            stop,
            total,
            clock,
            limit: Self::capacity(limit),
            state: Lock::new(State {
                queue: VecDeque::new(),
                pumping: false,
                caller: None,
                admitted: false,
                deferred: false,
                fin: false,
                shut: false,
                over: false,
                timeout,
                window: timeout,
                end: Deadline::NEVER,
                progress: 0,
                dated: true,
                failed: None,
                after: None,
            }),
            settled: Signal::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock()
    }

    /// For what is queued once the queue has been empty.
    pub fn set_timeout(&self, timeout: Duration) {
        self.lock().timeout = timeout;
    }

    /// The session is about to be called, on this thread. Not if its output
    /// has failed, which may have happened on another one just now.
    pub fn begin(&self) -> io::Result<()> {
        let mut state = self.lock();
        state.usable()?;
        state.caller = Some(thread::current().id());
        state.admitted = false;
        Ok(())
    }

    /// The connection is over because of `error`, whatever becomes of the
    /// stream that found it. Returns the failure that counts, the first.
    pub fn fail(&self, error: io::Error) -> io::Error {
        let now = self.now();
        self.fail_locked(self.lock(), error, now)
    }
    fn fail_locked(
        &self,
        mut state: MutexGuard<'_, State>,
        error: io::Error,
        now: Instant,
    ) -> io::Error {
        let first = self.record(&mut state, error, now);
        let counts = state.usable().expect_err("recorded above");
        drop(state);
        if first {
            self.end();
        }
        counts
    }
    /// Whether this is the first failure, as of `now`. Call [`end`](Self::end)
    /// then, without the lock.
    fn record(&self, state: &mut State, error: io::Error, now: Instant) -> bool {
        if state.usable().is_err() {
            return false;
        }
        // A budget cut short by the time of the connection looks like one that
        // ran out by itself.
        let error = match self.cutoff(now) {
            Err(reason) => reason.into(),
            Ok(_) => error,
        };
        state.failed = Some(Failure(Arc::new(error)));
        state.queue = VecDeque::new();
        self.settled.notify_all();
        true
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
    pub fn check(&self) -> io::Result<()> {
        self.lock().usable()
    }

    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Whether an instant of this clock is one of its own.
    pub fn keeps(&self, clock: &Arc<dyn Clock>) -> bool {
        straumr_time::same_time(clock, &self.clock)
    }
    /// See [`Clocks::look`](crate::Clocks::look).
    pub fn look(&self) -> Duration {
        crate::clock::look(&*self.clock)
    }

    /// Whether a read is still owed since one was refused.
    pub fn deferred(&self) -> bool {
        self.lock().deferred
    }

    /// Whether `error`, with which the session ends, only passes on that
    /// sending has failed. It may have failed on something else before, or
    /// have heard of something else from its stream: TLS keeps to what was
    /// wrong with the peer's record when the alert for it cannot be sent.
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
    pub fn hear(&self) -> io::Result<bool> {
        let mut state = self.lock();
        state.usable()?;
        if state.pumping && state.admitted {
            state.deferred = true;
            return Ok(false);
        }
        state.admitted = true;
        state.deferred = false;
        Ok(true)
    }

    /// How much a call may queue now, or anything for a write outside of one.
    /// It waits while the queue is full. This thread then sends as well,
    /// because there may be none for the pump, but leaves the end to it.
    ///
    /// The queue keeps the time it was given, and this wait has its own, which
    /// is what the timeout is now: the peer may take nothing for as long.
    pub fn room(&self) -> io::Result<usize> {
        // For a socket that says it has room and takes nothing.
        const PAUSE: Duration = Duration::from_millis(1);
        // What the queue was when it last got shorter, and the time from then.
        let mut stalled: Option<(usize, Deadline)> = None;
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
            let left = match self.offer(&mut state, 1, now) {
                Ok(Offer::Moved | Offer::Undated) => {
                    drop(state);
                    self.date();
                    helping = true;
                    continue;
                }
                Ok(Offer::Full) if len < self.limit => return Ok(self.limit - len),
                Ok(Offer::Full) => {
                    // Nobody adds to it meanwhile.
                    let end = match stalled {
                        Some((before, end)) if len == before => end,
                        _ => Deadline::after(now, state.timeout),
                    };
                    stalled = Some((len, end));
                    let window = state.end.left(now);
                    crate::time::left(end, now)
                        .and_then(|left| Ok(self.cutoff(now)?.min(window).min(left).min(SAMPLE)))
                }
                Err(error) => Err(error),
            };
            let left = match left {
                Ok(left) => left,
                Err(error) => return Err(self.fail_locked(state, error, now)),
            };
            drop(state);
            // real-time: it is about a thread that would spin.
            let start = Instant::now();
            // What is wrong with the socket, the next write to it says.
            let _ready = self.socket.wait_for_room(left);
            // real-time: as above.
            if start.elapsed() < PAUSE {
                thread::sleep(PAUSE);
            }
        }
    }

    /// Send `data` or queue it, and never wait, in a call of the session. The
    /// count is short only if the socket fails. Outside of a call this waits
    /// for the queue, until `end` at most, and leaves the write to the caller.
    pub fn push(self: &Arc<Self>, data: &[u8], end: Deadline) -> io::Result<Option<usize>> {
        let mut now = self.now();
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
            let left = match crate::time::left(end, now) {
                Ok(left) => left.min(outer),
                Err(error) => return Err(self.fail_locked(state, error, now)),
            };
            if !state.pumping {
                return Ok(None);
            }
            drop(self.settled.wait_timeout(state, left.min(SAMPLE)));
            now = self.now();
        };
        let mut sent = 0;
        while !state.pumping && sent < data.len() {
            let wrote = state
                .usable()
                .and_then(|()| Ok(self.cutoff(now)?))
                .and_then(|_| self.socket.try_write(&data[sent..]));
            match wrote {
                Ok(Some(n)) => sent += n,
                Ok(None) => break,
                Err(_) if sent > 0 => return Ok(Some(sent)),
                Err(error) => return Err(error),
            }
            if sent < data.len() {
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
            state.window = state.timeout;
            state.moved();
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
    pub fn finish(&self) -> io::Result<()> {
        let mut state = self.lock();
        state.usable()?;
        state.fin = true;
        if !state.pumping && !state.shut {
            self.socket.shutdown(Shutdown::Write)?;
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
    fn cutoff(&self, now: Instant) -> Result<Duration, Cancelled> {
        let (now, drain) = self.stop.check(|| now)?;
        if self.total.passed(now) {
            return Err(Cancelled::ConnectionDeadline);
        }
        Ok(drain.min(self.total).left(now))
    }

    /// Offer the socket the queue but for the last `keep` bytes, once. There are
    /// more than that. If it has no room although all of the peer's time was up
    /// by `now`, before it was asked, that is an error.
    fn offer(&self, state: &mut State, keep: usize, now: Instant) -> io::Result<Offer> {
        self.cutoff(now)?;
        let (front, _) = state.queue.as_slices();
        let front = &front[..front.len().min(state.queue.len() - keep)];
        if let Some(n) = self.socket.try_write(front)? {
            state.queue.drain(..n);
            state.moved();
            return Ok(Offer::Moved);
        }
        if !state.dated {
            return Ok(Offer::Undated);
        }
        if state.end.passed(now) {
            return Err(expired());
        }
        Ok(Offer::Full)
    }

    /// When the peer's time for the queue is up. If it has taken some since that
    /// was set, it is set anew, by a time asked for after that. Whoever comes by
    /// does this, for the one that saw it may have been kept from it.
    fn date(&self) -> Deadline {
        loop {
            let seen = {
                let state = self.lock();
                if state.dated {
                    return state.end;
                }
                state.progress
            };
            let now = self.now();
            let mut state = self.lock();
            // Only the first to do it for this progress may.
            if !state.dated && state.progress == seen {
                state.end = Deadline::after(now, state.window);
                state.dated = true;
            }
        }
    }
}

impl State {
    fn moved(&mut self) {
        self.progress = self.progress.wrapping_add(1);
        self.dated = false;
    }
    fn called_here(&self) -> bool {
        self.caller == Some(thread::current().id())
    }
    fn usable(&self) -> io::Result<()> {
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
pub(crate) struct Failure(pub(crate) Arc<io::Error>);

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        shown(self).fmt(f)
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the output of the session was not sent")
    }
}
impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}

impl Failure {
    /// Applications look for a [`Cancelled`], so that is the payload itself.
    fn error(&self) -> io::Error {
        match cancelled(&self.0) {
            Some(reason) => reason.into(),
            None => io::Error::new(self.0.kind(), self.clone()),
        }
    }

    /// Whether this is what `error` is or gives as its cause. An equal
    /// cancellation counts as well.
    fn is_behind(&self, error: &io::Error) -> bool {
        // An error of the application's may have no end of causes.
        const DEEPEST: usize = 64;
        let reason = cancelled(&self.0);
        let matches = |error: &(dyn Error + 'static)| {
            error
                .downcast_ref::<Self>()
                .is_some_and(|failure| Arc::ptr_eq(&failure.0, &self.0))
                || reason.is_some() && error.downcast_ref() == reason.as_ref()
        };
        let mut next: Option<&(dyn Error + 'static)> = Some(error);
        // The session's error is at depth zero. Its stream error is
        // identified by its payload, even at the last allowed depth.
        for depth in 0..=DEEPEST {
            let Some(error) = next else { break };
            let payload = error.downcast_ref().and_then(io::Error::get_ref);
            if matches(error) || payload.is_some_and(|inner| matches(inner)) {
                return true;
            }
            if depth == DEEPEST {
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
        let stop = outbox.stop.deadline();
        let end = match stop {
            Ok(end) => outbox.date().min(end).min(outbox.total),
            Err(_) => Deadline::at(outbox.now()),
        };
        let interest = if self.paused {
            Interest::Later
        } else {
            Interest::Room
        };
        let times = Times {
            end: end.instant(),
            ..Times::default()
        };
        let socket = outbox.socket.clone();
        let serial = poller.park(
            outbox.key,
            socket,
            interest,
            times,
            Box::new(move |reason| self.run(reason == Reason::Finished)),
        );
        // Whoever stops, fails or gives up in between has found nobody to wake.
        let (over, failed) = {
            let state = outbox.lock();
            (state.over, state.failed.is_some())
        };
        if over {
            poller.forget(outbox.key.id);
        } else if failed {
            poller.hurry(outbox.key.id);
        } else if outbox.stop.deadline() != stop {
            poller.recall(outbox.key.id, serial);
        }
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
                    outbox.socket.shutdown(Shutdown::Write)?;
                    state.shut = true;
                }
                Ok(offer)
            });
            let error = match sent {
                Ok(_) if state.queue.is_empty() => break state,
                Ok(Offer::Full) if last => {
                    let cut = outbox.stop.deadline().err();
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
            failed = outbox.record(&mut state, error, now);
            break state;
        };
        // Before anybody can start the next one.
        self.done = true;
        let after = settle(&outbox, state);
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
fn settle(outbox: &Outbox, mut state: MutexGuard<'_, State>) -> Option<Job> {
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
        let cut = outbox.stop.deadline().err();
        let mut state = outbox.lock();
        if let Some(reason) = cut
            && state.usable().is_ok()
        {
            state.failed = Some(Failure(Arc::new(reason.into())));
        }
        state.over = true;
        drop(settle(&outbox, state));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{Threads, park::Watcher},
        *,
    };
    use crate::clock::system;
    use crate::{blocking::endpoint::Security, time::is_expired};
    use std::{io::Read, net::TcpListener, sync::mpsc};
    use straumr_test_support::{AskedClock, Peer};

    const SOON: Duration = Duration::from_secs(5);
    const SHORT: Duration = Duration::from_millis(100);
    const KEY: u64 = 7;
    /// More than the system keeps for a peer.
    const LOTS: usize = 16 << 20;

    struct Rig {
        peer: Peer,
        socket: Endpoint,
        poller: Arc<Poller>,
        watcher: Watcher,
        threads: Threads,
        outbox: Arc<Outbox>,
    }
    impl Rig {
        fn after(&self, time: Duration) -> Deadline {
            Deadline::after(self.outbox.now(), time)
        }
        fn new(limit: usize, timeout: Duration) -> Self {
            Self::retrying(limit, timeout, crate::DEFAULT_POLL_RETRY)
        }
        fn retrying(limit: usize, timeout: Duration, retry: Duration) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            // A small window that stays so, or there may be room for it all.
            let address = listener.local_addr().unwrap();
            let peer = Peer::connect_with_buffer(address, 1 << 16, SOON);
            let socket = listener.accept().unwrap().0;
            socket.set_nonblocking(true).unwrap();
            let socket = Endpoint::Tcp(Arc::new(socket), Security::Plain);
            let threads = Threads::default();
            let (poller, watcher) = Poller::start(system(), threads.clone(), retry).unwrap();
            let outbox = Outbox::new(
                (socket.clone(), KEY.into()),
                &poller,
                ShutdownHandle::detached(),
                Deadline::NEVER,
                system(),
                (limit, timeout),
            );
            outbox.begin().unwrap();
            Self {
                peer,
                socket,
                poller,
                watcher,
                threads,
                outbox,
            }
        }
        fn push(&self, n: usize) {
            let pushed = self.outbox.push(&vec![1; n], Deadline::NEVER);
            assert_eq!(pushed.unwrap(), Some(n));
        }
        /// The state of the outbox once the connection may go on.
        fn settled(&self) -> Rest {
            let (tx, rx) = mpsc::channel();
            let job: Job = Box::new(move || tx.send(()).unwrap());
            match self.outbox.wait(job) {
                Some(job) => job(),
                None => rx.recv_timeout(SOON).expect("the connection sleeps on"),
            }
            self.outbox.rest()
        }
        fn take(&mut self, n: usize) {
            self.peer.read_exact(&mut vec![0; n]).unwrap();
        }
        fn wait_for(&self, what: &str, done: impl Fn(&Self) -> bool) {
            let start = Instant::now();
            while !done(self) {
                assert!(start.elapsed() < SOON, "{what}");
                thread::sleep(Duration::from_millis(1));
            }
        }
        fn finish(self) {
            drop(self.watcher);
        }
    }
    /// Whether the time of the queue ran out, however the error got here.
    fn late(error: &io::Error) -> bool {
        let failure = error.get_ref().and_then(|e| e.downcast_ref::<Failure>());
        error.kind() == ErrorKind::TimedOut && failure.is_some_and(|failure| is_expired(&failure.0))
    }

    /// Without the session doing anything, which may be waiting for something
    /// else entirely.
    #[test]
    fn a_queue_goes_out_by_itself_and_in_order() {
        let mut rig = Rig::new(usize::MAX, SOON);
        rig.push(LOTS);
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        // For as long as the peer takes nothing it waits on the poller.
        rig.wait_for("nothing is registered", |rig| rig.poller.parked() == 1);
        rig.outbox.begin().unwrap();
        let tail = rig.outbox.push(b"tail", Deadline::NEVER).unwrap();
        assert_eq!(tail, Some(4));
        rig.outbox.finish().unwrap();
        let late = rig.outbox.push(b"x", Deadline::NEVER).unwrap_err();
        assert_eq!(late.kind(), ErrorKind::BrokenPipe);
        let mut got = Vec::new();
        rig.peer.read_to_end(&mut got).unwrap();
        assert!(got.len() == LOTS + 4 && got.ends_with(b"\x01tail"));
        assert!(matches!(rig.settled(), Rest::Sent));
        assert_eq!(rig.outbox.lock().queue.capacity(), 0);
        rig.finish();
    }

    #[test]
    fn a_peer_that_takes_nothing_in_time_is_given_up() {
        let mut rig = Rig::new(usize::MAX, SHORT * 4);
        rig.push(LOTS);
        // A little now and then is enough.
        for _ in 0..6 {
            thread::sleep(SHORT);
            rig.take(LOTS / 8);
        }
        assert!(rig.outbox.lock().failed.is_none());
        rig.push(LOTS);
        // The call is still going on when it happens.
        rig.wait_for("the peer has all the time it wants", |rig| {
            rig.outbox.check().is_err()
        });
        assert!(late(&rig.outbox.hear().unwrap_err()));
        assert!(matches!(rig.settled(), Rest::Failed(error) if late(&error)));
        // There is no other call after that.
        assert!(late(&rig.outbox.begin().unwrap_err()));
        rig.finish();
    }

    /// Linux tells nobody who waits for room in a Unix socket that there will be none, and
    /// here no time ends the wait. A peer that is only slow gets all of it.
    #[cfg(unix)]
    #[test]
    fn a_unix_peer_that_reads_no_more_is_found_without_any_timeout() {
        use std::os::unix::net::UnixStream;
        let last = if cfg!(target_os = "linux") { 3 } else { 2 };
        for end in 0..last {
            let (near, mut far) = UnixStream::pair().unwrap();
            near.set_nonblocking(true).unwrap();
            let socket = Endpoint::Unix(Arc::new(near));
            let mut rig = Rig::new(usize::MAX, Duration::MAX);
            rig.outbox = Outbox::new(
                (socket.clone(), KEY.into()),
                &rig.poller,
                ShutdownHandle::detached(),
                Deadline::NEVER,
                system(),
                (usize::MAX, Duration::MAX),
            );
            rig.outbox.begin().unwrap();
            rig.push(LOTS);
            thread::sleep(SAMPLE * 5);
            assert!(matches!(rig.outbox.rest(), Rest::Queued));
            match end {
                0 => {
                    let reading = thread::spawn(move || {
                        far.read_exact(&mut vec![0; LOTS]).unwrap();
                        far
                    });
                    assert!(matches!(rig.settled(), Rest::Sent));
                    drop(reading.join().unwrap());
                }
                _ => {
                    if end == 1 {
                        socket.shutdown(Shutdown::Write).unwrap();
                    } else {
                        far.shutdown(Shutdown::Read).unwrap();
                    }
                    let Rest::Failed(error) = rig.settled() else {
                        panic!("it is not sent");
                    };
                    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                    drop(far);
                }
            }
            rig.finish();
        }
    }

    /// A new time is for the next queue, so nobody has to be woken for it.
    #[test]
    fn the_time_of_a_queue_stays_as_it_was() {
        let mut rig = Rig::new(usize::MAX, SOON);
        rig.push(LOTS);
        let end = rig.outbox.lock().end;
        rig.outbox.set_timeout(SHORT);
        rig.push(1);
        rig.take(LOTS + 1);
        assert!(rig.outbox.lock().end >= end);
        assert!(matches!(rig.settled(), Rest::Sent));
        rig.outbox.begin().unwrap();
        rig.push(LOTS);
        assert!(matches!(rig.settled(), Rest::Failed(_)));
        rig.finish();
    }

    /// The first read of a call looks at the socket, and the next does not.
    #[test]
    fn a_read_is_refused_while_output_waits_and_is_owed_then() {
        let mut rig = Rig::new(usize::MAX, SOON);
        rig.push(LOTS);
        assert!(rig.outbox.hear().unwrap());
        assert!(!rig.outbox.deferred());
        assert!(!rig.outbox.hear().unwrap());
        // It is owed also if the queue is empty before the call returns.
        rig.take(LOTS);
        assert!(matches!(rig.settled(), Rest::Sent));
        assert!(rig.outbox.deferred());
        assert!(rig.outbox.hear().unwrap());
        assert!(!rig.outbox.deferred());
        rig.finish();
    }

    /// The writer has the only thread there is.
    #[test]
    fn a_writer_makes_room_itself_when_there_is_no_thread() {
        let mut rig = Rig::new(LOTS, SOON);
        rig.threads.set_barren(true);
        rig.push(LOTS);
        rig.push(LOTS);
        thread::scope(|scope| {
            let mut peer = rig.peer.try_clone().unwrap();
            scope.spawn(move || {
                thread::sleep(SHORT);
                // It goes no further than it must, so there is no more.
                peer.read_exact(&mut vec![0; LOTS]).unwrap();
            });
            let start = Instant::now();
            assert!(rig.outbox.room().unwrap() > 0);
            assert!(start.elapsed() >= SHORT / 2);
        });
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        rig.threads.set_barren(false);
        rig.take(LOTS);
        assert!(matches!(rig.settled(), Rest::Sent));
        rig.finish();

        // Nor does it need one to give up.
        let rig = Rig::new(BLOCK, SHORT);
        rig.threads.set_barren(true);
        rig.push(LOTS);
        assert!(late(&rig.outbox.room().unwrap_err()));
        rig.finish();
    }

    /// The poller cannot forget a pump that waits for a thread, but that keeps
    /// nothing.
    #[test]
    fn a_pump_without_a_thread_does_not_keep_an_abandoned_socket() {
        let rig = Rig::new(usize::MAX, Duration::MAX);
        rig.threads.set_barren(true);
        rig.push(LOTS);
        rig.poller.stopping();
        rig.wait_for("the pump stays parked", |rig| rig.poller.parked() == 0);
        let Rig {
            outbox,
            socket,
            poller,
            watcher,
            mut peer,
            ..
        } = rig;
        let left = Arc::downgrade(&outbox);
        drop((Owner(outbox), socket));
        assert_eq!(left.strong_count(), 0);
        // What the system had taken, and then the end.
        assert!(peer.read_to_end(&mut Vec::new()).unwrap() < LOTS);
        drop((poller, watcher));
    }

    /// Although the queue is full, which a write has to wait for otherwise.
    #[test]
    fn a_write_after_the_close_fails_at_once() {
        let rig = Rig::new(BLOCK, Duration::MAX);
        rig.push(LOTS);
        rig.outbox.finish().unwrap();
        let error = rig.outbox.room().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        rig.finish();
    }

    /// Outside of a call there is nobody to go on with the rest.
    #[test]
    fn a_write_outside_of_a_call_waits_for_the_queue() {
        let rig = Rig::new(usize::MAX, SOON);
        rig.push(LOTS);
        // Nor on another thread than that of the call.
        thread::scope(|scope| {
            let (outbox, end) = (&rig.outbox, rig.after(SOON));
            let other = scope.spawn(move || outbox.push(b"x", end));
            thread::sleep(SHORT);
            assert!(!other.is_finished());
            let mut peer = rig.peer.try_clone().unwrap();
            peer.read_exact(&mut vec![0; LOTS]).unwrap();
            assert_eq!(other.join().unwrap().unwrap(), None);
        });
        assert!(matches!(rig.settled(), Rest::Sent));
        assert_eq!(rig.outbox.push(b"x", rig.after(SOON)).unwrap(), None);
        // The queue is no reason any more, but the time is.
        let spent = rig
            .outbox
            .push(b"x", rig.after(Duration::ZERO))
            .unwrap_err();
        assert!(late(&spent));
        assert!(rig.outbox.push(b"x", rig.after(SOON)).is_err());
        rig.finish();
    }

    /// What the driver had left may be old by the time of the write, and its end is not.
    #[test]
    fn a_write_behind_the_queue_goes_by_the_end_of_the_driver() {
        use crate::blocking::{Stream as _, transport::Transport};
        let rig = Rig::new(usize::MAX, Duration::MAX);
        rig.push(LOTS);
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        let link = Transport::Plain(rig.socket.clone()).queue(Arc::clone(&rig.outbox));
        let mut stream = &link;
        stream.end_at(&system(), rig.after(SHORT));
        let error = stream
            .write_within(b"x", Duration::from_secs(3600))
            .unwrap_err();
        assert!(late(&error));
        rig.finish();
    }

    /// It is over then, wherever the connection is, which goes on elsewhere
    /// than on the thread that found out.
    #[test]
    fn a_write_outside_of_a_call_that_runs_out_ends_the_connection() {
        for (barren, closed) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut rig = Rig::new(usize::MAX, Duration::MAX);
            rig.threads.set_barren(barren);
            rig.push(LOTS);
            if closed {
                rig.outbox.finish().unwrap();
            }
            assert!(matches!(rig.outbox.rest(), Rest::Queued));
            let (tx, rx) = mpsc::channel();
            let job: Job = Box::new(move || tx.send(thread::current().id()).unwrap());
            assert!(rig.outbox.wait(job).is_none());
            let error = rig.outbox.push(b"x", rig.after(SHORT)).unwrap_err();
            if closed {
                // Which is refused at once, and no failure. The end behind the
                // queue must not be forgotten with it later.
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                assert!(rig.outbox.check().is_ok());
                drop(rig.outbox.fail(expired()));
            } else {
                assert!(late(&error));
            }
            if barren {
                assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
            }
            rig.threads.set_barren(false);
            assert_ne!(rx.recv_timeout(SOON).unwrap(), thread::current().id());
            assert!(matches!(rig.outbox.rest(), Rest::Failed(error) if late(&error)));
            assert!(rig.outbox.begin().is_err());
            // The peer hears of it although the socket is still held.
            assert!(rig.peer.read_to_end(&mut Vec::new()).unwrap() < LOTS);
            rig.finish();
        }
    }

    /// A failure between a pump and its registration, too.
    #[test]
    fn a_pump_that_comes_late_finds_the_failure() {
        // Nobody looks at a paused one by himself for a while.
        let rig = Rig::retrying(usize::MAX, Duration::MAX, SOON * 12);
        let mut state = rig.outbox.lock();
        state.pumping = true;
        state.queue.extend([1; 8]);
        drop(state);
        let (tx, rx) = mpsc::channel();
        rig.outbox.rest();
        let job: Job = Box::new(move || tx.send(()).unwrap());
        assert!(rig.outbox.wait(job).is_none());
        drop(rig.outbox.fail(expired()));
        let pump = Pump {
            outbox: Arc::downgrade(&rig.outbox),
            paused: true,
            done: false,
        };
        pump.arm(&rig.outbox);
        rx.recv_timeout(SOON).expect("the connection sleeps on");
        assert!(!rig.outbox.lock().pumping);
        rig.finish();
    }

    /// The queue may wait for ever, but not whoever wants to add to it now.
    #[test]
    fn a_wait_for_room_has_the_time_that_is_set_now() {
        let rig = Rig::new(BLOCK, Duration::MAX);
        rig.push(LOTS);
        rig.outbox.set_timeout(SHORT * 10);
        thread::scope(|scope| {
            let mut peer = rig.peer.try_clone().unwrap();
            scope.spawn(move || {
                // Slower than that in all, but never for nearly as long.
                for _ in 0..16 {
                    thread::sleep(SHORT);
                    peer.read_exact(&mut vec![0; LOTS / 16]).unwrap();
                }
            });
            assert!(rig.outbox.room().unwrap() > 0);
        });
        // Whether or not this is a new queue, it may wait for ever as well.
        rig.outbox.set_timeout(Duration::MAX);
        rig.push(LOTS);
        rig.outbox.set_timeout(SHORT * 4);
        let (done, waiting) = mpsc::channel::<()>();
        let start = Instant::now();
        let socket = rig.socket.clone();
        let error = thread::scope(|scope| {
            scope.spawn(move || {
                // Another error, should it not come back by itself.
                if waiting.recv_timeout(SOON) == Err(mpsc::RecvTimeoutError::Timeout) {
                    socket.end();
                }
            });
            let error = rig.outbox.room().unwrap_err();
            drop(done);
            error
        });
        assert!(late(&error), "{error:?}");
        assert!(start.elapsed() >= SHORT * 4);
        assert!(matches!(rig.settled(), Rest::Failed(_)));
        rig.finish();
    }

    /// The time of the connection cuts every other one short, and is named.
    /// Of several failures the first one counts.
    #[test]
    fn a_failure_is_named_once_and_for_what_ended_the_connection() {
        let rig = Rig::new(usize::MAX, SOON);
        let outbox = Outbox::new(
            (rig.socket.clone(), KEY.into()),
            &rig.poller,
            ShutdownHandle::detached(),
            Deadline::at(Instant::now()),
            system(),
            (usize::MAX, SOON),
        );
        for error in [
            outbox.fail(ErrorKind::TimedOut.into()),
            outbox.check().unwrap_err(),
        ] {
            assert_eq!(cancelled(&error), Some(Cancelled::ConnectionDeadline));
        }

        for error in [
            rig.outbox.fail(expired()),
            rig.outbox.fail(ErrorKind::BrokenPipe.into()),
            rig.outbox.check().unwrap_err(),
        ] {
            assert!(late(&error));
        }
        rig.finish();
    }

    /// An application wraps errors as it likes, and has some of its own.
    #[test]
    fn a_failure_is_known_again_as_a_cause_and_by_nothing_else() {
        #[derive(Debug)]
        struct Context(Option<io::Error>);
        impl fmt::Display for Context {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("no news today")
            }
        }
        impl Error for Context {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                match &self.0 {
                    Some(error) => Some(error),
                    // A cause of itself.
                    None => Some(self),
                }
            }
        }
        let wrapped = |error| {
            let websocket = straumr_ws::Error::from(straumr_time::over(error));
            io::Error::other(Context(Some(io::Error::other(websocket))))
        };
        let rig = Rig::new(usize::MAX, SOON);
        assert!(!rig.outbox.is_behind(&expired()), "nothing has failed");
        let error = rig.outbox.fail(expired());
        assert!(rig.outbox.is_behind(&error));
        assert!(rig.outbox.is_behind(&wrapped(error)));
        let again = rig.outbox.check().unwrap_err();
        assert!(rig.outbox.is_behind(&io::Error::other(Arc::new(again))));
        let again = rig.outbox.check().unwrap_err();
        let kept = io::Error::new(ErrorKind::ConnectionAborted, again);
        assert!(rig.outbox.is_behind(&kept));
        for own in [
            expired(),
            wrapped(expired()),
            ErrorKind::TimedOut.into(),
            io::Error::other(Context(None)),
            Cancelled::Forced.into(),
        ] {
            assert!(!rig.outbox.is_behind(&own), "{own:?}");
        }

        let cut = Rig::new(usize::MAX, SOON);
        drop(cut.outbox.fail(Cancelled::DrainExpired.into()));
        let error = cut.outbox.check().unwrap_err();
        assert!(cut.outbox.is_behind(&wrapped(error)));
        assert!(!cut.outbox.is_behind(&Cancelled::Forced.into()));
        for rig in [rig, cut] {
            rig.finish();
        }
    }

    #[test]
    fn a_stop_shortens_the_wait_and_an_abort_ends_it() {
        for force in [false, true] {
            let rig = Rig::new(usize::MAX, Duration::MAX);
            rig.outbox.stop.set_drain(SHORT);
            let outbox = Outbox::new(
                (rig.socket.clone(), KEY.into()),
                &rig.poller,
                rig.outbox.stop.clone(),
                Deadline::NEVER,
                system(),
                (usize::MAX, Duration::MAX),
            );
            outbox.begin().unwrap();
            outbox.push(&vec![1; LOTS], Deadline::NEVER).unwrap();
            if force {
                outbox.stop.abort();
            } else {
                outbox.stop.shutdown();
            }
            rig.poller.stopping();
            let rig = Rig { outbox, ..rig };
            let Rest::Failed(error) = rig.settled() else {
                panic!("it goes on");
            };
            let reason = error.get_ref().unwrap().downcast_ref::<Cancelled>();
            let expected = if force {
                Cancelled::Forced
            } else {
                Cancelled::DrainExpired
            };
            assert_eq!(reason, Some(&expected));
            rig.finish();
        }
    }

    /// Whoever gives up may come between a pump and its registration, when
    /// there is nothing to claim yet.
    #[test]
    fn an_abandoned_queue_leaves_nothing_behind() {
        let rig = Rig::new(usize::MAX, Duration::MAX);
        for registered in [true, false] {
            let outbox = Outbox::new(
                (rig.socket.clone(), KEY.into()),
                &rig.poller,
                ShutdownHandle::detached(),
                Deadline::NEVER,
                system(),
                (usize::MAX, Duration::MAX),
            );
            outbox.begin().unwrap();
            if registered {
                outbox.push(&vec![1; LOTS], Deadline::NEVER).unwrap();
                drop(Owner(Arc::clone(&outbox)));
            } else {
                let mut state = outbox.lock();
                state.pumping = true;
                state.queue.extend([1; 8]);
                drop(state);
                drop(Owner(Arc::clone(&outbox)));
                let pump = Pump {
                    outbox: Arc::downgrade(&outbox),
                    paused: false,
                    done: false,
                };
                pump.arm(&outbox);
            }
            assert_eq!(rig.poller.parked(), 0, "registered={registered}");
            assert!(outbox.hear().is_err());
            assert!(matches!(outbox.rest(), Rest::Failed(_)));
        }
        rig.finish();
    }

    /// Its server has cut the connection off and ended the poller by then. The
    /// stream may be anywhere, and says so.
    #[test]
    fn a_pump_that_finds_the_poller_finished_leaves_the_reason() {
        for reason in [Cancelled::Forced, Cancelled::DrainExpired] {
            let rig = Rig::new(usize::MAX, SOON);
            let mut state = rig.outbox.lock();
            state.pumping = true;
            state.queue.extend([1; 8]);
            drop(state);
            if reason == Cancelled::DrainExpired {
                rig.outbox.stop.set_drain(Duration::ZERO);
                rig.outbox.stop.shutdown();
            }
            rig.outbox.stop.abort();
            drop(rig.watcher);
            // The connection waits, and hears it too.
            rig.outbox.rest();
            let (tx, rx) = mpsc::channel();
            let job: Job = Box::new(move || tx.send(()).unwrap());
            assert!(rig.outbox.wait(job).is_none());
            let pump = Pump {
                outbox: Arc::downgrade(&rig.outbox),
                paused: false,
                done: false,
            };
            pump.arm(&rig.outbox);
            let error = rig.outbox.check().unwrap_err();
            assert_eq!(cancelled(&error), Some(reason));
            assert_eq!(rx.try_recv(), Ok(()));
        }
    }

    /// The connection that waits holds the outbox, which holds the connection.
    #[test]
    fn the_end_of_the_poller_frees_whoever_waits() {
        for barren in [false, true] {
            let rig = Rig::new(usize::MAX, SOON);
            rig.threads.set_barren(barren);
            rig.push(LOTS);
            let held = Arc::clone(&rig.outbox);
            assert!(rig.outbox.wait(Box::new(move || drop(held))).is_none());
            if barren {
                // Its pump waits for a thread.
                rig.poller.stopping();
                rig.wait_for("it stays parked", |rig| rig.poller.parked() == 0);
            }
            let outbox = Arc::downgrade(&rig.outbox);
            rig.finish();
            // A pump may have been running, and nobody waits for that.
            let start = Instant::now();
            while outbox.strong_count() > 0 {
                assert!(start.elapsed() < SOON, "barren={barren}");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// The clock is the application's, and may have the stream that it shares
    /// with the session.
    #[test]
    fn the_outbox_never_calls_the_clock_under_its_lock() {
        static OUTBOX: Lock<Option<Weak<Outbox>>> = Lock::new(None);
        let clock = AskedClock::new(|| {
            let outbox = OUTBOX.lock().clone();
            if let Some(outbox) = outbox.and_then(|outbox| outbox.upgrade()) {
                outbox.set_timeout(SHORT * 2);
            }
        });
        let (done, waits) = mpsc::channel();
        thread::spawn(move || {
            let rig = Rig::new(BLOCK, SOON);
            let outbox = Outbox::new(
                (rig.socket.clone(), KEY.into()),
                &rig.poller,
                ShutdownHandle::detached(),
                Deadline::NEVER,
                clock,
                (BLOCK, SHORT * 2),
            );
            *OUTBOX.lock() = Some(Arc::downgrade(&outbox));
            let rig = Rig { outbox, ..rig };
            rig.outbox.begin().unwrap();
            rig.push(LOTS);
            let mut peer = rig.peer.try_clone().unwrap();
            let reads = thread::spawn(move || peer.read_exact(&mut vec![0; LOTS]).unwrap());
            assert!(rig.outbox.room().unwrap() > 0);
            reads.join().unwrap();
            assert!(matches!(rig.settled(), Rest::Sent));
            // Outside of a call, one that waits for the queue and has not the time.
            rig.outbox.begin().unwrap();
            rig.push(LOTS);
            rig.outbox.rest();
            assert!(rig.outbox.push(b"x", rig.after(SHORT / 2)).is_err());
            assert!(matches!(rig.settled(), Rest::Failed(_)));
            rig.finish();
            done.send(()).unwrap();
        });
        waits.recv_timeout(SOON * 2).expect("it waits for itself");
    }

    /// Whoever saw the peer take something may never get to say when.
    #[test]
    fn a_queue_without_a_time_gets_one_from_whoever_comes_next() {
        let rig = Rig::new(BLOCK, SHORT);
        rig.threads.set_barren(true);
        rig.push(LOTS);
        // From here on that of the queue is the only time there is.
        rig.outbox.set_timeout(Duration::MAX);
        rig.outbox.lock().moved();
        // Its time begins only now, and once.
        let start = Instant::now();
        let end = rig.outbox.date();
        assert!(end.passed(start + SHORT * 2) && !end.passed(start));
        assert_eq!(rig.outbox.date(), end);
        // By now that is up, but there was progress since.
        thread::sleep(SHORT * 2);
        let start = Instant::now();
        rig.outbox.lock().moved();
        assert!(late(&rig.outbox.room().unwrap_err()));
        assert!(start.elapsed() >= SHORT);
        rig.finish();
    }

    #[test]
    fn web_driver_the_sixty_fourth_cause_still_names_the_stream() {
        let rig = Rig::new(usize::MAX, SOON);
        let mut error = rig.outbox.fail(ErrorKind::BrokenPipe.into());
        for _ in 0..64 {
            error = io::Error::other(error);
        }
        assert!(rig.outbox.is_behind(&error));
        assert!(!rig.outbox.is_behind(&io::Error::other(error)));
        rig.finish();
    }
}
