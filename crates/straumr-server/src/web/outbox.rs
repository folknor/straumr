//! What a parked session has sent and its peer has not taken yet. It waits
//! here and not on a thread. The queue is the last thing before the socket,
//! below TLS, so a record that has begun is never interrupted.
//!
//! Sending the queue is the business of a [`Pump`], which waits on the poller
//! for room and runs whether or not the session does: a session that sends and
//! then waits for something else has sent. These hold, under the lock:
//!
//! - There is a pump exactly while the queue has something in it, counting the
//!   one that a thread is about to register. Only the pump empties the queue.
//! - Only the thread that calls the session fills it, during the call
//!   (`caller`). Whoever else has the stream, on another thread or after the
//!   session, writes to the socket and waits for it as usual.
//! - The connection waits for input only once no call is in progress and the
//!   queue is empty, and nothing can fill it then. So the poller has the
//!   socket once at most, for input or for room.
//!
//! No call to the poller, no job and nothing of the application's runs under
//! the lock, but for the clock it configured.
//!
//! The pump drains on a worker so a large queue cannot hold up the poller.
//! When a session fills its own queue, its thread helps send. Returning
//! `WouldBlock` from a write would end a blocking TLS stream.
//!
//! A pump that waits does not hold the outbox. The connection does, and once
//! that is gone neither the socket nor the bytes stay behind for a thread to
//! come by.
use super::{
    park::{Interest, Poller, Times},
    sync::Job,
};
use crate::{
    blocking::{
        Cancelled, ShutdownHandle,
        endpoint::{Endpoint, SAMPLE},
    },
    exchange::BLOCK,
    time::{Deadline, expired, is_expired},
};
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    net::Shutdown,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak},
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

pub(crate) struct Outbox {
    socket: Endpoint,
    /// The connection's in the poller, too.
    key: u64,
    poller: Weak<Poller>,
    /// Not the slot: a pump that is late to look must not keep it taken.
    stop: ShutdownHandle,
    drain: Duration,
    total: Deadline,
    clock: fn() -> Instant,
    limit: usize,
    state: Mutex<State>,
    /// The queue is empty, or never will be.
    settled: Condvar,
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
    /// The call has heard of the failure.
    told: bool,
    /// The write side is shut, or will be behind the queue.
    fin: bool,
    /// Nobody waits for the queue any more.
    over: bool,
    /// How long the peer may take nothing.
    timeout: Duration,
    /// The same for what is queued now. It stays as it is for as long as there
    /// is a queue, so `end` only ever moves away.
    window: Duration,
    end: Deadline,
    /// Why the queue was not sent.
    failed: Option<io::Error>,
    /// The connection, waiting for the end of the queue.
    after: Option<Job>,
}

/// What a finished call of the session has left.
pub(crate) enum Rest {
    Queued,
    Sent,
    Failed(io::Error),
}

impl Outbox {
    pub fn new(
        (socket, key): (Endpoint, u64),
        poller: &Arc<Poller>,
        (stop, drain): (ShutdownHandle, Duration),
        total: Deadline,
        clock: fn() -> Instant,
        (limit, timeout): (usize, Duration),
    ) -> Arc<Self> {
        Arc::new(Self {
            socket,
            key,
            poller: Arc::downgrade(poller),
            stop,
            drain,
            total,
            clock,
            limit: limit.max(BLOCK),
            state: Mutex::new(State {
                queue: VecDeque::new(),
                pumping: false,
                caller: None,
                admitted: false,
                deferred: false,
                told: false,
                fin: false,
                over: false,
                timeout,
                window: timeout,
                end: Deadline::NEVER,
                failed: None,
                after: None,
            }),
            settled: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// For what is queued once the queue has been empty.
    pub fn set_timeout(&self, timeout: Duration) {
        self.lock().timeout = timeout;
    }

    /// The session is about to be called, on this thread.
    pub fn begin(&self) {
        let mut state = self.lock();
        state.caller = Some(thread::current().id());
        state.admitted = false;
        state.told = false;
    }

    /// It is not called now. From here on nothing fills an empty queue.
    pub fn rest(&self) -> Rest {
        let mut state = self.lock();
        state.caller = None;
        match &state.failed {
            Some(error) => Rest::Failed(again(error)),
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
        (self.clock)()
    }

    /// Whether a read is still owed since one was refused.
    pub fn deferred(&self) -> bool {
        self.lock().deferred
    }

    /// The session gets `error` from its stream. It may be the failure here, or
    /// one that comes before it: TLS keeps to what was wrong with the peer's
    /// record when the alert for it cannot be sent.
    pub fn tell(&self, error: &io::Error) {
        let mut state = self.lock();
        state.told |= state.called_here()
            && state
                .failed
                .as_ref()
                .is_some_and(|failed| alike(failed, error));
    }

    /// Whether the call was told that sending has failed. Its own error is
    /// then no news.
    pub fn told(&self) -> bool {
        self.lock().told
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
    pub fn room(&self) -> io::Result<usize> {
        // For a socket that says it has room and takes nothing.
        const PAUSE: Duration = Duration::from_millis(1);
        loop {
            let mut state = self.lock();
            state.usable()?;
            if state.fin {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if !state.called_here() {
                return Ok(usize::MAX);
            }
            if state.queue.len() < self.limit {
                return Ok(self.limit - state.queue.len());
            }
            let left = match self.advance(&mut state, 1).and_then(|_| {
                let now = self.now();
                Ok(self.cutoff(now)?.min(state.end.left(now)).min(SAMPLE))
            }) {
                Ok(left) => left,
                Err(error) => {
                    let told = again(&error);
                    state.failed = Some(error);
                    self.settled.notify_all();
                    return Err(told);
                }
            };
            if state.queue.len() < self.limit {
                continue;
            }
            drop(state);
            let start = Instant::now();
            // What is wrong with the socket, the next write to it says.
            let _ready = self.socket.wait_for_room(left);
            if start.elapsed() < PAUSE {
                thread::sleep(PAUSE);
            }
        }
    }

    /// Send `data` or queue it, and never wait, in a call of the session. The
    /// count is short only if the socket fails. Outside of a call this waits
    /// for the queue, for `left` at most, and leaves the write to the caller.
    pub fn push(self: &Arc<Self>, data: &[u8], left: Duration) -> io::Result<Option<usize>> {
        let end = Deadline::after(self.now(), left);
        let mut state = self.lock();
        loop {
            state.usable()?;
            if state.fin {
                return Err(ErrorKind::BrokenPipe.into());
            }
            if state.called_here() {
                break;
            }
            // However the wait ended, and before anything is written.
            let now = self.now();
            let left = self.cutoff(now)?.min(crate::time::left(end, now)?);
            if !state.pumping {
                return Ok(None);
            }
            state = self
                .settled
                .wait_timeout(state, left.min(SAMPLE))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let mut sent = 0;
        if !state.pumping {
            while sent < data.len() {
                match self
                    .cutoff(self.now())
                    .map_err(Into::into)
                    .and_then(|_| self.socket.try_write(&data[sent..]))
                {
                    Ok(Some(n)) => sent += n,
                    Ok(None) => break,
                    Err(_) if sent > 0 => return Ok(Some(sent)),
                    Err(error) => return Err(error),
                }
            }
        }
        if sent == data.len() {
            return Ok(Some(sent));
        }
        // Asked first. Between a queue and its pump nothing may go wrong.
        let now = self.now();
        state.queue.extend(&data[sent..]);
        if !state.pumping {
            state.pumping = true;
            state.window = state.timeout;
            state.end = Deadline::after(now, state.window);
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
        if state.fin {
            return Ok(());
        }
        state.fin = true;
        if state.pumping {
            return Ok(());
        }
        self.socket.shutdown(Shutdown::Write)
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
            poller.forget(self.key);
        }
    }

    /// What is left of the time that ends the connection however fast the peer
    /// reads.
    fn cutoff(&self, now: Instant) -> Result<Duration, Cancelled> {
        let drain = self.stop.end(self.drain)?;
        if drain.passed(now) {
            return Err(Cancelled::DrainExpired);
        }
        if self.total.passed(now) {
            return Err(Cancelled::ConnectionDeadline);
        }
        Ok(drain.min(self.total).left(now))
    }

    /// Offer the socket the queue but for the last `keep` bytes. Whether it
    /// took any, which starts the peer's time again. That it did not in all of
    /// that time is an error, and it is asked before that is judged.
    fn advance(&self, state: &mut State, keep: usize) -> io::Result<bool> {
        let mut progress = false;
        while state.queue.len() > keep {
            let now = self.now();
            self.cutoff(now)?;
            let (front, _) = state.queue.as_slices();
            let front = &front[..front.len().min(state.queue.len() - keep)];
            let Some(n) = self.socket.try_write(front)? else {
                break;
            };
            state.queue.drain(..n);
            state.end = Deadline::after(now, state.window);
            progress = true;
        }
        if !progress && state.end.passed(self.now()) {
            return Err(expired());
        }
        Ok(progress)
    }
}

impl State {
    fn called_here(&self) -> bool {
        self.caller == Some(thread::current().id())
    }
    fn usable(&self) -> io::Result<()> {
        if let Some(error) = &self.failed {
            return Err(again(error));
        }
        if self.over {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

fn cancelled(error: &io::Error) -> Option<Cancelled> {
    let cause = error.get_ref()?.downcast_ref::<Cancelled>();
    cause.copied()
}
/// Whether one may be the other once [`again`].
fn alike(a: &io::Error, b: &io::Error) -> bool {
    a.kind() == b.kind()
        && cancelled(a) == cancelled(b)
        && is_expired(a) == is_expired(b)
        && a.raw_os_error() == b.raw_os_error()
}
/// The same error once more, as far as anybody can tell.
fn again(error: &io::Error) -> io::Error {
    if let Some(reason) = cancelled(error) {
        return reason.into();
    }
    if is_expired(error) {
        return expired();
    }
    error
        .raw_os_error()
        .map_or_else(|| error.kind().into(), io::Error::from_raw_os_error)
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
        let stop = outbox.stop.end(outbox.drain);
        let end = match stop {
            Ok(end) => outbox.lock().end.min(end).min(outbox.total),
            Err(_) => Deadline::at(outbox.now()),
        };
        let interest = if self.paused {
            Interest::Later
        } else {
            Interest::Room
        };
        let times = Times {
            wake: None,
            end: end.instant(),
        };
        let socket = outbox.socket.clone();
        let serial = poller.park(
            outbox.key,
            socket,
            interest,
            times,
            Box::new(move |_| self.run()),
        );
        // Whoever stops or gives up in between has found nobody to wake.
        if outbox.lock().over {
            poller.forget(outbox.key);
        } else if outbox.stop.end(outbox.drain) != stop {
            poller.recall(outbox.key, serial);
        }
    }

    fn run(mut self) {
        // The connection is gone.
        let Some(outbox) = self.outbox.upgrade() else {
            return;
        };
        let mut state = outbox.lock();
        if state.over {
            return;
        }
        if state.failed.is_none() {
            let sent = outbox.advance(&mut state, 0).and_then(|progress| {
                if state.queue.is_empty() && state.fin {
                    outbox.socket.shutdown(Shutdown::Write)?;
                }
                Ok(progress)
            });
            match sent {
                Ok(progress) if !state.queue.is_empty() => {
                    drop(state);
                    // Every other time at most, or a peer that takes nothing
                    // would be asked again and again.
                    self.paused = !progress && !self.paused;
                    self.arm(&outbox);
                    return;
                }
                Ok(_) => {}
                Err(error) => state.failed = Some(error),
            }
        }
        // Before anybody can start the next one.
        self.done = true;
        let after = settle(&outbox, state);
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
        let mut state = outbox.lock();
        state.over = true;
        drop(settle(&outbox, state));
    }
}

#[cfg(test)]
mod tests {
    use super::{super::Threads, *};
    use crate::blocking::endpoint::Security;
    use std::{
        io::Read,
        net::{TcpListener, TcpStream},
        sync::mpsc,
    };

    const SOON: Duration = Duration::from_secs(5);
    const SHORT: Duration = Duration::from_millis(100);
    const KEY: u64 = 7;
    /// More than the system keeps for a peer.
    const LOTS: usize = 16 << 20;

    struct Rig {
        peer: TcpStream,
        socket: Endpoint,
        poller: Arc<Poller>,
        watcher: thread::JoinHandle<()>,
        threads: Threads,
        outbox: Arc<Outbox>,
    }
    impl Rig {
        fn new(limit: usize, timeout: Duration) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(SOON)).unwrap();
            let socket = listener.accept().unwrap().0;
            socket.set_nonblocking(true).unwrap();
            let socket = Endpoint::Tcp(Arc::new(socket), Security::Plain);
            let threads = Threads::default();
            let (poller, watcher) =
                Poller::start(Instant::now, threads.clone(), crate::ACCEPT_RETRY).unwrap();
            let outbox = Outbox::new(
                (socket.clone(), KEY),
                &poller,
                (ShutdownHandle::default(), SOON),
                Deadline::NEVER,
                Instant::now,
                (limit, timeout),
            );
            outbox.begin();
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
            let pushed = self.outbox.push(&vec![1; n], Duration::MAX);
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
        fn finish(self) {
            self.poller.finish();
            self.watcher.join().unwrap();
        }
    }

    /// Without the session doing anything, which may be waiting for something
    /// else entirely.
    #[test]
    fn a_queue_goes_out_by_itself_and_in_order() {
        let mut rig = Rig::new(usize::MAX, SOON);
        rig.push(LOTS);
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        rig.outbox.begin();
        let tail = rig.outbox.push(b"tail", Duration::MAX).unwrap();
        assert_eq!(tail, Some(4));
        rig.outbox.finish().unwrap();
        let late = rig.outbox.push(b"x", Duration::MAX).unwrap_err();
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
        assert!(!rig.outbox.told());
        let Rest::Failed(error) = rig.settled() else {
            panic!("it is still there");
        };
        assert!(is_expired(&error));
        rig.outbox.begin();
        let error = rig.outbox.hear().unwrap_err();
        assert!(is_expired(&error));
        // The session may have an error of its own, which that is no part of.
        rig.outbox.tell(&ErrorKind::InvalidData.into());
        rig.outbox.tell(&ErrorKind::TimedOut.into());
        assert!(!rig.outbox.told());
        rig.outbox.tell(&error);
        assert!(rig.outbox.told());
        rig.finish();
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
        rig.outbox.begin();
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
            let mut peer = &rig.peer;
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
        assert!(is_expired(&rig.outbox.room().unwrap_err()));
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
        assert_eq!(rig.poller.parked(), 0);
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
        poller.finish();
        watcher.join().unwrap();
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
        let mut rig = Rig::new(usize::MAX, SOON);
        rig.push(LOTS);
        // Nor on another thread than that of the call.
        thread::scope(|scope| {
            let other = scope.spawn(|| rig.outbox.push(b"x", SHORT));
            assert!(is_expired(&other.join().unwrap().unwrap_err()));
        });
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        let spent = rig.outbox.push(b"x", Duration::ZERO).unwrap_err();
        assert!(is_expired(&spent));
        assert!(is_expired(&rig.outbox.push(b"x", SHORT).unwrap_err()));
        rig.take(LOTS);
        assert_eq!(rig.outbox.push(b"x", SOON).unwrap(), None);
        // The queue is no reason any more, but the time is.
        let spent = rig.outbox.push(b"x", Duration::ZERO).unwrap_err();
        assert!(is_expired(&spent));
        assert_eq!(rig.outbox.push(b"x", SOON).unwrap(), None);
        rig.finish();
    }

    #[test]
    fn a_stop_shortens_the_wait_and_an_abort_ends_it() {
        for force in [false, true] {
            let rig = Rig::new(usize::MAX, Duration::MAX);
            let outbox = Outbox::new(
                (rig.socket.clone(), KEY),
                &rig.poller,
                (rig.outbox.stop.clone(), SHORT),
                Deadline::NEVER,
                Instant::now,
                (usize::MAX, Duration::MAX),
            );
            outbox.begin();
            outbox.push(&vec![1; LOTS], Duration::MAX).unwrap();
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
                (rig.socket.clone(), KEY),
                &rig.poller,
                (ShutdownHandle::default(), SOON),
                Deadline::NEVER,
                Instant::now,
                (usize::MAX, Duration::MAX),
            );
            outbox.begin();
            if registered {
                outbox.push(&vec![1; LOTS], Duration::MAX).unwrap();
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
            }
            let outbox = Arc::downgrade(&rig.outbox);
            rig.finish();
            assert_eq!(outbox.strong_count(), 0);
        }
    }
}
