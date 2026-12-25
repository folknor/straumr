//! Where the connections of [`super::blocking::Server`] wait without a
//! thread: between requests, before the first one, between the messages of a
//! parked session, for the peer to take what one has sent, and while the
//! application waits for something of its own. One thread watches them all
//! through the system's readiness poller (epoll on Linux and Android, kqueue on the BSDs and
//! macOS, `poll` elsewhere) and hands each that has work to the server's
//! [`Threads`], which reuses threads that have just finished.
use super::sync::{Job, Threads};
use crate::{
    blocking::endpoint::Endpoint,
    time::{Deadline, MAX_WAIT},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc},
    time::{Duration, Instant},
};

/// Why a parked connection runs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    Ready,
    Expired,
    Notified,
    Stopping,
    /// The poller has ended, and nobody runs it again after this. The server
    /// has cut it off by then, so it finds that and ends by itself.
    Finished,
}

/// What a registration waits for, apart from its times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Interest {
    Input,
    /// Room for output. The end of the peer's input is no reason to run: there
    /// would be another at once, for as long as it takes nothing.
    Room,
    /// Room, but not before the poller's retry time has passed.
    Later,
    /// Nothing of the socket: the application waits, and calls
    /// [`Poller::rouse`] through its waker.
    Called,
    /// Either of these, a ring or a call, whichever comes first: a connection
    /// with many things under way. With neither it waits like one that is called.
    Duplex {
        input: bool,
        room: bool,
    },
}
impl Interest {
    fn input(self) -> bool {
        matches!(self, Self::Input | Self::Duplex { input: true, .. })
    }
    fn room(self) -> bool {
        matches!(
            self,
            Self::Room | Self::Later | Self::Duplex { room: true, .. }
        )
    }
    fn watches(self) -> bool {
        self.input() || self.room()
    }
    fn hears_calls(self) -> bool {
        matches!(self, Self::Called | Self::Duplex { .. })
    }
}

pub(crate) type Task = Box<dyn FnOnce(Reason) + Send>;

/// When a parked connection runs again by itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Times {
    /// It has something to do in between.
    pub wake: Option<Instant>,
    /// Its time is up. Kept apart, so that a wake that found no thread does
    /// not take this along.
    pub end: Option<Instant>,
}
impl Times {
    fn next(self) -> Option<Instant> {
        self.wake.into_iter().chain(self.end).min()
    }
    fn after(self, now: Instant) -> Self {
        let ahead = |at: &Instant| *at > now;
        Self {
            wake: self.wake.filter(ahead),
            end: self.end.filter(ahead),
        }
    }
}

struct Parked {
    socket: Endpoint,
    interest: Interest,
    serial: u64,
    times: Times,
    /// When to look at a socket the system did not take for watching, or was
    /// not given. There is no word of it otherwise. None if it is watched.
    look: Option<Instant>,
    /// It is on the list of those the watcher is to run.
    roused: bool,
    task: Task,
}
impl Parked {
    fn watched(&self) -> bool {
        self.look.is_none() && self.interest.watches()
    }
    fn next(&self) -> Option<Instant> {
        self.times.next().into_iter().chain(self.look).min()
    }
}

#[derive(Default)]
struct Table {
    parked: HashMap<u64, Parked>,
    /// The next time of each of the parked, and no others: a session parks
    /// again for every message, always with the same one.
    timers: BTreeSet<(Instant, u64)>,
    /// Those the watcher is to run, on somebody's word. Each is there once for
    /// a registration, which may be gone by now. All words are the same, so
    /// whoever has the mark under that key is meant.
    roused: Vec<u64>,
    /// The watcher is to run everybody, since the server stops.
    stopping: bool,
    /// Counts registrations and deferred jobs, to tell one from the next with the same key.
    serial: u64,
    /// When the poller wakes up next, if it is waiting.
    next: Option<Instant>,
    /// Connections that found no thread, each bound to why it runs, with
    /// those of its times that were still ahead: each is worth another try.
    /// Ordered by the earlier of the retry and the next such time, then
    /// by serial so simultaneous retries keep their order.
    backlog: BTreeMap<(Instant, u64), (Times, Job)>,
    /// The same, not in there yet: the watcher says when they are tried again.
    refused: Vec<(Times, Job)>,
    /// The watcher is to leave.
    done: bool,
    /// It has taken along whoever was there, and sees to nobody else.
    closed: bool,
}
impl Table {
    fn claim(&mut self, key: u64) -> Option<Parked> {
        let parked = self.parked.remove(&key)?;
        if let Some(at) = parked.next() {
            self.timers.remove(&(at, key));
        }
        Some(parked)
    }
    /// The next moment something is due, `retry` from now at the latest.
    fn due(&self, now: Instant, retry: Duration) -> Instant {
        if self.stopping || !self.roused.is_empty() {
            return now;
        }
        let deferred = self.backlog.keys().next().map(|(at, _)| *at);
        let ends = deferred
            .into_iter()
            .chain(self.timers.first().map(|(at, _)| *at));
        let retry = Deadline::after(now, retry.min(MAX_WAIT));
        ends.chain(retry.instant()).min().unwrap_or(now)
    }
}

pub(crate) struct Poller {
    clock: fn() -> Instant,
    threads: Threads,
    retry: Duration,
    sys: sys::Sys,
    table: Mutex<Table>,
    rung: Rung,
}

/// Wakes the poller's thread from its pause after a failed wait or a panic, as
/// the bell does from the wait. It stays rung too until somebody has seen it. Its lock
/// is the innermost, and is held for nothing else.
#[derive(Default)]
struct Rung(Mutex<bool>, Condvar);
impl Rung {
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn ring(&self) {
        *self.lock() = true;
        self.1.notify_all();
    }
    fn clear(&self) {
        *self.lock() = false;
    }
    fn wait(&self, timeout: Duration) {
        let _rung = self
            .1
            .wait_timeout_while(self.lock(), timeout, |rung| !*rung)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

impl Poller {
    /// Start the poller's thread. It ends once the [`Watcher`] is dropped.
    pub fn start(
        clock: fn() -> Instant,
        threads: Threads,
        retry: Duration,
    ) -> io::Result<(Arc<Self>, Watcher)> {
        let poller = Arc::new(Self {
            clock,
            threads,
            retry: retry.min(MAX_WAIT),
            sys: sys::Sys::new()?,
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let watching = std::sync::Arc::<_>::clone(&poller);
        let (closed, closing) = mpsc::channel();
        crate::spawn_named("straumr-poll", move || watching.run(closed)).inspect_err(|error| {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWorkerSpawnFailed {
                kind: error.kind()
            });
        })?;
        let watcher = Watcher {
            poller: Arc::clone(&poller),
            closing,
        };
        Ok((poller, watcher))
    }

    /// Do not ask the clock under this: it is the application's, and may stop
    /// the server right there, which comes back here to say so.
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the poller look at the table again, after a change to it.
    fn wake(&self) {
        self.rung.ring();
        self.sys.ring();
    }

    /// Wait for what `interest` says of `socket`, for either of `times` or for
    /// a notification. Returns the number of this registration.
    /// Once the poller has [ended](Reason::Finished), the task runs right here
    /// instead. So only a thread of the server's may call this.
    pub fn park(
        &self,
        key: u64,
        socket: Endpoint,
        interest: Interest,
        mut times: Times,
        task: Task,
    ) -> u64 {
        let now = (self.clock)();
        let mut table = self.table();
        if table.closed {
            drop(table);
            task(Reason::Finished);
            return 0;
        }
        let later = interest == Interest::Later;
        let refused = if later || !interest.watches() {
            None
        } else {
            self.sys.add(&socket, key, interest).err()
        };
        // An immediate retry could just park again. Keep the key so a
        // notification or stop can still find a refused registration.
        // Only jobs already claimed and waiting for a thread go in the backlog.
        let look = if later || refused.is_some() {
            Deadline::after(now, self.retry).instant()
        } else {
            None
        };
        // The system may not tell of the end of a wait for room. Whoever runs then finds
        // out by its next write, and `end` stays what it is.
        if look.is_none()
            && interest.room()
            && let Some(step) = socket.room_look()
        {
            let sample = Deadline::after(now, step).instant();
            times.wake = times.wake.into_iter().chain(sample).min();
        }
        table.serial += 1;
        let serial = table.serial;
        let parked = Parked {
            socket,
            interest,
            serial,
            times,
            look,
            roused: false,
            task,
        };
        if let Some(at) = parked.next() {
            table.timers.insert((at, key));
            if table.next.is_some_and(|next| at < next) {
                self.wake();
            }
        }
        let old = table.parked.insert(key, parked);
        drop(table);
        debug_assert!(old.is_none(), "parked twice");
        if let Some(error) = refused {
            straumr_diagnostics::report!(
                straumr_diagnostics::Event::ServerPollRegistrationFailed {
                    id: key,
                    kind: error.kind(),
                }
            );
        }
        serial
    }

    /// Before the task runs, which can park the socket again.
    fn unwatch(&self, key: u64, parked: &Parked) {
        if parked.watched() {
            self.sys.delete(&parked.socket, key, parked.interest);
        }
    }

    /// Claim the only task for this registration, if it is the one meant, while
    /// holding the table lock: another may have the key by now.
    /// Delete after unlocking, before returning it. Only that task can
    /// park the socket again, and it cannot run until the old registration is
    /// deleted. A concurrent notification cannot claim the removed entry.
    fn take_if(&self, key: u64, meant: impl FnOnce(&Parked) -> bool) -> Option<Parked> {
        let parked = {
            let mut table = self.table();
            if !table.parked.get(&key).is_some_and(meant) {
                return None;
            }
            table.claim(key)?
        };
        self.unwatch(key, &parked);
        Some(parked)
    }

    /// Run a connection now that waits for input. False if there is none: one
    /// whose peer has output to take first is not to be bothered.
    pub fn notify(&self, key: u64) -> bool {
        self.call(key, |parked| {
            matches!(parked.interest, Interest::Input | Interest::Duplex { .. })
        })
    }

    /// Run this very registration now, if it is still there.
    pub fn recall(&self, key: u64, serial: u64) {
        self.call(key, |parked| parked.serial == serial);
    }

    /// The caller may be a thread of the application's, which is to be left with
    /// no connection that it can neither run nor drop. So the thread for it comes
    /// first, and without one the watcher sees to it. This reads no clock.
    fn call(&self, key: u64, meant: impl FnOnce(&Parked) -> bool) -> bool {
        let serial = match self.table().parked.get(&key) {
            Some(parked) if meant(parked) => parked.serial,
            _ => return false,
        };
        // Whoever has the key after that has parked since, and looks for itself.
        let same = |parked: &Parked| parked.serial == serial;
        match self.threads.reserve() {
            Ok(thread) => {
                let Some(Parked { task, .. }) = self.take_if(key, same) else {
                    return false;
                };
                thread.run(Box::new(move || task(Reason::Notified)));
                true
            }
            Err(error) => {
                spawn_failed(&error);
                self.mark(key, same)
            }
        }
    }

    /// Have the watcher run a connection, soon. False if it is not there.
    fn mark(&self, key: u64, meant: impl FnOnce(&Parked) -> bool) -> bool {
        let mut table = self.table();
        let Some(parked) = table.parked.get_mut(&key) else {
            return false;
        };
        if !meant(parked) {
            return false;
        }
        if !std::mem::replace(&mut parked.roused, true) {
            table.roused.push(key);
            self.stir(&table);
        }
        true
    }

    /// Have the watcher run a connection whose application waits, soon. This is
    /// what a waker does, so it may be anywhere, under anybody's lock: it reads
    /// no clock, and neither runs nor drops anything of the application's.
    pub fn rouse(&self, key: u64) {
        self.mark(key, |parked| parked.interest.hears_calls());
    }

    /// Have the watcher run whatever is registered under this key, soon. The
    /// caller never holds the task: dropping one can run the application's
    /// code, which may wait for the very thread that asks.
    pub fn hurry(&self, key: u64) {
        self.mark(key, |_| true);
    }

    /// Wake the watcher for a change to the table, unless it is about to look.
    fn stir(&self, table: &Table) {
        if table.next.is_some() {
            self.wake();
        }
    }

    #[cfg(test)]
    pub fn parked(&self) -> usize {
        self.table().parked.len()
    }

    /// Drop what waits for room under this key.
    pub fn forget(&self, key: u64) {
        let room = |parked: &Parked| matches!(parked.interest, Interest::Room | Interest::Later);
        drop(self.take_if(key, room));
    }

    /// The server is stopping: everyone hears of it, from the watcher. Whoever
    /// stops the server may be unwinding, or be its clock, so this reads none,
    /// and neither runs nor drops anything of the application's.
    pub fn stopping(&self) {
        let mut table = self.table();
        table.stopping = true;
        self.stir(&table);
    }

    /// Have the watcher leave. Whoever is parked then has its last run.
    fn finish(&self) {
        let mut table = self.table();
        table.done = true;
        self.wake();
    }

    /// Give a connection a thread of the server's. Only the watcher does it so.
    fn dispatch(&self, parked: Parked, reason: Reason, now: Instant) {
        let Parked { times, task, .. } = parked;
        self.attempt(times, Box::new(move || task(reason)), now);
    }
    /// The same for a job, with what is ahead of its times at `now`: once an
    /// attempt after it has failed, a time is spent, and only the usual retry is
    /// left.
    fn attempt(&self, times: Times, job: Job, now: Instant) {
        let left = self.submit(times.after(now), job);
        debug_assert!(left.is_none(), "the watcher itself closes the table");
    }

    /// Hand a job to the threads, or keep it for a retry when no thread
    /// could be started. It comes back if the poller has ended as well. This
    /// reads no clock: one that panics would take the job along.
    #[must_use]
    pub fn submit(&self, times: Times, job: Job) -> Option<Job> {
        let Err((job, error)) = self.threads.submit(job) else {
            return None;
        };
        spawn_failed(&error);
        let mut table = self.table();
        if table.closed {
            return Some(job);
        }
        table.refused.push((times, job));
        self.stir(&table);
        None
    }

    /// How long the watcher may wait now, a retry at most if it has `failed`
    /// to. None once the poller has finished. A change to the table before this
    /// counts here, and one after it rings.
    fn plan(&self, failed: bool) -> Option<Duration> {
        self.rung.clear();
        if self.table().done {
            return None;
        }
        let now = (self.clock)();
        let next = {
            let mut table = self.table();
            if table.done {
                return None;
            }
            for (times, job) in std::mem::take(&mut table.refused) {
                // A time that has passed since is worth a try at once.
                let retry = Deadline::after(now, self.retry).instant();
                let at = times.next().into_iter().chain(retry).min();
                table.serial += 1;
                let serial = table.serial;
                table
                    .backlog
                    .insert((at.unwrap_or(now), serial), (times, job));
            }
            let retry = if failed { self.retry } else { MAX_WAIT };
            let next = table.due(now, retry);
            table.next = Some(next);
            next
        };
        // Whoever parks next compares its deadline with this, so the wait must
        // really end then, also when nobody waits yet. The lock may have taken
        // its time.
        Some(next.saturating_duration_since((self.clock)()))
    }

    /// The poller's thread. The clock may panic, which is a fault of the
    /// application's. It costs the others a pause, and nobody the watcher.
    fn run(&self, closed: mpsc::Sender<()>) {
        let mut keys = Vec::new();
        while !self.table().done {
            super::sync::contained(|| self.watch(&mut keys));
            self.pause();
        }
        self.close(closed);
    }

    /// Not to panic again and again. Only the end cuts it short, for a clock may
    /// have rung as well.
    fn pause(&self) {
        const PAUSE: Duration = Duration::from_millis(100);
        let end = Deadline::after(Instant::now(), self.retry.min(PAUSE));
        loop {
            self.rung.clear();
            let left = end.left(Instant::now());
            if left.is_zero() || self.table().done {
                return;
            }
            self.rung.wait(left);
        }
    }

    /// Give everybody that is left the last run. If there is no thread for one,
    /// this is the thread, which nobody waits for once it has `closed`.
    fn close(&self, closed: mpsc::Sender<()>) {
        let (parked, backlog, refused) = {
            let mut table = self.table();
            table.closed = true;
            table.timers.clear();
            table.roused.clear();
            (
                std::mem::take(&mut table.parked),
                std::mem::take(&mut table.backlog),
                std::mem::take(&mut table.refused),
            )
        };
        drop(closed);
        let mut jobs: Vec<Job> = Vec::new();
        for (key, entry) in parked {
            self.unwatch(key, &entry);
            jobs.push(Box::new(move || (entry.task)(Reason::Finished)));
        }
        let waiting = backlog.into_values().chain(refused);
        jobs.extend(waiting.map(|(_, job)| job));
        // Whoever gets a thread does not wait for one that has none.
        let left: Vec<Job> = jobs
            .into_iter()
            .filter_map(|job| {
                let (job, error) = self.threads.submit(job).err()?;
                spawn_failed(&error);
                Some(job)
            })
            .collect();
        for job in left {
            // What panics takes nobody else along: its connection reports it.
            super::sync::contained(job);
        }
    }

    /// Until the poller is done. The `keys` of a round that panics are kept: the
    /// system names each only once.
    fn watch(&self, keys: &mut Vec<u64>) {
        while let Some(timeout) = self.plan(false) {
            let timeout = if keys.is_empty() {
                timeout
            } else {
                Duration::ZERO
            };
            if let Err(error) = self.sys.wait(keys, Some(timeout)) {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWaitFailed {
                    kind: error.kind(),
                });
                // Nothing a retry would not see again; do not spin. Deadlines
                // need no readiness, so they are kept meanwhile.
                let Some(timeout) = self.plan(true) else {
                    return;
                };
                self.rung.wait(timeout);
            }
            // Asked before anybody is claimed. What falls due from here on is
            // found in the next round.
            let now = (self.clock)();
            for key in keys.drain(..) {
                self.ready(key, now);
            }
            self.run_due(now);
        }
    }

    /// A notification may have claimed the registration since the system
    /// returned this key. A new socket watch tolerates spurious readiness,
    /// but an old event must never bypass a retry delay or an application wait.
    fn ready(&self, key: u64, now: Instant) {
        if let Some(parked) = self.take_if(key, Parked::watched) {
            self.dispatch(parked, Reason::Ready, now);
        }
    }

    /// Run what is due at `now`, and try again what found no thread.
    fn run_due(&self, now: Instant) {
        let (expired, backlog) = {
            let mut table = self.table();
            table.next = None;
            let mut expired = Vec::new();
            // Forgotten here, and not once they have run: another stop may come
            // meanwhile, and whoever parks again has heard of this one.
            if std::mem::take(&mut table.stopping) {
                table.timers.clear();
                let everybody = std::mem::take(&mut table.parked);
                expired.extend(everybody.into_iter().map(|e| (e, Reason::Stopping)));
            }
            while let Some((at, key)) = table.timers.first().copied() {
                if at > now {
                    break;
                }
                let parked = table.claim(key).expect("timers name the parked only");
                let over = parked.times.next().is_some_and(|at| at <= now);
                let reason = if over { Reason::Expired } else { Reason::Ready };
                expired.push(((key, parked), reason));
            }
            for key in std::mem::take(&mut table.roused) {
                if table.parked.get(&key).is_some_and(|parked| parked.roused) {
                    let parked = table.claim(key).expect("just seen");
                    expired.push(((key, parked), Reason::Notified));
                }
            }
            let mut backlog = Vec::new();
            while let Some(entry) = table.backlog.first_entry() {
                if entry.key().0 > now {
                    break;
                }
                backlog.push(entry.remove());
            }
            (expired, backlog)
        };
        // Without the lock, which whoever ends the server waits for.
        for ((key, parked), reason) in expired {
            self.unwatch(key, &parked);
            self.dispatch(parked, reason, now);
        }
        for (times, job) in backlog {
            self.attempt(times, job, now);
        }
    }
}

fn spawn_failed(error: &io::Error) {
    straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWorkerSpawnFailed {
        kind: error.kind(),
    });
}

/// Ends the poller when it is dropped, also by a panic. It waits until everybody
/// parked is in the hands of the poller's thread, and not for what becomes of
/// them: their last run may drop what is the application's, which may wait for
/// this very thread.
pub(crate) struct Watcher {
    poller: Arc<Poller>,
    closing: mpsc::Receiver<()>,
}
impl Drop for Watcher {
    fn drop(&mut self) {
        self.poller.finish();
        let _closed = self.closing.recv();
    }
}

/// The key of the bell, which wakes the poller's thread, as epoll has it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const BELL: u64 = u64::MAX;

/// A local datagram queue wakes the poller without depending on a loopback
/// interface on Unix. Winsock uses a private TCP socket pair.
#[cfg(unix)]
struct Bell(
    std::os::unix::net::UnixDatagram,
    std::os::unix::net::UnixDatagram,
);
#[cfg(windows)]
struct Bell(std::net::TcpStream, std::net::TcpStream);
#[cfg(not(any(unix, windows)))]
struct Bell(std::net::UdpSocket);
impl Bell {
    #[cfg(unix)]
    fn new() -> io::Result<Self> {
        let (read, write) = std::os::unix::net::UnixDatagram::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        Ok(Self(read, write))
    }

    #[cfg(windows)]
    fn new() -> io::Result<Self> {
        let (read, write) = crate::blocking::endpoint::wake_pair()?;
        Ok(Self(read, write))
    }

    #[cfg(not(any(unix, windows)))]
    fn new() -> io::Result<Self> {
        use std::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").or_else(|_| UdpSocket::bind("[::1]:0"))?;
        socket.connect(socket.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }

    fn ring(&self) {
        use crate::blocking::endpoint::send_wakeup;
        #[cfg(unix)]
        send_wakeup(|| self.1.send(&[0]));
        #[cfg(windows)]
        {
            use std::io::Write as _;
            send_wakeup(|| (&self.1).write(&[0]));
        }
        #[cfg(not(any(unix, windows)))]
        send_wakeup(|| self.0.send(&[0]));
    }
    fn drain(&self) {
        let mut buf = [0; 64];
        for _ in 0..64 {
            #[cfg(not(windows))]
            let event = self.0.recv(&mut buf);
            #[cfg(windows)]
            let event = std::io::Read::read(&mut &self.0, &mut buf);
            if !matches!(event, Ok(n) if n > 0) {
                break;
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use super::{BELL, Bell, Duration, Endpoint, Interest, io};
    use crate::blocking::endpoint::timespec;
    use rustix::{
        buffer::spare_capacity,
        event::epoll::{self, CreateFlags, EventData, EventFlags},
        fd::OwnedFd,
    };

    pub(super) struct Sys {
        epoll: OwnedFd,
        bell: Bell,
    }
    impl Sys {
        pub fn new() -> io::Result<Self> {
            let epoll = epoll::create(CreateFlags::CLOEXEC)?;
            let bell = Bell::new()?;
            epoll::add(&epoll, &bell.0, EventData::new_u64(BELL), EventFlags::IN)?;
            Ok(Self { epoll, bell })
        }
        /// Watch until the next event, which removes the watch but for
        /// [`delete`](Self::delete).
        pub fn add(&self, socket: &Endpoint, key: u64, interest: Interest) -> io::Result<()> {
            let mut flags = EventFlags::ONESHOT;
            if interest.input() {
                flags |= EventFlags::IN | EventFlags::RDHUP;
            }
            if interest.room() {
                flags |= EventFlags::OUT;
            }
            Ok(epoll::add(
                &self.epoll,
                socket.fd(),
                EventData::new_u64(key),
                flags,
            )?)
        }
        pub fn delete(&self, socket: &Endpoint, _key: u64, _: Interest) {
            let _delete_result = epoll::delete(&self.epoll, socket.fd());
        }
        pub fn ring(&self) {
            self.bell.ring();
        }
        pub fn wait(&self, keys: &mut Vec<u64>, timeout: Option<Duration>) -> io::Result<()> {
            let mut events = Vec::with_capacity(1024);
            let timeout = timeout.map(timespec);
            match epoll::wait(&self.epoll, spare_capacity(&mut events), timeout.as_ref()) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            for event in &events {
                let data = event.data;
                match data.u64() {
                    BELL => self.bell.drain(),
                    key => keys.push(key),
                }
            }
            Ok(())
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
mod sys {
    use super::{Bell, Duration, Endpoint, Interest, io};
    use rustix::{
        buffer::spare_capacity,
        event::kqueue::{self, Event, EventFilter, EventFlags},
        fd::{AsRawFd, OwnedFd},
    };

    /// The bell's key as the queue has it: as wide as a pointer.
    const RUNG: usize = usize::MAX;

    /// The key of a connection, if it fits and is not the bell's.
    fn narrow(key: u64) -> io::Result<usize> {
        usize::try_from(key)
            .ok()
            .filter(|key| *key != RUNG)
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
    }

    pub(super) struct Sys {
        kqueue: OwnedFd,
        bell: Bell,
    }
    impl Sys {
        pub fn new() -> io::Result<Self> {
            let sys = Self {
                kqueue: kqueue::kqueue()?,
                bell: Bell::new()?,
            };
            let bell = sys.bell.0.as_raw_fd();
            sys.change(EventFilter::Read(bell), EventFlags::ADD, RUNG)?;
            Ok(sys)
        }
        fn change(&self, filter: EventFilter, flags: EventFlags, key: usize) -> io::Result<()> {
            let udata = std::ptr::without_provenance_mut(key);
            let change = [Event::new(filter, flags, udata)];
            // No room for events. With any, this would go on to take some, or
            // wait for one, and an event of a oneshot registration comes only
            // once. The error of the change is returned here as well then,
            // rather than as an event.
            let mut none: [Event; 0] = [];
            // SAFETY: rustix asks for every descriptor to stay valid for as
            // long as the queue. A socket here does not, and need not: the
            // descriptor is borrowed from an open one for this call, and the
            // kernel ends a registration when the socket is closed. An event
            // that is on its way by then is used for its key alone, and never
            // for a descriptor or a pointer.
            #[allow(unsafe_code)]
            unsafe {
                kqueue::kevent(&self.kqueue, &change, &mut none, None)?;
            }
            Ok(())
        }
        /// One for each direction, which fire apart.
        fn filters(socket: &Endpoint, interest: Interest) -> impl Iterator<Item = EventFilter> {
            let fd = socket.fd().as_raw_fd();
            let input = interest.input().then_some(EventFilter::Read(fd));
            let room = interest.room().then_some(EventFilter::Write(fd));
            input.into_iter().chain(room)
        }
        pub fn add(&self, socket: &Endpoint, key: u64, interest: Interest) -> io::Result<()> {
            let flags = EventFlags::ADD | EventFlags::ONESHOT;
            let narrowed = narrow(key)?;
            for filter in Self::filters(socket, interest) {
                if let Err(error) = self.change(filter, flags, narrowed) {
                    // Nothing is watched then, and nobody deletes it.
                    self.delete(socket, key, interest);
                    return Err(error);
                }
            }
            Ok(())
        }
        pub fn delete(&self, socket: &Endpoint, _key: u64, interest: Interest) {
            // Found by its descriptor and filter, and gone already if it fired.
            for filter in Self::filters(socket, interest) {
                let _delete_result = self.change(filter, EventFlags::DELETE, 0);
            }
        }
        pub fn ring(&self) {
            self.bell.ring();
        }
        pub fn wait(&self, keys: &mut Vec<u64>, timeout: Option<Duration>) -> io::Result<()> {
            let mut events = Vec::with_capacity(1024);
            let timeout = timeout.map(|t| t.min(crate::time::MAX_WAIT));
            // SAFETY: as in `change`.
            #[allow(unsafe_code)]
            let result =
                unsafe { kqueue::kevent(&self.kqueue, &[], spare_capacity(&mut events), timeout) };
            match result {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            for event in &events {
                match event.udata().addr() {
                    RUNG => self.bell.drain(),
                    key => keys.push(key as u64),
                }
            }
            Ok(())
        }
    }
}

/// `poll` over a set rebuilt for every wait. It scales with the number of
/// parked connections, which epoll and kqueue do not.
/// The `sys` module and the alias below must select exactly one backend on
/// every target. An overlap or a gap fails when compiling that target.
#[cfg(any(
    test,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))
))]
mod fallback {
    use super::{Bell, Duration, Endpoint, HashMap, Interest, Mutex, PoisonError, io};
    use rustix::event::{PollFd, PollFlags, poll};
    use std::collections::HashSet;
    use straumr_time::sockets::{PACE, READABLE, no_room_yet, timespec};

    type Watched = (Endpoint, Interest);

    #[derive(Default)]
    struct Set {
        sockets: HashMap<u64, Watched>,
        /// A wait has the sockets as they were when it began, and keeps them
        /// open.
        waiting: bool,
    }
    pub(super) struct Sys {
        set: Mutex<Set>,
        bell: Bell,
    }
    impl Sys {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                set: Mutex::default(),
                bell: Bell::new()?,
            })
        }
        fn set(&self) -> std::sync::MutexGuard<'_, Set> {
            self.set.lock().unwrap_or_else(PoisonError::into_inner)
        }
        #[cfg(test)]
        pub fn is_waiting(&self) -> bool {
            self.set().waiting
        }
        pub fn add(&self, socket: &Endpoint, key: u64, interest: Interest) -> io::Result<()> {
            self.set().sockets.insert(key, (socket.clone(), interest));
            // The wait in progress does not watch it yet.
            self.bell.ring();
            Ok(())
        }
        pub fn delete(&self, _socket: &Endpoint, key: u64, _: Interest) {
            let mut set = self.set();
            let removed = set.sockets.remove(&key).is_some();
            // Whoever takes the connection may close it, and the peer is to
            // hear of that now and not when something else ends the wait.
            if removed && set.waiting {
                self.bell.ring();
            }
        }
        pub fn ring(&self) {
            self.bell.ring();
        }
        pub fn wait(&self, keys: &mut Vec<u64>, timeout: Option<Duration>) -> io::Result<()> {
            let set: Vec<(u64, Watched)> = {
                let mut set = self.set();
                set.waiting = true;
                set.sockets.iter().map(|(k, s)| (*k, s.clone())).collect()
            };
            let result = self.wait_for(&set, keys, timeout);
            drop(set);
            self.set().waiting = false;
            result
        }
        fn wait_for(
            &self,
            set: &[(u64, Watched)],
            keys: &mut Vec<u64>,
            timeout: Option<Duration>,
        ) -> io::Result<()> {
            // Those that cannot be waited for. They are left out of one more
            // poll, a short one that ends when this one would have at most.
            let mut held = HashSet::new();
            let start = std::time::Instant::now();
            let (before, mut timeout) = (keys.len(), timeout);
            loop {
                let watched = || set.iter().filter(|(key, _)| !held.contains(key));
                let mut fds = Vec::with_capacity(set.len() + 1);
                fds.push(PollFd::new(&self.bell.0, PollFlags::IN));
                for (_, (socket, interest)) in watched() {
                    let mut flags = PollFlags::empty();
                    if interest.input() {
                        flags |= READABLE;
                    }
                    if interest.room() {
                        flags |= PollFlags::OUT;
                    }
                    fds.push(socket.poll_fd(flags));
                }
                let limit = timeout.map(timespec);
                match poll(&mut fds, limit.as_ref()) {
                    Ok(_) | Err(rustix::io::Errno::INTR) => {}
                    Err(e) => return Err(e.into()),
                }
                let rung = !fds[0].revents().is_empty();
                if rung {
                    self.bell.drain();
                }
                let mut waiting = Vec::new();
                for (fd, (key, (_, interest))) in fds[1..].iter().zip(watched()) {
                    let events = fd.revents();
                    if !interest.input() && no_room_yet(events) {
                        waiting.push(*key);
                    } else if !events.is_empty() {
                        keys.push(*key);
                    }
                }
                if waiting.is_empty() || !held.is_empty() || rung || keys.len() > before {
                    return Ok(());
                }
                drop(fds);
                held.extend(waiting);
                let left = timeout.map(|timeout| timeout.saturating_sub(start.elapsed()));
                timeout = Some(left.map_or(PACE, |left| left.min(PACE)));
            }
        }
    }
}
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
use fallback as sys;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::endpoint::fill;
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        thread,
    };
    use straumr_test_support::Peer;

    /// A poller that goes wrong fails the test, and does not hold it up.
    const LIMIT: Duration = Duration::from_secs(5);

    fn tcp(socket: &Endpoint) -> &TcpStream {
        match socket {
            Endpoint::Tcp(socket, _) => socket,
            #[cfg(unix)]
            Endpoint::Unix(_) => unreachable!("there are only TCP sockets here"),
        }
    }
    fn until(end: Instant) -> Times {
        Times {
            wake: None,
            end: Some(end),
        }
    }
    fn pair() -> (Peer, Endpoint) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Peer::connect(listener.local_addr().unwrap(), LIMIT);
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        (
            client,
            Endpoint::Tcp(Arc::new(server), crate::blocking::endpoint::Security::Plain),
        )
    }

    macro_rules! backend {
        ($name:ident, $sys:ty) => {
            #[test]
            fn $name() {
                let sys = <$sys>::new().unwrap();
                let (mut client, socket) = pair();
                let (_quiet, other) = pair();
                sys.add(&socket, 7, Interest::Input).unwrap();
                sys.add(&other, 8, Interest::Input).unwrap();
                let mut keys = Vec::new();
                // Rings and quiet sockets are not reported.
                sys.ring();
                sys.wait(&mut keys, Some(Duration::from_millis(20)))
                    .unwrap();
                sys.wait(&mut keys, Some(Duration::from_millis(20)))
                    .unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                client.write_all(b"x").unwrap();
                let end = Instant::now() + Duration::from_secs(5);
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Some(Duration::from_secs(1))).unwrap();
                }
                assert_eq!(keys, [7]);
                // Deleted, it stays quiet though its input is unread.
                sys.delete(&socket, 7, Interest::Input);
                keys.clear();
                sys.wait(&mut keys, Some(Duration::from_millis(20)))
                    .unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                // Added again, it is reported again.
                sys.add(&socket, 9, Interest::Input).unwrap();
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Some(Duration::from_secs(1))).unwrap();
                }
                assert_eq!(keys, [9]);
                sys.delete(&socket, 9, Interest::Input);
                keys.clear();
                // A full socket is not reported for its unread input, nor for
                // the end of it.
                client.shutdown(std::net::Shutdown::Write).unwrap();
                fill(tcp(&socket));
                let end = Instant::now() + LIMIT;
                sys.add(&socket, 10, Interest::Room).unwrap();
                sys.ring();
                for _ in 0..2 {
                    sys.wait(&mut keys, Some(Duration::from_millis(20)))
                        .unwrap();
                }
                assert!(keys.is_empty(), "{keys:?}");
                let reading = thread::spawn(move || {
                    std::io::copy(&mut client, &mut std::io::sink()).unwrap();
                });
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Some(Duration::from_secs(1))).unwrap();
                }
                assert_eq!(keys, [10]);
                sys.delete(&socket, 10, Interest::Room);
                // Whichever comes first of the two, and nothing once deleted.
                for (input, room) in [(true, true), (false, true), (true, false)] {
                    let both = Interest::Duplex { input, room };
                    keys.clear();
                    sys.add(&socket, 11, both).unwrap();
                    while keys.is_empty() && Instant::now() < end {
                        sys.wait(&mut keys, Some(Duration::from_secs(1))).unwrap();
                    }
                    assert!(keys.contains(&11) && keys.iter().all(|key| *key == 11));
                    sys.delete(&socket, 11, both);
                }
                keys.clear();
                sys.wait(&mut keys, Some(Duration::from_millis(20)))
                    .unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                socket.shutdown(std::net::Shutdown::Write).unwrap();
                reading.join().unwrap();
            }
        };
    }
    /// Registering takes no event from whoever waits, which would never see
    /// it again: it comes once.
    #[test]
    fn a_change_takes_no_event_along() {
        let sys = sys::Sys::new().unwrap();
        let (mut client, ready) = pair();
        let (_quiet, other) = pair();
        sys.add(&ready, 7, Interest::Input).unwrap();
        client.write_all(b"x").unwrap();
        // Peeking leaves it there.
        let socket = tcp(&ready);
        let end = Instant::now() + Duration::from_secs(5);
        while socket.peek(&mut [0]).is_err() {
            assert!(Instant::now() < end, "it never arrives");
            thread::yield_now();
        }
        for _ in 0..3 {
            sys.add(&other, 8, Interest::Input).unwrap();
            sys.delete(&other, 8, Interest::Input);
        }
        let mut keys = Vec::new();
        while keys.is_empty() && Instant::now() < end {
            sys.wait(&mut keys, Some(Duration::from_secs(1))).unwrap();
        }
        assert_eq!(keys, [7]);
    }

    /// Also one whose own time has long passed, and one nobody watches.
    #[test]
    fn whoever_is_hurried_runs_on_a_thread_of_the_server() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        for interest in [Interest::Input, Interest::Room, Interest::Later] {
            let (_peer, socket) = pair();
            if interest == Interest::Room {
                fill(tcp(&socket));
            }
            let tx = tx.clone();
            let task = Box::new(move |_| tx.send(thread::current().id()).unwrap());
            let end = until(Instant::now() + Duration::from_secs(60));
            poller.park(1, socket, interest, end, task);
            poller.hurry(1);
            let ran = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_ne!(ran, thread::current().id());
            assert!(poller.table().timers.is_empty());
        }
        poller.hurry(1);
        assert!(poller.table().roused.is_empty());
        drop(watcher);

        // Without the watcher, to see what is left in the table.
        let poller = Arc::new(Poller {
            clock: Instant::now,
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let (_peer, socket) = pair();
        let past = Instant::now();
        poller.park(1, socket, Interest::Later, until(past), Box::new(drop));
        poller.hurry(1);
        assert_eq!(poller.table().roused, [1]);
        poller.forget(1);
        assert!(poller.table().timers.is_empty());
        poller.finish();
    }

    /// Only a wait for room in a Unix socket is cut into steps. An earlier wake stays, the
    /// end is not touched, and nothing is left once the connection is claimed.
    #[cfg(unix)]
    #[test]
    fn a_wait_for_room_in_a_unix_socket_is_looked_at_again() {
        // It stands still.
        fn clock() -> Instant {
            static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
            *START.get_or_init(Instant::now)
        }
        let poller = Arc::new(Poller {
            clock,
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let (near, _far) = std::os::unix::net::UnixStream::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        let unix = Endpoint::Unix(Arc::new(near));
        let (_peer, tcp) = pair();
        let both = |room| Interest::Duplex { input: true, room };
        let start = clock();
        let sample = start + crate::blocking::endpoint::SAMPLE;
        let end = Some(start + LIMIT);
        for (socket, interest, steps) in [
            (&unix, Interest::Room, true),
            (&unix, both(true), true),
            (&unix, both(false), false),
            (&unix, Interest::Input, false),
            // It is looked at in any case.
            (&unix, Interest::Later, false),
            (&tcp, Interest::Room, false),
        ] {
            for wake in [None, Some(start), Some(start + LIMIT)] {
                let times = Times { wake, end };
                poller.park(1, socket.clone(), interest, times, Box::new(drop));
                let parked = poller.take_if(1, |_| true).unwrap();
                assert_eq!(parked.times.end, end);
                let expected = if steps && wake != Some(start) {
                    Some(sample)
                } else {
                    wake
                };
                assert_eq!(parked.times.wake, expected, "{interest:?}");
                assert!(poller.table().timers.is_empty());
            }
        }
        poller.finish();
    }

    backend!(native_backend, sys::Sys);
    backend!(poll_backend, fallback::Sys);

    #[test]
    fn stale_readiness_cannot_end_a_retry_pause_or_an_application_wait() {
        let poller = Arc::new(Poller {
            clock: Instant::now,
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let (mut peer, socket) = pair();
        peer.write_all(b"x").unwrap();
        for interest in [
            Interest::Later,
            Interest::Called,
            Interest::Duplex {
                input: false,
                room: false,
            },
        ] {
            poller.park(
                1,
                socket.clone(),
                Interest::Input,
                Times::default(),
                Box::new(drop),
            );
            let mut keys = Vec::new();
            let start = Instant::now();
            while keys.is_empty() {
                assert!(start.elapsed() < LIMIT);
                poller.sys.wait(&mut keys, Some(LIMIT)).unwrap();
            }
            // Another thread claims the task and parks again before the
            // watcher gets to this entry in its batch.
            assert!(poller.notify(1));
            let serial = poller.park(
                1,
                socket.clone(),
                interest,
                Times::default(),
                Box::new(drop),
            );
            poller.ready(keys[0], Instant::now());
            assert_eq!(poller.parked(), 1, "{interest:?}");
            poller.recall(1, serial);
        }
        poller.finish();
    }

    #[test]
    fn readiness_and_notification_claim_a_parked_task_once() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (mut client, socket) = pair();
        let (sent, received) = mpsc::channel();
        poller.park(
            1,
            socket.clone(),
            Interest::Input,
            Times::default(),
            Box::new(move |reason| sent.send(reason).unwrap()),
        );
        let ready = std::sync::Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                ready.wait();
                poller.notify(1);
            });
            ready.wait();
            client.write_all(b"x").unwrap();
        });
        let reason = received.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(reason, Reason::Ready | Reason::Notified));
        assert!(!poller.notify(1));
        let (sent, received) = mpsc::channel();
        poller.park(
            2,
            socket,
            Interest::Input,
            Times::default(),
            Box::new(move |reason| sent.send(reason).unwrap()),
        );
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            Reason::Ready
        );
        drop(watcher);
    }

    #[test]
    fn parks_expires_notifies_and_stops() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let task = |tx: mpsc::Sender<(u64, Reason)>, key| -> Task {
            Box::new(move |why| tx.send((key, why)).unwrap())
        };
        let (mut client, socket) = pair();
        let (_c2, quiet) = pair();
        let (_c3, late) = pair();
        let soon = Instant::now() + Duration::from_millis(30);
        poller.park(
            1,
            socket,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 1),
        );
        poller.park(
            2,
            quiet.clone(),
            Interest::Input,
            until(soon),
            task(tx.clone(), 2),
        );
        poller.park(
            3,
            late,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 3),
        );
        client.write_all(b"x").unwrap();
        let mut got = [
            rx.recv_timeout(LIMIT).unwrap(),
            rx.recv_timeout(LIMIT).unwrap(),
        ];
        got.sort_by_key(|g| g.0);
        assert_eq!(got, [(1, Reason::Ready), (2, Reason::Expired)]);
        assert!(Instant::now() >= soon);
        assert!(poller.notify(3));
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (3, Reason::Notified));
        assert!(!poller.notify(3));
        poller.park(
            4,
            quiet,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 4),
        );
        poller.stopping();
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (4, Reason::Stopping));
        // The end is the last anybody hears, whoever comes after it at once.
        let (_c5, left) = pair();
        poller.park(
            5,
            left,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 5),
        );
        drop(watcher);
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (5, Reason::Finished));
        let (_c6, late) = pair();
        poller.park(6, late, Interest::Input, Times::default(), task(tx, 6));
        assert_eq!(rx.try_recv(), Ok((6, Reason::Finished)));
    }

    /// Only one that waits for that, once for each registration, and never on
    /// the thread that calls.
    #[test]
    fn whoever_is_roused_runs_on_a_thread_of_the_server() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        // A peer that has gone would be a reason to run as well.
        let (_peer, socket) = pair();
        let park = |interest| {
            let tx = tx.clone();
            let task = Box::new(move |why| tx.send((why, thread::current().id())).unwrap());
            poller.park(1, socket.clone(), interest, Times::default(), task);
        };
        poller.rouse(1);
        for _ in 0..3 {
            park(Interest::Called);
            assert!(!poller.notify(1));
            poller.forget(1);
            for _ in 0..100 {
                poller.rouse(1);
            }
            let (why, ran) = rx.recv_timeout(LIMIT).unwrap();
            assert_eq!(why, Reason::Notified);
            assert_ne!(ran, thread::current().id());
        }
        // One with a socket to wait for as well hears both, whatever that says.
        for (input, room) in [(false, false), (true, false)] {
            for ring in [true, false] {
                park(Interest::Duplex { input, room });
                if ring {
                    assert!(poller.notify(1));
                } else {
                    poller.rouse(1);
                }
                assert!(rx.recv_timeout(LIMIT).is_ok());
            }
        }
        park(Interest::Later);
        poller.rouse(1);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(watcher);

        // Without the watcher, to see what is left in the table.
        let poller = Arc::new(Poller {
            clock: Instant::now,
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let (_peer, socket) = pair();
        poller.park(
            1,
            socket,
            Interest::Called,
            Times::default(),
            Box::new(drop),
        );
        assert!(poller.table().timers.is_empty());
        for _ in 0..100 {
            poller.rouse(1);
        }
        assert_eq!(poller.table().roused, [1]);
        let now = Instant::now();
        assert_eq!(poller.table().due(now, poller.retry), now);
        poller.finish();
    }

    /// A ring is for a connection that waits for input. The rest is for the
    /// registration that is meant, or for one that waits for room.
    #[test]
    fn a_registration_is_claimed_only_by_whoever_means_it() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        let park = |interest| {
            // Later is not looked at for a minute, whatever room there is.
            let (_peer, socket) = pair();
            let tx = tx.clone();
            let task = Box::new(move |why| tx.send(why).unwrap());
            poller.park(1, socket, interest, Times::default(), task)
        };
        let old = park(Interest::Later);
        assert!(!poller.notify(1));
        poller.recall(1, old + 1);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        poller.recall(1, old);
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), Reason::Notified);
        let new = park(Interest::Later);
        poller.recall(1, old);
        assert!(poller.table().parked[&1].serial == new);
        poller.forget(1);
        assert!(poller.table().parked.is_empty());
        let (_peer, socket) = pair();
        poller.park(1, socket, Interest::Input, Times::default(), Box::new(drop));
        poller.forget(1);
        assert!(poller.notify(1));
        drop(watcher);
        assert!(rx.try_recv().is_err());
    }

    /// The clock is the application's, and stops the server wherever it is
    /// asked. That needs the table.
    #[test]
    fn the_poller_never_calls_the_clock_under_its_table_lock() {
        use std::{cell::Cell, sync::OnceLock};
        static POLLER: OnceLock<Arc<Poller>> = OnceLock::new();
        thread_local! {
            static INSIDE: Cell<bool> = const { Cell::new(false) };
        }
        fn clock() -> Instant {
            // To run what is parked, the poller asks again.
            if let Some(poller) = POLLER.get()
                && !INSIDE.replace(true)
            {
                poller.stopping();
                INSIDE.set(false);
            }
            Instant::now()
        }
        let poller = Arc::new(Poller {
            clock,
            threads: Threads::default(),
            retry: Duration::from_millis(1),
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        assert!(POLLER.set(Arc::clone(&poller)).is_ok());
        let (done, waits) = mpsc::channel();
        thread::spawn(move || {
            let (closed, closing) = mpsc::channel();
            let watching = Arc::clone(&poller);
            thread::spawn(move || watching.run(closed));
            let watcher = Watcher {
                poller: Arc::clone(&poller),
                closing,
            };
            let (tx, rx) = mpsc::channel();
            for interest in [Interest::Input, Interest::Later] {
                let (_peer, socket) = pair();
                let tx = tx.clone();
                let task = Box::new(move |_| tx.send(()).unwrap());
                poller.park(1, socket, interest, until(Instant::now()), task);
                poller.hurry(1);
                rx.recv_timeout(LIMIT).unwrap();
            }
            // Whether or not the watcher has come to any of it.
            for failed in [false, true] {
                assert!(poller.plan(failed).is_some());
            }
            poller.run_due(clock());
            drop(watcher);
            assert!(poller.plan(true).is_none());
            done.send(()).unwrap();
        });
        waits.recv_timeout(LIMIT * 2).expect("it waits for itself");
    }

    /// The system names a socket once, and that is not lost with the panic.
    #[test]
    fn a_clock_that_panics_costs_a_pause_and_nobody_the_poller() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        static PANICS: AtomicU32 = AtomicU32::new(0);
        fn clock() -> Instant {
            let watches = thread::current().name() == Some("straumr-poll");
            let panics = || PANICS.try_update(SeqCst, SeqCst, |n| n.checked_sub(1));
            assert!(!watches || panics().is_err(), "test clock panic");
            Instant::now()
        }
        let (poller, watcher) =
            Poller::start(clock, Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let (mut client, socket) = pair();
        for panics in 1..=3 {
            let sent = tx.clone();
            let task = Box::new(move |why| sent.send(why).unwrap());
            poller.park(1, socket.clone(), Interest::Input, Times::default(), task);
            // The watcher waits by now, or is about to.
            thread::sleep(Duration::from_millis(20));
            PANICS.store(panics, SeqCst);
            client.write_all(b"x").unwrap();
            assert_eq!(rx.recv_timeout(LIMIT), Ok(Reason::Ready));
            std::io::Read::read_exact(&mut tcp(&socket), &mut [0]).unwrap();
            PANICS.store(0, SeqCst);
        }
        drop(watcher);
    }

    /// Without a thread for any of them, and while one takes its time.
    #[test]
    fn the_end_leaves_nobody_behind_and_waits_for_nobody() {
        for unwinds in [false, true] {
            let threads = Threads::default();
            threads.set_barren(true);
            let retry = Duration::from_secs(60);
            let (poller, watcher) = Poller::start(Instant::now, threads, retry).unwrap();
            let (tx, rx) = mpsc::channel();
            let (go, held) = mpsc::channel::<()>();
            // One that was called, and has a panic coming, and one still parked.
            let (_peer, socket) = pair();
            let sent = tx.clone();
            let task = Box::new(move |why| {
                held.recv_timeout(LIMIT).unwrap();
                sent.send(why).unwrap();
                panic!("test panic of a connection");
            });
            poller.park(1, socket, Interest::Input, Times::default(), task);
            assert!(poller.notify(1));
            let (_other, socket) = pair();
            let task = Box::new(move |why| {
                assert!(!thread::panicking());
                tx.send(why).unwrap();
            });
            poller.park(2, socket, Interest::Input, Times::default(), task);
            let left = Arc::downgrade(&poller);
            let ends = move || {
                let _watcher = watcher;
                assert!(!unwinds, "test panic of a listener");
            };
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(ends));
            assert_eq!(ended.is_err(), unwinds);
            drop(poller);
            go.send(()).unwrap();
            // The first may have been claimed before the end, or not.
            let told = [rx.recv_timeout(LIMIT), rx.recv_timeout(LIMIT)];
            assert!(told.iter().all(Result::is_ok), "{told:?}");
            assert!(told.contains(&Ok(Reason::Finished)), "{told:?}");
            let start = Instant::now();
            while left.strong_count() > 0 {
                assert!(start.elapsed() < LIMIT, "the poller goes on");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// A ring that comes before the pause ends it too, and only one.
    #[test]
    fn a_pause_misses_no_ring() {
        let rung = Rung::default();
        rung.ring();
        let start = Instant::now();
        rung.wait(LIMIT);
        assert!(start.elapsed() < LIMIT);
        rung.clear();
        let short = Duration::from_millis(20);
        let start = Instant::now();
        rung.wait(short);
        assert!(start.elapsed() >= short);
    }

    #[test]
    fn a_wait_always_ends_when_the_table_says() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        // Nobody has parked yet. A deadline further away than what is noted
        // here wakes nobody up, so it had better be true.
        let start = Instant::now();
        let next = loop {
            if let Some(next) = poller.table().next {
                break next;
            }
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::yield_now();
        };
        assert!(next <= Instant::now() + MAX_WAIT);
        drop(watcher);
    }

    /// The system refuses what cannot be polled. Such a connection is looked
    /// at now and then, and whoever wants it finds it meanwhile.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_socket_nobody_watches_is_looked_at_in_turn() {
        const RETRY: Duration = Duration::from_millis(40);
        // Epoll takes the same descriptor only once.
        let refused = |poller: &Poller| {
            let (peer, socket) = pair();
            poller.sys.add(&socket, 99, Interest::Input).unwrap();
            (peer, socket)
        };
        let (poller, watcher) = Poller::start(Instant::now, Threads::default(), RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let (_peer, socket) = refused(&poller);
        let sent = tx.clone();
        let start = Instant::now();
        let task = Box::new(move |why| sent.send((why, start.elapsed())).unwrap());
        poller.park(
            1,
            socket,
            Interest::Input,
            until(start + Duration::from_secs(60)),
            task,
        );
        let (why, after) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(why == Reason::Ready && after >= RETRY, "{why:?} {after:?}");
        drop(watcher);

        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), Duration::from_secs(60)).unwrap();
        for (key, reason) in [
            (1, Reason::Notified),
            (2, Reason::Stopping),
            (3, Reason::Expired),
        ] {
            let (_peer, socket) = refused(&poller);
            let tx = tx.clone();
            let end = Instant::now() + Duration::from_millis(if key == 3 { 20 } else { 30_000 });
            let task = Box::new(move |why| tx.send((why, Duration::ZERO)).unwrap());
            poller.park(key, socket, Interest::Input, until(end), task);
            match key {
                1 => assert!(poller.notify(1)),
                2 => poller.stopping(),
                _ => {}
            }
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().0, reason);
            assert!(poller.table().timers.is_empty());
        }
        drop(watcher);
    }

    /// The wait in progress holds the sockets it began with.
    #[test]
    fn a_connection_taken_from_the_fallback_can_be_closed() {
        let sys = fallback::Sys::new().unwrap();
        let (mut peer, socket) = pair();
        sys.add(&socket, 7, Interest::Input).unwrap();
        // The bell has rung for that, so this wait does not last.
        sys.wait(&mut Vec::new(), Some(Duration::from_secs(5)))
            .unwrap();
        thread::scope(|scope| {
            let waiting = scope.spawn(|| sys.wait(&mut Vec::new(), Some(Duration::from_secs(60))));
            while !sys.is_waiting() {
                assert!(!waiting.is_finished(), "nothing ended it");
                thread::yield_now();
            }
            sys.delete(&socket, 7, Interest::Input);
            drop(socket);
            assert_eq!(std::io::Read::read(&mut peer, &mut [0]).unwrap(), 0);
            waiting.join().unwrap().unwrap();
        });
        assert!(!sys.is_waiting());
    }

    #[test]
    fn unrelated_events_do_not_retry_a_failed_dispatch_early() {
        thread_local! {
            static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
        }
        let poller = Arc::new(Poller {
            clock: || NOW.get(),
            threads: Threads::default(),
            retry: Duration::from_secs(10),
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let start = NOW.get();
        let (tx, rx) = mpsc::channel();
        poller.threads.set_barren(true);
        for (id, times) in [
            (1, Times::default()),
            (2, until(start + Duration::from_secs(4))),
        ] {
            let tx = tx.clone();
            let job: Job = Box::new(move || tx.send(id).unwrap());
            assert!(poller.submit(times, job).is_none());
        }
        poller.plan(false);
        poller.threads.set_barren(false);
        for second in [1, 4, 9, 10] {
            NOW.set(start + Duration::from_secs(second));
            poller.run_due(NOW.get());
            match second {
                4 => assert_eq!(rx.recv_timeout(LIMIT).unwrap(), 2),
                10 => assert_eq!(rx.recv_timeout(LIMIT).unwrap(), 1),
                _ => assert_eq!(
                    poller.table().backlog.len(),
                    if second == 1 { 2 } else { 1 }
                ),
            }
        }
        poller.finish();
    }

    #[test]
    fn a_failed_dispatch_keeps_the_times_still_ahead() {
        const HOUR: Duration = Duration::from_secs(3600);
        let threads = Threads::default();
        threads.set_barren(true);
        // Without its thread, so that nobody empties the backlog.
        thread_local! {
            static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
        }
        let poller = Arc::new(Poller {
            clock: || NOW.get(),
            threads,
            retry: HOUR * 2,
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let now = NOW.get();
        let end = Some(now + HOUR);
        let times = Times {
            wake: Some(now),
            end,
        };
        poller.attempt(times, Box::new(|| {}), now);
        poller.plan(false);
        let table = poller.table();
        assert_eq!(
            table.backlog.values().next().unwrap().0,
            Times { wake: None, end }
        );
        assert_eq!(table.due(now, poller.retry), now + HOUR);
        // It passed before anybody could try again, so that is overdue.
        let later = now + HOUR * 2;
        assert_eq!(table.due(later, poller.retry), now + HOUR);
        // Tried after its end as well, it gets the usual retry.
        drop(table);
        NOW.set(later);
        poller.run_due(later);
        poller.plan(false);
        let table = poller.table();
        assert_eq!(table.backlog.values().next().unwrap().0, Times::default());
        assert_eq!(table.due(later, MAX_WAIT), later + poller.retry);
    }

    #[test]
    fn parking_again_and_again_leaves_one_timer() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (_client, socket) = pair();
        let late = until(Instant::now() + Duration::from_secs(3600));
        for _ in 0..100 {
            poller.park(1, socket.clone(), Interest::Input, late, Box::new(drop));
            assert_eq!(poller.table().timers.len(), 1);
            assert!(poller.notify(1));
            assert!(poller.table().timers.is_empty());
        }
        drop(watcher);
    }
}
