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
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

/// Why a parked connection runs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    Ready,
    Expired,
    Notified,
    Stopping,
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
    /// It is on the list of those the application has called.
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
    /// Those the application has called. Each is there once for a
    /// registration, which may be gone by now.
    roused: Vec<u64>,
    /// Counts registrations and deferred jobs, to tell one from the next with the same key.
    serial: u64,
    /// When the poller wakes up next, if it is waiting.
    next: Option<Instant>,
    /// Connections that found no thread, each bound to why it runs, with
    /// those of its times that were still ahead: each is worth another try.
    /// Ordered by the earlier of the retry and the next such time, then
    /// by serial so simultaneous retries keep their order.
    backlog: BTreeMap<(Instant, u64), (Times, Job)>,
    done: bool,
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
        if !self.roused.is_empty() {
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

/// Wakes the poller's thread from its pause after a failed wait, as the bell
/// does from the wait. It stays rung too until somebody has seen it. Its lock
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
    /// Start the poller's thread, which ends after [`finish`](Self::finish).
    pub fn start(
        clock: fn() -> Instant,
        threads: Threads,
        retry: Duration,
    ) -> io::Result<(Arc<Self>, thread::JoinHandle<()>)> {
        let poller = Arc::new(Self {
            clock,
            threads,
            retry: retry.min(MAX_WAIT),
            sys: sys::Sys::new()?,
            table: Mutex::default(),
            rung: Rung::default(),
        });
        let watcher = std::sync::Arc::<_>::clone(&poller);
        let thread =
            crate::spawn_named("straumr-poll", move || watcher.watch()).inspect_err(|error| {
                straumr_diagnostics::report!(
                    straumr_diagnostics::Event::ServerPollWorkerSpawnFailed { kind: error.kind() }
                );
            })?;
        Ok((poller, thread))
    }

    /// Do not ask the clock under this: it is the application's, and may stop
    /// the server right there, which comes back here for whoever is parked.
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
    /// Once the poller has finished, the task is dropped instead.
    pub fn park(
        self: &Arc<Self>,
        key: u64,
        socket: Endpoint,
        interest: Interest,
        times: Times,
        task: Task,
    ) -> u64 {
        let now = (self.clock)();
        let mut table = self.table();
        if table.done {
            drop(table);
            drop(task);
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

    /// Claim the only task for this registration while holding the table lock.
    /// Delete after unlocking, before returning it. Only that task can
    /// park the socket again, and it cannot run until the old registration is
    /// deleted. A concurrent notification cannot claim the removed entry.
    fn take(&self, key: u64) -> Option<Parked> {
        self.take_if(key, |_| true)
    }

    /// The same, unless another registration than the one meant has the key by
    /// now.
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
    pub fn notify(self: &Arc<Self>, key: u64) -> bool {
        let hears = |interest| matches!(interest, Interest::Input | Interest::Duplex { .. });
        match self.take_if(key, |parked| hears(parked.interest)) {
            Some(parked) => {
                self.dispatch(parked, Reason::Notified);
                true
            }
            None => false,
        }
    }

    /// Have the watcher run a connection whose application waits, soon. This is
    /// what a waker does, so it may be anywhere, under anybody's lock: it reads
    /// no clock, and neither runs nor drops anything of the application's.
    pub fn rouse(&self, key: u64) {
        let mut table = self.table();
        let Some(parked) = table.parked.get_mut(&key) else {
            return;
        };
        if !parked.interest.hears_calls() || std::mem::replace(&mut parked.roused, true) {
            return;
        }
        table.roused.push(key);
        if table.next.is_some() {
            self.wake();
        }
    }

    /// Run this very registration now, if it is still there.
    pub fn recall(self: &Arc<Self>, key: u64, serial: u64) {
        if let Some(parked) = self.take_if(key, |parked| parked.serial == serial) {
            self.dispatch(parked, Reason::Notified);
        }
    }

    /// Have the watcher run whatever is registered under this key, soon. The
    /// caller never holds the task: dropping one can run the application's
    /// code, which may wait for the very thread that asks.
    pub fn hurry(&self, key: u64) {
        let now = (self.clock)();
        let mut table = self.table();
        let Some(parked) = table.parked.get_mut(&key) else {
            return;
        };
        let old = parked.next();
        parked.times.wake = Some(now);
        // An end that has passed already comes before that.
        let next = parked.next();
        if let Some(at) = old {
            table.timers.remove(&(at, key));
        }
        if let Some(at) = next {
            table.timers.insert((at, key));
        }
        if table.next.is_some() {
            self.wake();
        }
    }

    /// Finish, and see that the watcher does.
    #[cfg(test)]
    pub fn end(&self, watcher: thread::JoinHandle<()>) {
        self.finish();
        let start = Instant::now();
        while !watcher.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(5), "it goes on");
            thread::sleep(Duration::from_millis(1));
        }
        watcher.join().unwrap();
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

    /// The server is stopping: everyone hears of it.
    pub fn stopping(self: &Arc<Self>) {
        let keys: Vec<u64> = self.table().parked.keys().copied().collect();
        for key in keys {
            if let Some(parked) = self.take(key) {
                self.dispatch(parked, Reason::Stopping);
            }
        }
    }

    /// Drop whoever is still parked and end the poller's thread. What panics
    /// while it is dropped takes nobody else along: its connection reports it.
    pub fn finish(&self) {
        let mut table = self.table();
        table.done = true;
        table.timers.clear();
        table.roused.clear();
        self.wake();
        let parked = std::mem::take(&mut table.parked);
        let backlog = std::mem::take(&mut table.backlog);
        drop(table);
        for (key, entry) in parked {
            self.unwatch(key, &entry);
            super::sync::contained(|| drop(entry));
        }
        for job in backlog.into_values() {
            super::sync::contained(|| drop(job));
        }
    }

    /// Give a connection a thread of the server's.
    fn dispatch(self: &Arc<Self>, parked: Parked, reason: Reason) {
        let Parked { times, task, .. } = parked;
        self.submit(times, Box::new(move || task(reason)));
    }

    /// Hand a job to the threads, or keep it for a retry when no thread
    /// could be started.
    pub fn submit(&self, times: Times, job: Job) {
        // Once an attempt after it has failed, a time is spent, and only the
        // usual retry is left.
        let times = times.after((self.clock)());
        let Err((job, error)) = self.threads.submit(job) else {
            return;
        };
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWorkerSpawnFailed {
            kind: error.kind(),
        });
        let retry = Deadline::after((self.clock)(), self.retry)
            .instant()
            .expect("bounded retry");
        let at = times.next().map_or(retry, |next| next.min(retry));
        let mut table = self.table();
        if table.done {
            drop(table);
            drop(job);
            return;
        }
        table.serial += 1;
        let serial = table.serial;
        table.backlog.insert((at, serial), (times, job));
        if table.next.is_some_and(|next| at < next) {
            self.wake();
        }
    }

    /// How long the watcher may wait now, a retry at most if it has `failed`
    /// to. None once the poller has finished. A change to the table before this
    /// counts here, and one after it rings.
    fn plan(&self, failed: bool) -> Option<Duration> {
        self.rung.clear();
        let now = (self.clock)();
        let next = {
            let mut table = self.table();
            if table.done {
                return None;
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

    fn watch(self: &Arc<Self>) {
        let mut keys = Vec::new();
        while let Some(timeout) = self.plan(false) {
            keys.clear();
            if let Err(error) = self.sys.wait(&mut keys, Some(timeout)) {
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
            for &key in &keys {
                self.ready(key);
            }
            self.run_due();
        }
    }

    /// A notification may have claimed the registration since the system
    /// returned this key. A new socket watch tolerates spurious readiness,
    /// but an old event must never bypass a retry delay or an application wait.
    fn ready(self: &Arc<Self>, key: u64) {
        if let Some(parked) = self.take_if(key, Parked::watched) {
            self.dispatch(parked, Reason::Ready);
        }
    }

    /// Run what is due, and try again what found no thread.
    fn run_due(self: &Arc<Self>) {
        // What falls due from here on is found in the next round.
        let now = (self.clock)();
        let (expired, backlog) = {
            let mut table = self.table();
            table.next = None;
            let mut expired = Vec::new();
            while let Some((at, key)) = table.timers.first().copied() {
                if at > now {
                    break;
                }
                let parked = table.claim(key).expect("timers name the parked only");
                self.unwatch(key, &parked);
                let over = parked.times.next().is_some_and(|at| at <= now);
                let reason = if over { Reason::Expired } else { Reason::Ready };
                expired.push((parked, reason));
            }
            for key in std::mem::take(&mut table.roused) {
                if table.parked.get(&key).is_some_and(|parked| parked.roused) {
                    let parked = table.claim(key).expect("just seen");
                    self.unwatch(key, &parked);
                    expired.push((parked, Reason::Notified));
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
        for (parked, reason) in expired {
            self.dispatch(parked, reason);
        }
        for (times, job) in backlog {
            self.submit(times, job);
        }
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
    use crate::blocking::endpoint::{PACE, READABLE, no_room_yet, timespec};
    use rustix::event::{PollFd, PollFlags, poll};
    use std::collections::HashSet;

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
        sync::mpsc,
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
        poller.end(watcher);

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
        assert_eq!(poller.table().timers.first(), Some(&(past, 1)));
        poller.forget(1);
        assert!(poller.table().timers.is_empty());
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
            poller.ready(keys[0]);
            assert_eq!(poller.parked(), 1, "{interest:?}");
            poller.recall(1, serial);
        }
        poller.finish();
    }

    #[test]
    fn readiness_and_notification_claim_a_parked_task_once() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::ACCEPT_RETRY).unwrap();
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
        poller.end(watcher);
    }

    #[test]
    fn parks_expires_notifies_and_stops() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::ACCEPT_RETRY).unwrap();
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
        // Parked after the end, a task is dropped.
        poller.end(watcher);
        let (_c5, gone) = pair();
        poller.park(5, gone, Interest::Input, Times::default(), task(tx, 5));
        let gone = Err(mpsc::RecvTimeoutError::Disconnected);
        assert_eq!(rx.recv_timeout(LIMIT), gone);
    }

    /// Only one that waits for that, once for each registration, and never on
    /// the thread that calls.
    #[test]
    fn whoever_is_roused_runs_on_a_thread_of_the_server() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        let park = |interest| {
            let (_peer, socket) = pair();
            let tx = tx.clone();
            let task = Box::new(move |why| tx.send((why, thread::current().id())).unwrap());
            poller.park(1, socket, interest, Times::default(), task);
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
        poller.end(watcher);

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
        poller.end(watcher);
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
            let watcher = {
                let poller = Arc::clone(&poller);
                thread::spawn(move || poller.watch())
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
            poller.run_due();
            poller.end(watcher);
            assert!(poller.plan(true).is_none());
            done.send(()).unwrap();
        });
        waits.recv_timeout(LIMIT * 2).expect("it waits for itself");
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
            Poller::start(Instant::now, Threads::default(), crate::ACCEPT_RETRY).unwrap();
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
        poller.end(watcher);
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
        poller.end(watcher);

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
        poller.end(watcher);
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
            poller.submit(times, Box::new(move || tx.send(id).unwrap()));
        }
        poller.threads.set_barren(false);
        for second in [1, 4, 9, 10] {
            NOW.set(start + Duration::from_secs(second));
            poller.run_due();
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
        poller.submit(times, Box::new(|| {}));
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
        poller.run_due();
        let table = poller.table();
        assert_eq!(table.backlog.values().next().unwrap().0, Times::default());
        assert_eq!(table.due(later, MAX_WAIT), later + poller.retry);
    }

    #[test]
    fn parking_again_and_again_leaves_one_timer() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::ACCEPT_RETRY).unwrap();
        let (_client, socket) = pair();
        let late = until(Instant::now() + Duration::from_secs(3600));
        for _ in 0..100 {
            poller.park(1, socket.clone(), Interest::Input, late, Box::new(drop));
            assert_eq!(poller.table().timers.len(), 1);
            assert!(poller.notify(1));
            assert!(poller.table().timers.is_empty());
        }
        poller.end(watcher);
    }
}
