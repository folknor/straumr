//! Where the connections of [`super::blocking::Server`] wait without a
//! thread: between requests, before the first one, and between the messages
//! of a parked session. One thread watches them all through the system's
//! readiness poller (epoll on Linux and Android, kqueue on the BSDs and
//! macOS, `poll` elsewhere) and hands each that has work to the server's
//! [`Threads`], which reuses threads that have just finished.
use super::sync::{Job, Threads};
use crate::{
    blocking::endpoint::Endpoint,
    time::{Deadline, MAX_WAIT},
};
use std::{
    collections::{BTreeSet, HashMap},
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
    times: Times,
    /// When to look at a socket the system did not take for watching. There
    /// is no word of its input otherwise. None if it is watched.
    look: Option<Instant>,
    task: Task,
}
impl Parked {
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
    /// When the poller wakes up next, if it is waiting.
    next: Option<Instant>,
    /// Connections that found no thread, each bound to why it runs, with
    /// those of its times that were still ahead: each is worth another try.
    backlog: Vec<(Times, Job)>,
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
        let deferred = self.backlog.iter().filter_map(|(times, _)| times.next());
        let ends = deferred.chain(self.timers.first().map(|(at, _)| *at));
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
    /// Interrupts the pause after a failed wait.
    paused: Condvar,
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
            paused: Condvar::new(),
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

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the poller look at the table again. Call it with the table locked,
    /// or a pause about to begin misses it.
    fn wake(&self) {
        self.paused.notify_all();
        self.sys.ring();
    }

    /// Wait for `socket` to have input, for either of `times` or for a
    /// notification.
    /// Once the poller has finished, the task is dropped instead.
    pub fn park(self: &Arc<Self>, key: u64, socket: Endpoint, times: Times, task: Task) {
        let mut table = self.table();
        if table.done {
            drop(table);
            drop(task);
            return;
        }
        let refused = self.sys.add(&socket, key).err();
        // Running it at once would find nothing to read and park it again.
        let look = refused.as_ref().and_then(|_| {
            let now = (self.clock)();
            Deadline::after(now, self.retry).instant()
        });
        let parked = Parked {
            socket,
            times,
            look,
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
    }

    /// Before the task runs, which can park the socket again.
    fn unwatch(&self, key: u64, parked: &Parked) {
        if parked.look.is_none() {
            self.sys.delete(&parked.socket, key);
        }
    }

    /// Claim the only task for this registration while holding the table lock.
    /// Delete after unlocking, before returning it. Only that task can
    /// park the socket again, and it cannot run until the old registration is
    /// deleted. A concurrent notification cannot claim the removed entry.
    fn take(&self, key: u64) -> Option<Parked> {
        let parked = self.table().claim(key)?;
        self.unwatch(key, &parked);
        Some(parked)
    }

    /// Run a parked connection now. False if it was not parked.
    pub fn notify(self: &Arc<Self>, key: u64) -> bool {
        match self.take(key) {
            Some(parked) => {
                self.dispatch(parked, Reason::Notified);
                true
            }
            None => false,
        }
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

    /// Drop whoever is still parked and end the poller's thread.
    pub fn finish(&self) {
        let mut table = self.table();
        table.done = true;
        table.timers.clear();
        self.wake();
        let parked = std::mem::take(&mut table.parked);
        let backlog = std::mem::take(&mut table.backlog);
        drop(table);
        for (key, entry) in &parked {
            self.unwatch(*key, entry);
        }
        drop((parked, backlog));
    }

    /// Give a connection a thread of the server's.
    fn dispatch(self: &Arc<Self>, parked: Parked, reason: Reason) {
        let Parked { times, task, .. } = parked;
        self.submit(times, Box::new(move || task(reason)));
    }

    /// Hand a job to the threads, or keep it for a retry when no thread
    /// could be started.
    fn submit(&self, times: Times, job: Job) {
        // Once an attempt after it has failed, a time is spent, and only the
        // usual retry is left.
        let times = times.after((self.clock)());
        let Err((job, error)) = self.threads.submit(job) else {
            return;
        };
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWorkerSpawnFailed {
            kind: error.kind(),
        });
        let mut table = self.table();
        if table.done {
            drop(table);
            drop(job);
            return;
        }
        table.backlog.push((times, job));
        if table.next.is_some() {
            self.wake();
        }
    }

    fn watch(self: &Arc<Self>) {
        let mut keys = Vec::new();
        loop {
            let timeout = {
                let mut table = self.table();
                if table.done {
                    return;
                }
                let now = (self.clock)();
                let retry = if table.backlog.is_empty() {
                    MAX_WAIT
                } else {
                    self.retry
                };
                // Whoever parks next compares its deadline with this, so the
                // wait must really end then, also when nobody waits yet.
                let next = table.due(now, retry);
                table.next = Some(next);
                next.saturating_duration_since(now)
            };
            keys.clear();
            if let Err(error) = self.sys.wait(&mut keys, Some(timeout)) {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWaitFailed {
                    kind: error.kind(),
                });
                // Nothing a retry would not see again; do not spin. Deadlines
                // need no readiness, so they are kept meanwhile.
                let mut table = self.table();
                if !table.done {
                    let now = (self.clock)();
                    let next = table.due(now, self.retry);
                    table.next = Some(next);
                    table = self
                        .paused
                        .wait_timeout(table, next.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                if table.done {
                    return;
                }
            }
            for &key in &keys {
                if let Some(parked) = self.take(key) {
                    self.dispatch(parked, Reason::Ready);
                }
            }
            let (expired, backlog) = {
                let mut table = self.table();
                table.next = None;
                let now = (self.clock)();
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
                (expired, std::mem::take(&mut table.backlog))
            };
            for (parked, reason) in expired {
                self.dispatch(parked, reason);
            }
            for (times, job) in backlog {
                self.submit(times, job);
            }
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
        // A full queue rings already.
        #[cfg(unix)]
        drop(self.1.send(&[0]));
        #[cfg(windows)]
        {
            use std::io::Write as _;
            drop((&self.1).write(&[0]));
        }
        #[cfg(not(any(unix, windows)))]
        drop(self.0.send(&[0]));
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
    use super::{BELL, Bell, Duration, Endpoint, io};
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
        pub fn add(&self, socket: &Endpoint, key: u64) -> io::Result<()> {
            let flags = EventFlags::IN | EventFlags::RDHUP | EventFlags::ONESHOT;
            Ok(epoll::add(
                &self.epoll,
                socket.fd(),
                EventData::new_u64(key),
                flags,
            )?)
        }
        pub fn delete(&self, socket: &Endpoint, _key: u64) {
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
    use super::{Bell, Duration, Endpoint, io};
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
            sys.change(sys.bell.0.as_raw_fd(), EventFlags::ADD, RUNG)?;
            Ok(sys)
        }
        fn change(&self, fd: std::os::fd::RawFd, flags: EventFlags, key: usize) -> io::Result<()> {
            let udata = std::ptr::without_provenance_mut(key);
            let change = [Event::new(EventFilter::Read(fd), flags, udata)];
            let mut none = Vec::new();
            // SAFETY: kevent's contract is that the descriptors it watches
            // stay open while they are registered. A parked connection's
            // socket is owned by the table that registered it and is deleted
            // from the queue before it is handed back, and the kernel drops
            // the registration of a closed descriptor in any case.
            #[allow(unsafe_code)]
            unsafe {
                kqueue::kevent(&self.kqueue, &change, spare_capacity(&mut none), None)?;
            }
            Ok(())
        }
        pub fn add(&self, socket: &Endpoint, key: u64) -> io::Result<()> {
            let flags = EventFlags::ADD | EventFlags::ONESHOT;
            self.change(socket.fd().as_raw_fd(), flags, narrow(key)?)
        }
        pub fn delete(&self, socket: &Endpoint, _key: u64) {
            // Found by its descriptor, and gone already if it fired.
            let _delete_result = self.change(socket.fd().as_raw_fd(), EventFlags::DELETE, 0);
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
    use super::{Bell, Duration, Endpoint, HashMap, Mutex, PoisonError, io};
    use crate::blocking::endpoint::timespec;
    use rustix::event::{PollFd, PollFlags, poll};

    #[derive(Default)]
    struct Set {
        sockets: HashMap<u64, Endpoint>,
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
        pub fn add(&self, socket: &Endpoint, key: u64) -> io::Result<()> {
            self.set().sockets.insert(key, socket.clone());
            // The wait in progress does not watch it yet.
            self.bell.ring();
            Ok(())
        }
        pub fn delete(&self, _socket: &Endpoint, key: u64) {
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
            let set: Vec<(u64, Endpoint)> = {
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
            set: &[(u64, Endpoint)],
            keys: &mut Vec<u64>,
            timeout: Option<Duration>,
        ) -> io::Result<()> {
            let mut fds = Vec::with_capacity(set.len() + 1);
            fds.push(PollFd::new(&self.bell.0, PollFlags::IN));
            for (_, socket) in set {
                fds.push(socket.poll_fd());
            }
            let timeout = timeout.map(timespec);
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            if !fds[0].revents().is_empty() {
                self.bell.drain();
            }
            for (fd, (key, _)) in fds[1..].iter().zip(set) {
                if !fd.revents().is_empty() {
                    keys.push(*key);
                }
            }
            Ok(())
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
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        sync::mpsc,
    };

    fn until(end: Instant) -> Times {
        Times {
            wake: None,
            end: Some(end),
        }
    }
    fn pair() -> (TcpStream, Endpoint) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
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
                sys.add(&socket, 7).unwrap();
                sys.add(&other, 8).unwrap();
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
                sys.delete(&socket, 7);
                keys.clear();
                sys.wait(&mut keys, Some(Duration::from_millis(20)))
                    .unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                // Added again, it is reported again.
                sys.add(&socket, 9).unwrap();
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Some(Duration::from_secs(1))).unwrap();
                }
                assert_eq!(keys, [9]);
            }
        };
    }
    backend!(native_backend, sys::Sys);
    backend!(poll_backend, fallback::Sys);

    #[test]
    fn readiness_and_notification_claim_a_parked_task_once() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::ACCEPT_RETRY).unwrap();
        let (mut client, socket) = pair();
        let (sent, received) = mpsc::channel();
        poller.park(
            1,
            socket.clone(),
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
            Times::default(),
            Box::new(move |reason| sent.send(reason).unwrap()),
        );
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            Reason::Ready
        );
        poller.finish();
        watcher.join().unwrap();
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
        poller.park(1, socket, Times::default(), task(tx.clone(), 1));
        poller.park(2, quiet.clone(), until(soon), task(tx.clone(), 2));
        poller.park(3, late, Times::default(), task(tx.clone(), 3));
        client.write_all(b"x").unwrap();
        let mut got = [rx.recv().unwrap(), rx.recv().unwrap()];
        got.sort_by_key(|g| g.0);
        assert_eq!(got, [(1, Reason::Ready), (2, Reason::Expired)]);
        assert!(Instant::now() >= soon);
        assert!(poller.notify(3));
        assert_eq!(rx.recv().unwrap(), (3, Reason::Notified));
        assert!(!poller.notify(3));
        poller.park(4, quiet, Times::default(), task(tx.clone(), 4));
        poller.stopping();
        assert_eq!(rx.recv().unwrap(), (4, Reason::Stopping));
        // Parked after the end, a task is dropped.
        poller.finish();
        watcher.join().unwrap();
        let (_c5, gone) = pair();
        poller.park(5, gone, Times::default(), task(tx, 5));
        assert!(rx.recv().is_err());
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
        poller.finish();
        watcher.join().unwrap();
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
            poller.sys.add(&socket, 99).unwrap();
            (peer, socket)
        };
        let (poller, watcher) = Poller::start(Instant::now, Threads::default(), RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let (_peer, socket) = refused(&poller);
        let sent = tx.clone();
        let start = Instant::now();
        let task = Box::new(move |why| sent.send((why, start.elapsed())).unwrap());
        poller.park(1, socket, until(start + Duration::from_secs(60)), task);
        let (why, after) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(why == Reason::Ready && after >= RETRY, "{why:?} {after:?}");
        poller.finish();
        watcher.join().unwrap();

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
            poller.park(key, socket, until(end), task);
            match key {
                1 => assert!(poller.notify(1)),
                2 => poller.stopping(),
                _ => {}
            }
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().0, reason);
            assert!(poller.table().timers.is_empty());
        }
        poller.finish();
        watcher.join().unwrap();
    }

    /// The wait in progress holds the sockets it began with.
    #[test]
    fn a_connection_taken_from_the_fallback_can_be_closed() {
        let sys = fallback::Sys::new().unwrap();
        let (mut peer, socket) = pair();
        sys.add(&socket, 7).unwrap();
        // The bell has rung for that, so this wait does not last.
        sys.wait(&mut Vec::new(), Some(Duration::from_secs(5)))
            .unwrap();
        thread::scope(|scope| {
            let waiting = scope.spawn(|| sys.wait(&mut Vec::new(), Some(Duration::from_secs(60))));
            while !sys.is_waiting() {
                assert!(!waiting.is_finished(), "nothing ended it");
                thread::yield_now();
            }
            sys.delete(&socket, 7);
            drop(socket);
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!(std::io::Read::read(&mut peer, &mut [0]).unwrap(), 0);
            waiting.join().unwrap().unwrap();
        });
        assert!(!sys.is_waiting());
    }

    #[test]
    fn a_failed_dispatch_keeps_the_times_still_ahead() {
        const HOUR: Duration = Duration::from_secs(3600);
        let threads = Threads::default();
        threads.set_barren(true);
        // Without its thread, so that nobody empties the backlog.
        let poller = Poller {
            clock: Instant::now,
            threads,
            retry: HOUR * 2,
            sys: sys::Sys::new().unwrap(),
            table: Mutex::default(),
            paused: Condvar::new(),
        };
        let now = Instant::now();
        let end = Some(now + HOUR);
        let times = Times {
            wake: Some(now),
            end,
        };
        poller.submit(times, Box::new(|| {}));
        let mut table = poller.table();
        assert_eq!(table.backlog[0].0, Times { wake: None, end });
        assert_eq!(table.due(now, poller.retry), now + HOUR);
        // It passed before anybody could try again, so that is overdue.
        let later = now + HOUR * 2;
        assert_eq!(table.due(later, poller.retry), now + HOUR);
        // Tried after its end as well, it gets the usual retry.
        table.backlog[0].0 = times.after(later);
        assert_eq!(table.due(later, poller.retry), later + poller.retry);
    }

    #[test]
    fn parking_again_and_again_leaves_one_timer() {
        let (poller, watcher) =
            Poller::start(Instant::now, Threads::default(), crate::ACCEPT_RETRY).unwrap();
        let (_client, socket) = pair();
        let late = until(Instant::now() + Duration::from_secs(3600));
        for _ in 0..100 {
            poller.park(1, socket.clone(), late, Box::new(drop));
            assert_eq!(poller.table().timers.len(), 1);
            assert!(poller.notify(1));
            assert!(poller.table().timers.is_empty());
        }
        poller.finish();
        watcher.join().unwrap();
    }
}
