//! Where the connections of [`super::blocking::Server`] wait without a
//! thread: between requests, before the first one, and between the messages
//! of a parked session. One thread watches them all through the system's
//! readiness poller (epoll on Linux and Android, kqueue on the BSDs and
//! macOS, `poll` elsewhere) and hands each that has work to a thread, reusing
//! threads that have just finished.
use crate::blocking::endpoint::Endpoint;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    io,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc},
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
/// Threads waiting for work, each with the way to hand it some.
type Spare = Vec<(u64, mpsc::Sender<(Task, Reason)>)>;

struct Parked {
    socket: Endpoint,
    deadline: Option<Instant>,
    task: Task,
}

#[derive(Default)]
struct Table {
    parked: HashMap<u64, Parked>,
    timers: BinaryHeap<Reverse<(Instant, u64)>>,
    /// When the poller wakes up next, if it is waiting.
    next: Option<Instant>,
    /// Connections that found no thread.
    backlog: Vec<(Task, Reason)>,
    done: bool,
}

pub(crate) struct Poller {
    clock: fn() -> Instant,
    worker_idle_timeout: Duration,
    retry: Duration,
    sys: sys::Sys,
    table: Mutex<Table>,
    finished: Condvar,
    /// Threads waiting for work, newest last.
    spare: Mutex<Spare>,
    ids: std::sync::atomic::AtomicU64,
}

impl Poller {
    /// Start the poller's thread, which ends after [`finish`](Self::finish).
    pub fn start(
        clock: fn() -> Instant,
        worker_idle_timeout: Duration,
        retry: Duration,
    ) -> io::Result<(Arc<Self>, thread::JoinHandle<()>)> {
        let poller = Arc::new(Self {
            clock,
            worker_idle_timeout,
            retry: retry.min(crate::clock::MAX_OS_TIMEOUT),
            sys: sys::Sys::new()?,
            table: Mutex::default(),
            finished: Condvar::new(),
            spare: Mutex::default(),
            ids: Default::default(),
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

    /// Wait for `socket` to have input, for `deadline` or for a notification.
    /// Once the poller has finished, the task is dropped instead.
    pub fn park(
        self: &Arc<Self>,
        key: u64,
        socket: Endpoint,
        deadline: Option<Instant>,
        task: Task,
    ) {
        let mut table = self.table();
        if table.done {
            drop(table);
            drop(task);
            return;
        }
        if let Err(error) = self.sys.add(&socket, key) {
            // Without a registration it has to wait on a thread.
            drop(table);
            straumr_diagnostics::report!(
                straumr_diagnostics::Event::ServerPollRegistrationFailed {
                    id: key,
                    kind: error.kind(),
                }
            );
            return self.dispatch(task, Reason::Ready);
        }
        if let Some(at) = deadline {
            table.timers.push(Reverse((at, key)));
            if table.next.is_some_and(|next| at < next) {
                self.sys.ring();
            }
        }
        let old = table.parked.insert(
            key,
            Parked {
                socket,
                deadline,
                task,
            },
        );
        drop(table);
        debug_assert!(old.is_none(), "parked twice");
    }

    /// Claim the only task for this registration while holding the table lock.
    /// Delete after unlocking, before returning the task. Only that task can
    /// park the socket again, and it cannot run until the old registration is
    /// deleted. A concurrent notification cannot claim the removed entry.
    pub fn take(&self, key: u64) -> Option<Task> {
        let parked = self.table().parked.remove(&key)?;
        self.sys.delete(&parked.socket, key);
        Some(parked.task)
    }

    /// Run a parked connection now. False if it was not parked.
    pub fn notify(self: &Arc<Self>, key: u64) -> bool {
        match self.take(key) {
            Some(task) => {
                self.dispatch(task, Reason::Notified);
                true
            }
            None => false,
        }
    }

    /// The server is stopping: everyone hears of it.
    pub fn stopping(self: &Arc<Self>) {
        let keys: Vec<u64> = self.table().parked.keys().copied().collect();
        for key in keys {
            if let Some(task) = self.take(key) {
                self.dispatch(task, Reason::Stopping);
            }
        }
    }

    /// Drop whoever is still parked and end the poller's thread.
    pub fn finish(&self) {
        let mut table = self.table();
        table.done = true;
        self.finished.notify_all();
        let parked = std::mem::take(&mut table.parked);
        let backlog = std::mem::take(&mut table.backlog);
        drop(table);
        for (key, entry) in &parked {
            self.sys.delete(&entry.socket, *key);
        }
        drop((parked, backlog));
        self.sys.ring();
    }

    /// Give a connection a thread: a spare one, or a new one.
    pub fn dispatch(self: &Arc<Self>, task: Task, reason: Reason) {
        let mut job = (task, reason);
        {
            // Sending under the lock tells a spare thread that times out
            // whether it was picked.
            let mut spare = self.spare();
            while let Some((_, tx)) = spare.pop() {
                match tx.send(job) {
                    Ok(()) => return,
                    Err(mpsc::SendError(back)) => job = back,
                }
            }
        }
        // Handed over this way so that a failed spawn gives it back.
        let first = Arc::new(Mutex::new(Some(job)));
        let handed = std::sync::Arc::<_>::clone(&first);
        let poller = std::sync::Arc::<_>::clone(self);
        let spawned = crate::spawn_named("straumr-worker", move || {
            let job = handed.lock().unwrap_or_else(PoisonError::into_inner).take();
            drop(handed);
            if let Some(job) = job {
                poller.work(job);
            }
        });
        if let Err(error) = spawned {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWorkerSpawnFailed {
                kind: error.kind(),
            });
            let job = first.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(job) = job {
                let mut table = self.table();
                if table.done {
                    drop(table);
                    drop(job);
                    return;
                }
                table.backlog.push(job);
                if table.next.is_some() {
                    self.sys.ring();
                }
            }
        }
    }

    fn spare(&self) -> MutexGuard<'_, Spare> {
        self.spare.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A thread of the pool: run jobs until none comes for a while.
    fn work(self: Arc<Self>, mut job: (Task, Reason)) {
        let id = self.ids.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        loop {
            let (task, reason) = job;
            task(reason);
            self.spare().push((id, tx.clone()));
            job = match rx.recv_timeout(self.worker_idle_timeout.min(crate::clock::MAX_OS_TIMEOUT))
            {
                Ok(job) => job,
                Err(_) => {
                    let mut spare = self.spare();
                    match spare.iter().position(|(i, _)| *i == id) {
                        Some(at) => {
                            spare.remove(at);
                            return;
                        }
                        // Picked just now: the job was sent under the lock.
                        None => match rx.try_recv() {
                            Ok(job) => job,
                            Err(_) => return,
                        },
                    }
                }
            };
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
                let mut next = None;
                while let Some(Reverse((at, key))) = table.timers.peek().copied() {
                    let live = table
                        .parked
                        .get(&key)
                        .is_some_and(|p| p.deadline == Some(at));
                    if !live {
                        table.timers.pop();
                    } else {
                        next = Some(at);
                        break;
                    }
                }
                if !table.backlog.is_empty() {
                    let retry = now + self.retry;
                    next = Some(next.map_or(retry, |at: Instant| at.min(retry)));
                }
                table.next = Some(next.unwrap_or(now + crate::clock::MAX_IDLE_WAIT));
                next.map(|at| at.saturating_duration_since(now))
            };
            keys.clear();
            if let Err(error) = self.sys.wait(&mut keys, timeout) {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPollWaitFailed {
                    kind: error.kind(),
                });
                // Nothing a retry would not see again; do not spin.
                let state = self
                    .finished
                    .wait_timeout_while(self.table(), self.retry, |table| !table.done)
                    .unwrap_or_else(PoisonError::into_inner);
                if state.0.done {
                    return;
                }
            }
            for &key in &keys {
                if let Some(task) = self.take(key) {
                    self.dispatch(task, Reason::Ready);
                }
            }
            let (expired, backlog) = {
                let mut table = self.table();
                table.next = None;
                let now = (self.clock)();
                let mut expired = Vec::new();
                while let Some(Reverse((at, key))) = table.timers.peek().copied() {
                    if at > now {
                        break;
                    }
                    table.timers.pop();
                    if table
                        .parked
                        .get(&key)
                        .is_some_and(|p| p.deadline == Some(at))
                    {
                        let parked = table.parked.remove(&key).expect("looked up");
                        self.sys.delete(&parked.socket, key);
                        expired.push(parked.task);
                    }
                }
                (expired, std::mem::take(&mut table.backlog))
            };
            for task in expired {
                self.dispatch(task, Reason::Expired);
            }
            for (task, reason) in backlog {
                self.dispatch(task, reason);
            }
        }
    }
}

/// The key of the bell, which wakes the poller's thread.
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
        let (read, write) = crate::clock::wake_pair()?;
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

fn timespec(timeout: Duration) -> rustix::event::Timespec {
    // A day at most: old Linux kernels refuse timeouts past 24 days.
    rustix::event::Timespec::try_from(timeout.min(crate::clock::MAX_OS_TIMEOUT))
        .expect("timeout is capped at a day")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use super::{BELL, Bell, Duration, Endpoint, io, timespec};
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
    use super::{BELL, Bell, Duration, Endpoint, io};
    use rustix::{
        buffer::spare_capacity,
        event::kqueue::{self, Event, EventFilter, EventFlags},
        fd::{AsRawFd, OwnedFd},
    };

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
            sys.change(sys.bell.0.as_raw_fd(), EventFlags::ADD, BELL)?;
            Ok(sys)
        }
        fn change(&self, fd: std::os::fd::RawFd, flags: EventFlags, key: u64) -> io::Result<()> {
            let udata = std::ptr::without_provenance_mut(key as usize);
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
            self.change(socket.fd().as_raw_fd(), flags, key)
        }
        pub fn delete(&self, socket: &Endpoint, key: u64) {
            // Gone already if it fired.
            let _ = self.change(socket.fd().as_raw_fd(), EventFlags::DELETE, key);
        }
        pub fn ring(&self) {
            self.bell.ring();
        }
        pub fn wait(&self, keys: &mut Vec<u64>, timeout: Option<Duration>) -> io::Result<()> {
            let mut events = Vec::with_capacity(1024);
            let timeout = timeout.map(|t| t.min(crate::clock::MAX_OS_TIMEOUT));
            // SAFETY: as in `change`.
            #[allow(unsafe_code)]
            let result =
                unsafe { kqueue::kevent(&self.kqueue, &[], spare_capacity(&mut events), timeout) };
            match result {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            for event in &events {
                match event.udata().addr() as u64 {
                    k if k == BELL as usize as u64 => self.bell.drain(),
                    key => keys.push(key),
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
    use super::{BELL, Bell, Duration, Endpoint, HashMap, Mutex, PoisonError, io, timespec};
    use rustix::event::{PollFd, PollFlags, poll};

    pub(super) struct Sys {
        set: Mutex<HashMap<u64, Endpoint>>,
        bell: Bell,
    }
    impl Sys {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                set: Mutex::default(),
                bell: Bell::new()?,
            })
        }
        fn set(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Endpoint>> {
            self.set.lock().unwrap_or_else(PoisonError::into_inner)
        }
        pub fn add(&self, socket: &Endpoint, key: u64) -> io::Result<()> {
            self.set().insert(key, socket.clone());
            // The wait in progress does not watch it yet.
            self.bell.ring();
            Ok(())
        }
        pub fn delete(&self, _socket: &Endpoint, key: u64) {
            self.set().remove(&key);
        }
        pub fn ring(&self) {
            self.bell.ring();
        }
        pub fn wait(&self, keys: &mut Vec<u64>, timeout: Option<Duration>) -> io::Result<()> {
            let set: Vec<(u64, Endpoint)> =
                self.set().iter().map(|(k, s)| (*k, s.clone())).collect();
            let mut fds = Vec::with_capacity(set.len() + 1);
            fds.push(PollFd::new(&self.bell.0, PollFlags::IN));
            for (_, socket) in &set {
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
            for (fd, (key, _)) in fds[1..].iter().zip(&set) {
                if !fd.revents().is_empty() {
                    debug_assert_ne!(*key, BELL);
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
    };

    fn pair() -> (TcpStream, Endpoint) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, Endpoint::Tcp(Arc::new(server)))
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
        let (poller, watcher) = Poller::start(
            Instant::now,
            Duration::from_secs(10),
            crate::clock::ACCEPT_RETRY,
        )
        .unwrap();
        let (mut client, socket) = pair();
        let (sent, received) = mpsc::channel();
        poller.park(
            1,
            socket.clone(),
            None,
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
            None,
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
        let (poller, watcher) = Poller::start(
            Instant::now,
            Duration::from_secs(10),
            crate::clock::ACCEPT_RETRY,
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        let task = |tx: mpsc::Sender<(u64, Reason)>, key| -> Task {
            Box::new(move |why| tx.send((key, why)).unwrap())
        };
        let (mut client, socket) = pair();
        let (_c2, quiet) = pair();
        let (_c3, late) = pair();
        let soon = Instant::now() + Duration::from_millis(30);
        poller.park(1, socket, None, task(tx.clone(), 1));
        poller.park(2, quiet.clone(), Some(soon), task(tx.clone(), 2));
        poller.park(3, late, None, task(tx.clone(), 3));
        client.write_all(b"x").unwrap();
        let mut got = [rx.recv().unwrap(), rx.recv().unwrap()];
        got.sort_by_key(|g| g.0);
        assert_eq!(got, [(1, Reason::Ready), (2, Reason::Expired)]);
        assert!(Instant::now() >= soon);
        assert!(poller.notify(3));
        assert_eq!(rx.recv().unwrap(), (3, Reason::Notified));
        assert!(!poller.notify(3));
        poller.park(4, quiet, None, task(tx.clone(), 4));
        poller.stopping();
        assert_eq!(rx.recv().unwrap(), (4, Reason::Stopping));
        // Parked after the end, a task is dropped.
        poller.finish();
        watcher.join().unwrap();
        let (_c5, gone) = pair();
        poller.park(5, gone, None, task(tx, 5));
        assert!(rx.recv().is_err());
    }
}
