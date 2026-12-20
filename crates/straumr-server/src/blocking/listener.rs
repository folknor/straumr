//! Registration and request admission share the shutdown lock. No application
//! code executes under it, including on failed spawn and worker unwind.

use super::*;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicU64, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Setup,
    Spawn,
    /// TLS only.
    Handshake,
    Head,
    Handler,
    Continue,
    Body,
    Completion,
    Response,
    Linger,
    Connection,
}

/// Best-effort diagnostics. IDs start at one and include rejected accepts.
#[derive(Debug)]
pub enum ListenerEvent {
    Rejected {
        id: u64,
        peer: SocketAddr,
        total: u64,
    },
    /// Once per streak until a successful accept.
    AcceptRetry(io::Error),
    Failure {
        id: u64,
        phase: Phase,
        error: io::Error,
    },
    Panicked {
        id: u64,
        phase: Phase,
    },
    LingerLimit {
        id: u64,
    },
}

#[derive(Default)]
struct Registry {
    active: HashMap<u64, Entry>,
    stopped: Option<Instant>,
    forced: bool,
}

struct Entry {
    socket: Arc<TcpStream>,
    reading_head: bool,
    tls: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<Registry>,
    changed: Condvar,
    rejected: AtomicU64,
    dropped: AtomicU64,
}

/// May outlive the server, including after a fatal accept error.
#[derive(Clone, Default)]
pub struct ShutdownHandle(Arc<Shared>);

impl ShutdownHandle {
    fn lock(&self) -> MutexGuard<'_, Registry> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stop admission and wake idle and partial head readers. Admitted
    /// exchanges get the drain budget measured from the first stop.
    pub fn shutdown(&self) {
        self.stop(false);
    }

    /// Stop immediately, cancel callbacks cooperatively and shut all sockets.
    pub fn abort(&self) {
        self.stop(true);
    }

    fn stop(&self, force: bool) {
        let mut state = self.lock();
        if state.forced || (state.stopped.is_some() && !force) {
            return;
        }
        state.stopped.get_or_insert_with(Instant::now);
        state.forced = force;
        for entry in state.active.values() {
            if force || entry.reading_head {
                // Wake a TLS reader but let it send close_notify. Windows does
                // not promise to wake a read on a half shutdown.
                let how = if entry.tls && !force && !cfg!(windows) {
                    Shutdown::Read
                } else {
                    Shutdown::Both
                };
                let _ = entry.socket.shutdown(how);
            }
        }
        self.0.changed.notify_all();
    }

    #[cfg(feature = "tls")]
    pub(crate) fn stopping(&self) -> bool {
        self.lock().stopped.is_some()
    }

    pub fn active(&self) -> usize {
        self.lock().active.len()
    }
    pub fn rejected(&self) -> u64 {
        self.0.rejected.load(Ordering::Relaxed)
    }
    pub fn dropped_events(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }

    /// Wait without stopping. Returns remaining registered connections.
    /// Zero is final only after stop. A handler counts itself, so wait from
    /// outside handlers. Application-owned worker threads need their own join.
    pub fn wait(&self, timeout: Duration) -> usize {
        self.wait_until(Deadline::new(Instant::now(), timeout), false)
    }

    fn wait_until(&self, deadline: Deadline, draining: bool) -> usize {
        let mut state = self.lock();
        while !state.active.is_empty() && !(draining && state.forced) {
            let Ok(left) = deadline.left(Instant::now()) else {
                break;
            };
            state = self
                .0
                .changed
                .wait_timeout(state, left.min(Duration::from_secs(3600)))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        state.active.len()
    }

    fn pause(&self, delay: Duration) {
        let _wait = self
            .0
            .changed
            .wait_timeout_while(self.lock(), delay, |s| s.stopped.is_none())
            .unwrap_or_else(PoisonError::into_inner);
    }
}

#[derive(Clone)]
struct Events {
    stop: ShutdownHandle,
    tx: Option<mpsc::SyncSender<ListenerEvent>>,
}

impl Events {
    fn emit(&self, event: ListenerEvent) {
        if let Some(tx) = &self.tx
            && tx.try_send(event).is_err()
        {
            self.stop.0.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) struct Slot {
    pub id: u64,
    events: Events,
    socket: Option<Arc<TcpStream>>,
    pub phase: Cell<Phase>,
}

impl Slot {
    pub(super) fn stop(&self) -> &ShutdownHandle {
        &self.events.stop
    }

    pub fn socket(&self) -> &TcpStream {
        self.socket.as_deref().expect("registered socket")
    }
    #[cfg(feature = "tls")]
    pub fn shared_socket(&self) -> Arc<TcpStream> {
        self.socket.clone().expect("registered socket")
    }
    pub fn phase(&self, phase: Phase) {
        self.phase.set(phase);
    }
    pub fn emit(&self, event: ListenerEvent) {
        self.events.emit(event);
    }

    // Called both before reading the next head and at dispatch, including
    // protocol refusals. Stop cannot miss the transition back to idle.
    pub fn transition(&self, reading_head: bool) -> bool {
        let mut state = self.stop().lock();
        if state.stopped.is_some() {
            return false;
        }
        state
            .active
            .get_mut(&self.id)
            .expect("registered")
            .reading_head = reading_head;
        true
    }

    pub fn stopping(&self) -> bool {
        self.stop().lock().stopped.is_some()
    }

    pub fn remaining(&self, drain: Duration) -> io::Result<Duration> {
        let state = self.stop().lock();
        if state.forced {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match state.stopped {
            Some(start) => Deadline::new(start, drain)
                .left(Instant::now())
                .map_err(|_| io::ErrorKind::Interrupted.into()),
            None => Ok(Duration::MAX),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if thread::panicking() {
            self.emit(ListenerEvent::Panicked {
                id: self.id,
                phase: self.phase.get(),
            });
        }
        drop(self.socket.take());
        self.stop().lock().active.remove(&self.id);
        self.stop().0.changed.notify_all();
    }
}

struct Guard(ShutdownHandle);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Bounded TCP listener with one thread and one descriptor per connection.
pub struct Server {
    listener: TcpListener,
    config: Config,
    events: Events,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::Acceptor>,
}

impl Server {
    pub fn bind(addr: impl ToSocketAddrs, config: Config) -> io::Result<Self> {
        Self::from_listener(TcpListener::bind(addr)?, config)
    }

    pub fn from_listener(listener: TcpListener, config: Config) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            config,
            events: Events {
                stop: ShutdownHandle::default(),
                tx: None,
            },
            #[cfg(feature = "tls")]
            tls: None,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.events.stop.clone()
    }

    /// Attach a bounded channel. A slow or departed consumer loses events
    /// without blocking acceptance or shutdown. Surviving connections keep
    /// senders alive. Without a channel, per-connection diagnostics are off.
    #[must_use]
    pub fn with_events(mut self, tx: mpsc::SyncSender<ListenerEvent>) -> Self {
        self.events.tx = Some(tx);
        self
    }

    /// Serve HTTPS. The handshake takes an admission slot and runs on the
    /// connection's thread within [`Config::handshake_timeout`]. Keep a clone
    /// of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_tls(mut self, acceptor: crate::tls::Acceptor) -> Self {
        self.tls = Some(acceptor);
        self
    }

    /// Serve until stopped. Returns the number of workers still registered
    /// at drain expiry. Blocking application code cannot be preempted.
    /// Use the shutdown handle to wait even after a fatal listener error.
    pub fn serve<H, F>(self, handler: H) -> io::Result<usize>
    where
        H: Fn(&RequestHead<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
    {
        self.config.validate_simple()?;
        self.serve_with_context(move |head, _| simple(handler(head)))
    }

    /// Like [serve](Self::serve), with cancellation and connection identity.
    /// Call [Context::check] during work and [Context::wait] for queued work.
    pub fn serve_with_context<H, F>(self, handler: H) -> io::Result<usize>
    where
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, BodyError>, &Context<'_>) -> Result<Response, Cancelled>,
    {
        let stop = self.shutdown_handle();
        let _guard = Guard(stop.clone());
        let config = self.config;
        #[cfg(feature = "tls")]
        let tls = self.tls.clone();
        let result = self.accept(move |slot, start| {
            let driver = Driver::new(config, start, Some(slot), &Instant::now);
            #[cfg(feature = "tls")]
            if let Some(acceptor) = &tls {
                return driver.secure(acceptor, &handler);
            }
            let result = driver.drive(&mut slot.socket(), &handler);
            if let Err(error) = result {
                driver.failure(slot.phase.get(), error);
            }
        });
        stop.shutdown();
        drop(self);
        let start = stop.lock().stopped.expect("stopped");
        let survivors = stop.wait_until(Deadline::new(start, config.drain_timeout), true);
        stop.abort();
        result.map(|()| survivors)
    }

    fn encrypted(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        false
    }

    fn accept(&self, run: impl Fn(&Slot, Instant) + Send + Sync + 'static) -> io::Result<()> {
        let run = Arc::new(run);
        let stop = &self.events.stop;
        let mut id = 0u64;
        let tls = self.encrypted();
        let mut retrying = false;
        while stop.lock().stopped.is_none() {
            let (stream, peer) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    stop.pause(Duration::from_millis(5));
                    continue;
                }
                Err(error) if retryable_accept(&error) => {
                    if !retrying {
                        self.events.emit(ListenerEvent::AcceptRetry(error));
                    }
                    retrying = true;
                    stop.pause(self.config.accept_retry);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let start = Instant::now();
            retrying = false;
            id = id.wrapping_add(1);
            let socket = Arc::new(stream);
            {
                let mut state = stop.lock();
                if state.stopped.is_some() {
                    break;
                }
                if state.active.len() >= self.config.max_connections {
                    let total = stop
                        .0
                        .rejected
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1);
                    self.events
                        .emit(ListenerEvent::Rejected { id, peer, total });
                    continue;
                }
                state.active.insert(
                    id,
                    Entry {
                        socket: socket.clone(),
                        reading_head: true,
                        tls,
                    },
                );
            }
            let slot = Slot {
                id,
                socket: Some(socket),
                events: self.events.clone(),
                phase: Cell::new(Phase::Setup),
            };
            if let Err(error) = slot
                .socket()
                .set_nonblocking(false)
                .and_then(|()| slot.socket().set_nodelay(true))
            {
                drop(slot);
                self.backoff(id, Phase::Setup, error);
                continue;
            }
            let worker = run.clone();
            if let Err(error) =
                thread::Builder::new()
                    .name("straumr-http".into())
                    .spawn(move || {
                        // Drop application state before releasing registration on unwind too.
                        let slot = slot;
                        let worker = worker;
                        worker(&slot, start);
                    })
            {
                self.backoff(id, Phase::Spawn, error);
            }
        }
        Ok(())
    }

    fn backoff(&self, id: u64, phase: Phase, error: io::Error) {
        self.events
            .emit(ListenerEvent::Failure { id, phase, error });
        self.events.stop.pause(self.config.accept_retry);
    }
}

pub(crate) fn retryable_accept(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    if matches!(
        error.kind(),
        Interrupted
            | ConnectionAborted
            | ConnectionReset
            | OutOfMemory
            | NetworkDown
            | NetworkUnreachable
            | HostUnreachable
    ) {
        return true;
    }
    let Some(code) = error.raw_os_error() else {
        return false;
    };
    // Linux pending network errors include ENONET (64) and ENOPROTOOPT
    // (92) on asm-generic targets, in addition to descriptor/buffer pressure.
    if cfg!(any(target_os = "linux", target_os = "android")) {
        matches!(
            code,
            23 | 24 | 64 | 71 | 92 | 95 | 100 | 101 | 105 | 112 | 113
        )
    } else if cfg!(windows) {
        matches!(
            code,
            10024 | 10050 | 10051 | 10053 | 10054 | 10055 | 10064 | 10065
        )
    } else {
        cfg!(unix) && matches!(code, 23 | 24 | 55)
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_retries_pending_errors_and_resource_pressure() {
    for code in [
        4, 23, 24, 103, 104, 71, 100, 92, 112, 64, 113, 95, 101, 105, 12,
    ] {
        assert!(
            retryable_accept(&io::Error::from_raw_os_error(code)),
            "{code}"
        );
    }
    for code in [9, 22, 88] {
        assert!(!retryable_accept(&io::Error::from_raw_os_error(code)));
    }
}
