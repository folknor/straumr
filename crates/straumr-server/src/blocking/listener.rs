//! Registration and request admission share the shutdown lock. No application
//! code executes under it, including on failed spawn and worker unwind.

use super::endpoint::{Endpoint, Security, Source};
use super::*;
use crate::{
    Peer,
    admission::{AdmissionQueue, idle_victims},
    time::MAX_WAIT,
};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError,
    atomic::{AtomicU64, Ordering},
};

pub use straumr_diagnostics::ServerPhase as Phase;

/// Why an operation failed, independently of its transport error details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureCause {
    Timeout,
    Malformed(crate::PeerError),
    Cancelled(Cancelled),
    Transport,
    Limit,
    Internal,
}

impl FailureCause {
    fn classify(phase: Phase, error: &io::Error) -> Self {
        if let Some(reason) = error.get_ref().and_then(|e| e.downcast_ref::<Cancelled>()) {
            return Self::Cancelled(*reason);
        }
        if let Some(e) = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::PeerError>())
        {
            return if matches!(phase, Phase::Head | Phase::Body) {
                Self::Malformed(*e)
            } else {
                Self::Internal
            };
        }
        if error
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::UsageError>())
            .is_some()
            || error
                .get_ref()
                .is_some_and(|e| e.is::<BufferedFinalRequired>() || e.is::<crate::HandoffRefused>())
        {
            return Self::Internal;
        }
        if phase == Phase::Handler {
            // The application's own error, whatever its kind.
            Self::Internal
        } else if error.kind() == io::ErrorKind::TimedOut {
            // Diagnostics include socket timeouts. Use exchange::phase_timeout
            // to decide whether a read error permits a 408, since the socket
            // itself may be dead.
            Self::Timeout
        } else {
            Self::Transport
        }
    }
}

/// Best-effort diagnostics. IDs start at one and include rejected accepts.
#[derive(Debug)]
pub enum ListenerEvent {
    Rejected {
        id: u64,
        peer: Peer,
        total: u64,
    },
    /// Once per listener and streak until a successful accept.
    AcceptRetry(io::Error),
    Failure {
        id: u64,
        peer: Peer,
        listener: usize,
        phase: Phase,
        cause: FailureCause,
        error: io::Error,
    },
    Panicked {
        id: u64,
        peer: Peer,
        listener: usize,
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
    socket: Endpoint,
    reading_head: bool,
    /// Between two requests since then, so it may make room for another peer.
    idle: Option<Instant>,
    evicted: bool,
    /// This server has shut both sides of the socket.
    shut: bool,
}
impl Entry {
    fn wake(&mut self, force: bool) {
        self.shut |= self.socket.wake(force);
    }
}

#[cfg(unix)]
type AcceptWake = std::os::unix::net::UnixDatagram;
#[cfg(windows)]
type AcceptWake = TcpStream;

#[derive(Default)]
struct Shared {
    state: Mutex<Registry>,
    clock: OnceLock<fn() -> Instant>,
    changed: Condvar,
    rejected: AtomicU64,
    dropped: AtomicU64,
    #[cfg(any(unix, windows))]
    accept_wake: Mutex<Option<AcceptWake>>,
    /// Told of every stop, outside the registry lock.
    #[cfg(feature = "web")]
    on_stop: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Told of every eviction by connection id, outside the registry lock.
    /// A shut socket wakes no readiness wait on Windows, so a connection
    /// parked there has to be handed back by the one who parked it.
    #[cfg(feature = "web")]
    on_evict: Mutex<Option<EvictHook>>,
}

#[cfg(feature = "web")]
type EvictHook = Arc<dyn Fn(u64) + Send + Sync>;

/// May outlive the server, including after a fatal accept error.
#[derive(Clone, Default)]
pub struct ShutdownHandle(Arc<Shared>);

impl ShutdownHandle {
    pub(crate) fn with_clock(clock: fn() -> Instant) -> Self {
        Self(Arc::new(Shared {
            clock: OnceLock::from(clock),
            ..Shared::default()
        }))
    }

    pub(crate) fn now(&self) -> Instant {
        self.0.clock.get().copied().unwrap_or(Instant::now)()
    }

    #[cfg(feature = "web")]
    pub(crate) fn initialize_clock(&self, clock: fn() -> Instant) {
        let _configured = self.0.clock.get_or_init(|| clock);
    }

    #[cfg(any(unix, windows))]
    fn wake_accept(&self) {
        if let Some(socket) = self
            .0
            .accept_wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            // A full queue already has a readable wakeup.
            #[cfg(unix)]
            drop(socket.send(&[0]));
            #[cfg(windows)]
            {
                let mut writer = socket;
                drop(writer.write(&[0]));
            }
        }
    }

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

    fn stop(&self, force: bool) -> Instant {
        let mut state = self.lock();
        if let Some(start) = state.stopped
            && (state.forced || !force)
        {
            return start;
        }
        let start = *state.stopped.get_or_insert_with(|| self.now());
        state.forced = force;
        for entry in state.active.values_mut() {
            if force || entry.reading_head {
                entry.wake(force);
            }
        }
        self.0.changed.notify_all();
        drop(state);
        #[cfg(any(unix, windows))]
        self.wake_accept();
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerStopping { forced: force });
        #[cfg(feature = "web")]
        {
            let hook = self
                .0
                .on_stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        start
    }

    /// Run `hook` on every stop, after the sockets have been woken.
    #[cfg(feature = "web")]
    pub(crate) fn on_stop(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .0
            .on_stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hook));
    }

    /// Run `hook` with the id of every evicted connection, after its socket
    /// has been woken.
    #[cfg(feature = "web")]
    pub(crate) fn on_evict(&self, hook: impl Fn(u64) + Send + Sync + 'static) {
        *self
            .0
            .on_evict
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hook));
    }

    fn evict(&self, waiting: &AdmissionQueue<Waiting>, limit: usize) -> usize {
        let mut state = self.lock();
        let wanted = waiting.evict_wanted(limit.saturating_sub(state.active.len()));
        let evicted = idle_victims(
            state.active.iter().map(|(&id, e)| (id, e.idle, e.evicted)),
            wanted,
        );
        for id in &evicted {
            let entry = state
                .active
                .get_mut(id)
                .expect("selected under registry lock");
            entry.evicted = true;
            entry.wake(false);
        }
        drop(state);
        #[cfg(feature = "web")]
        {
            let hook = self
                .0
                .on_evict
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                for &id in &evicted {
                    hook(id);
                }
            }
        }
        evicted.len()
    }

    /// When a stop ends the connections that are left `drain` for the rest of
    /// their work. Never while there is none.
    pub(crate) fn end(&self, drain: Duration) -> Result<Deadline, Cancelled> {
        let state = self.lock();
        if state.forced {
            return Err(Cancelled::Forced);
        }
        Ok(state
            .stopped
            .map_or(Deadline::NEVER, |start| Deadline::after(start, drain)))
    }

    /// Whether the server stops or wants this connection's place for another.
    /// A connection that reads a head has been woken for that.
    pub(crate) fn woken(&self, id: u64) -> bool {
        let state = self.lock();
        state.stopped.is_some() || state.active.get(&id).is_some_and(|e| e.evicted)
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
        self.wait_until(Deadline::after(self.now(), timeout), false)
    }

    fn wait_until(&self, deadline: Deadline, draining: bool) -> usize {
        let mut state = self.lock();
        while !state.active.is_empty() && !(draining && state.forced) {
            let left = deadline.left(self.now());
            if left.is_zero() {
                break;
            }
            state = self
                .0
                .changed
                .wait_timeout(state, left.min(MAX_WAIT))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        state.active.len()
    }

    /// Sleep until a stop, `delay` or a day at most.
    fn pause(&self, delay: Duration) {
        let _wait = self
            .0
            .changed
            .wait_timeout_while(self.lock(), delay.min(MAX_WAIT), |s| s.stopped.is_none())
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Lets application code watch for a stop, without the means to cause one.
#[derive(Clone)]
pub struct StopToken(ShutdownHandle);

impl StopToken {
    #[cfg(feature = "web")]
    pub(crate) fn new(stop: ShutdownHandle) -> Self {
        Self(stop)
    }
    pub fn stopping(&self) -> bool {
        self.0.lock().stopped.is_some()
    }
    /// Sleep for `timeout`, or less when the server stops. True once it does.
    pub fn wait(&self, timeout: Duration) -> bool {
        let end = Deadline::after(self.0.now(), timeout);
        loop {
            let left = end.left(self.0.now());
            if left.is_zero() || self.stopping() {
                return self.stopping();
            }
            self.0.pause(left);
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Events {
    pub stop: ShutdownHandle,
    pub tx: Option<mpsc::SyncSender<ListenerEvent>>,
}

impl Events {
    fn emit(&self, event: ListenerEvent) {
        use straumr_diagnostics::Event;
        straumr_diagnostics::report!(match &event {
            ListenerEvent::Rejected { id, .. } => {
                Event::ServerRejected { id: *id }
            }
            ListenerEvent::AcceptRetry(error) => Event::ServerAcceptRetry { kind: error.kind() },
            ListenerEvent::Failure {
                id,
                listener,
                phase,
                error,
                ..
            } => Event::ServerFailed {
                id: *id,
                listener: *listener,
                phase: *phase,
                kind: error.kind(),
            },
            ListenerEvent::Panicked {
                id,
                listener,
                phase,
                ..
            } => Event::ServerPanicked {
                id: *id,
                listener: *listener,
                phase: *phase
            },
            ListenerEvent::LingerLimit { id } => Event::ServerLingerLimit { id: *id },
        });
        if let Some(tx) = &self.tx
            && tx.try_send(event).is_err()
        {
            self.stop.0.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// One registered connection, until the last holder drops it.
pub(crate) struct Slot {
    pub id: u64,
    peer: Peer,
    listener: usize,
    events: Events,
    socket: Endpoint,
    // Fields drop in declaration order. Release admission after dropping the
    // worker's socket reference.
    _registration: Registration,
    phase: Mutex<Phase>,
}

impl Slot {
    fn stop(&self) -> &ShutdownHandle {
        &self.events.stop
    }

    pub fn socket(&self) -> &Endpoint {
        &self.socket
    }
    #[cfg(feature = "tls")]
    pub fn tcp(&self) -> Option<Arc<TcpStream>> {
        match self.socket() {
            Endpoint::Tcp(socket, _) => Some(std::sync::Arc::<_>::clone(socket)),
            #[cfg(unix)]
            Endpoint::Unix(_) => None,
        }
    }
    pub fn phase(&self, phase: Phase) {
        *self.phase.lock().unwrap_or_else(PoisonError::into_inner) = phase;
    }
    pub fn current(&self) -> Phase {
        *self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn upload_failure(&self, failure: &BodyError) {
        self.emit(ListenerEvent::Failure {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            phase: Phase::Body,
            cause: failure.cause(),
            error: failure.error(),
        });
    }
    pub fn failure(&self, phase: Phase, error: io::Error) {
        self.emit(ListenerEvent::Failure {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            phase,
            cause: FailureCause::classify(phase, &error),
            error,
        });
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
        let Some(entry) = state.active.get_mut(&self.id) else {
            return false;
        };
        if entry.evicted {
            return false;
        }
        entry.reading_head = reading_head;
        entry.idle = None;
        true
    }

    /// The connection is about to close by itself, so from here on nobody
    /// makes it do so but by force. Whether that has happened already: there
    /// is nothing left to shut then, and macOS makes an error of trying.
    pub fn closing(&self) -> bool {
        let mut state = self.stop().lock();
        state.active.get_mut(&self.id).is_some_and(|entry| {
            entry.reading_head = false;
            entry.idle = None;
            entry.shut
        })
    }

    /// Between requests, `since` then, a connection can be evicted.
    pub fn idle(&self, since: Option<Instant>) {
        let mut state = self.stop().lock();
        if let Some(entry) = state.active.get_mut(&self.id) {
            entry.idle = since;
        }
        drop(state);
        #[cfg(any(unix, windows))]
        if since.is_some() {
            self.stop().wake_accept();
        }
    }

    pub fn reading_head(&self) -> bool {
        self.stop()
            .lock()
            .active
            .get(&self.id)
            .is_some_and(|entry| entry.reading_head)
    }

    /// Whether another peer is to have the place. That peer waits for it.
    #[cfg(feature = "tls")]
    pub fn evicted(&self) -> bool {
        let state = self.stop().lock();
        state.active.get(&self.id).is_some_and(|e| e.evicted)
    }

    /// Whether the server stops or wants the place for another peer. If it
    /// reads a head, it has been woken for that.
    pub fn woken(&self) -> bool {
        self.stop().woken(self.id)
    }
    /// The handle to ask [`ShutdownHandle::woken`] once the slot may belong to
    /// another thread. Holding on to the slot itself would keep it taken, and
    /// could hide a panic over there from its last owner.
    #[cfg(feature = "web")]
    pub fn handle(&self) -> ShutdownHandle {
        self.stop().clone()
    }

    pub fn stopping(&self) -> bool {
        self.stop().lock().stopped.is_some()
    }

    pub fn remaining(&self, drain: Duration) -> Result<Duration, Cancelled> {
        let end = self.stop().end(drain)?;
        crate::time::left(end, self.stop().now()).map_err(|_| Cancelled::DrainExpired)
    }
}

/// What becomes of a registered connection, without a listener to do it.
#[cfg(all(test, feature = "tls"))]
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fate {
    Stopped,
    Evicted,
    Forced,
}
#[cfg(all(test, feature = "tls"))]
impl Slot {
    pub fn register(socket: Endpoint, reading_head: bool) -> Self {
        let events = Events::default();
        let entry = Entry {
            socket: socket.clone(),
            reading_head,
            idle: None,
            evicted: false,
            shut: false,
        };
        events.stop.lock().active.insert(1, entry);
        Self {
            id: 1,
            peer: Peer::InProcess,
            listener: 0,
            socket,
            _registration: Registration {
                id: 1,
                stop: events.stop.clone(),
            },
            events,
            phase: Mutex::new(Phase::Setup),
        }
    }
    pub fn meet(&self, fate: Fate) {
        match fate {
            Fate::Stopped => self.stop().shutdown(),
            Fate::Forced => self.stop().abort(),
            Fate::Evicted => {
                let mut state = self.stop().lock();
                let entry = state.active.get_mut(&self.id).unwrap();
                entry.evicted = true;
                entry.wake(false);
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.emit(ListenerEvent::Panicked {
                id: self.id,
                peer: self.peer,
                listener: self.listener,
                phase: self.current(),
            });
        }
    }
}

/// A live slot owns its registry entry until all workers drop their references.
struct Registration {
    id: u64,
    stop: ShutdownHandle,
}

impl Drop for Registration {
    fn drop(&mut self) {
        // Closing the socket is none of the registry's business.
        let entry = self.stop.lock().active.remove(&self.id);
        drop(entry);
        self.stop.0.changed.notify_all();
        #[cfg(any(unix, windows))]
        self.stop.wake_accept();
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
    security: Security,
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
                stop: ShutdownHandle::with_clock(config.transport.clocks.monotonic),
                ..Events::default()
            },
            security: Security::Plain,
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
    /// connection's thread within [`crate::Admission::handshake_timeout`]. Keep a clone
    /// of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_tls(mut self, acceptor: crate::tls::Acceptor) -> Self {
        self.security = Security::Tls(acceptor);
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
        if self.config.cancel_on_disconnect && self.config.exchange.keep_alive {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "disconnect monitoring requires a single exchange",
            ));
        }
        let (listen, config) = self.into_listener();
        listen.serve(move |slot, origin| {
            let mut driver = Driver::new(config, origin.start, Some(slot));
            match Transport::open(&driver.io, slot, config.admission.handshake_timeout) {
                Ok(stream) => {
                    driver.transport = Some(stream);
                    let mut stream = driver.transport.as_ref().expect("installed above");
                    if let Err(error) = driver.drive(&mut stream, &handler) {
                        slot.failure(slot.current(), error);
                    }
                }
                Err(error) if !slot.stopping() => slot.failure(slot.current(), error),
                Err(_) => {}
            }
            || {}
        })
    }

    pub(crate) fn into_listener(self) -> (Listen, Config) {
        let config = self.config;
        let listen = Listen {
            sources: vec![Source::Tcp(self.listener, self.security)],
            events: self.events,
            transport: config.transport,
            admission: config.admission,
        };
        (listen, config)
    }
}

/// Where a connection came from.
#[cfg_attr(not(feature = "web"), allow(dead_code))]
pub(crate) struct Origin {
    /// Index of the listener.
    pub source: usize,
    pub peer: Peer,
    pub start: Instant,
}

struct Waiting {
    id: u64,
    socket: Endpoint,
    origin: Origin,
}

/// The accept loop of both blocking servers. One registry covers all sources,
/// so they share the admission limit, the IDs and the drain.
pub(crate) struct Listen {
    pub sources: Vec<Source>,
    pub events: Events,
    pub transport: crate::TransportConfig,
    pub admission: crate::Admission,
}

impl Listen {
    /// Run until stopped, then drain. Returns the connections left over.
    /// Each connection gets a thread for `run` and then for what that returns,
    /// which may take the slot along to other threads: this one has let go of
    /// it by then. The last to hold it reports a panic, so nobody else may.
    pub fn serve<N: FnOnce()>(
        self,
        run: impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static,
    ) -> io::Result<usize> {
        let stop = self.events.stop.clone();
        let _guard = Guard(stop.clone());
        let drain = self.admission.drain_timeout;
        let result = self.accept(run);
        #[cfg(any(unix, windows))]
        drop(
            stop.0
                .accept_wake
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let start = stop.stop(false);
        drop(self);
        let survivors = stop.wait_until(Deadline::after(start, drain), true);
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerDrained { survivors });
        stop.abort();
        result.map(|()| survivors)
    }

    fn accept<N: FnOnce()>(
        &self,
        run: impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static,
    ) -> io::Result<()> {
        let mut waiting = AdmissionQueue::new(self.admission, self.transport.connection_timeout);
        let result = self.accept_loop(&Arc::new(run), &mut waiting);
        for peer in waiting.drain() {
            self.reject(peer.id, peer.origin.peer);
        }
        result
    }

    fn accept_loop<N: FnOnce()>(
        &self,
        run: &Arc<impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static>,
        waiting: &mut AdmissionQueue<Waiting>,
    ) -> io::Result<()> {
        for bound in &self.sources {
            bound.prepare()?;
        }
        let stop = &self.events.stop;
        let mut id = 0u64;
        let mut retries = vec![crate::admission::AcceptBackoff::default(); self.sources.len()];
        #[cfg(any(unix, windows))]
        let (wake, mut fds) = {
            #[cfg(unix)]
            let (wake, notify) = AcceptWake::pair()?;
            #[cfg(windows)]
            let (wake, notify) = crate::blocking::endpoint::wake_pair()?;
            wake.set_nonblocking(true)?;
            notify.set_nonblocking(true)?;
            *stop
                .0
                .accept_wake
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(notify);
            (wake, Vec::with_capacity(self.sources.len() + 1))
        };
        while stop.lock().stopped.is_none() {
            loop {
                // Counted first: that may wait for a lock, and nobody whose
                // time is up meanwhile may be let in.
                let free = self.admission.max_connections.saturating_sub(stop.active());
                for peer in waiting.expire(stop.now()) {
                    self.reject(peer.id, peer.origin.peer);
                }
                let Some(peer) = waiting.admit(free) else {
                    break;
                };
                // Only this loop adds slots. Workers can only release them.
                let blocked = self.admit(peer, run, waiting);
                debug_assert!(blocked.is_none());
            }
            let count = stop.evict(waiting, self.admission.max_connections);
            if count != 0 {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerIdleEvicted {
                    count
                });
            }
            let mut quiet = true;
            // One peer from each listener in turn, so none starves another.
            for (source, (bound, retry)) in self.sources.iter().zip(&mut retries).enumerate() {
                if retry.remaining(stop.now()).is_some() {
                    continue;
                }
                let (socket, peer) = match bound.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) if retryable_accept(&error) => {
                        if retry.fail(stop.now(), self.admission.accept_retry) {
                            self.events.emit(ListenerEvent::AcceptRetry(error));
                        }
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                quiet = false;
                *retry = crate::admission::AcceptBackoff::default();
                id = id.wrapping_add(1);
                let origin = Origin {
                    source,
                    peer,
                    start: stop.now(),
                };
                let origin_start = origin.start;
                let mut next = Some(Waiting { id, socket, origin });
                if waiting.is_empty() {
                    next = next.and_then(|peer| self.admit(peer, run, waiting));
                }
                if let Some(next) = next
                    && waiting.push(origin_start, next).is_err()
                {
                    self.reject(id, peer);
                }
            }
            if quiet {
                #[cfg(not(any(unix, windows)))]
                self.pause(self.admission.accept_poll_interval.get(), waiting);
                #[cfg(any(unix, windows))]
                {
                    let now = stop.now();
                    let wait = waiting.next_deadline(now);
                    let backoff = retries
                        .iter()
                        .filter_map(|retry| retry.remaining(now))
                        .min();
                    let timeout = wait.into_iter().chain(backoff).min();
                    let ready_sources = self
                        .sources
                        .iter()
                        .zip(&retries)
                        .filter(|(_, retry)| retry.remaining(now).is_none())
                        .map(|(bound, _)| bound);
                    fds.clear();
                    use rustix::event::{PollFd, PollFlags, poll};
                    fds.push(PollFd::new(&wake, PollFlags::IN));
                    fds.extend(ready_sources.map(Source::poll_fd));
                    let timeout = timeout.map(super::endpoint::timespec);
                    match poll(&mut fds, timeout.as_ref()) {
                        Ok(_) | Err(rustix::io::Errno::INTR) => {}
                        Err(error) => {
                            let error = io::Error::from(error);
                            straumr_diagnostics::report!(
                                straumr_diagnostics::Event::ServerPollWaitFailed {
                                    kind: error.kind(),
                                }
                            );
                            return Err(error);
                        }
                    }
                    let mut events = [0; 64];
                    // Consume a bounded batch so churn cannot delay accepting.
                    for _ in 0..64 {
                        #[cfg(unix)]
                        let event = wake.recv(&mut events);
                        #[cfg(windows)]
                        let event = (&wake).read(&mut events);
                        if !matches!(event, Ok(n) if n > 0) {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Pause the accept loop, but not past the end of anybody's wait.
    fn pause(&self, delay: Duration, waiting: &AdmissionQueue<Waiting>) {
        let stop = &self.events.stop;
        let delay = waiting
            .next_deadline(stop.now())
            .map_or(delay, |left| left.min(delay));
        stop.pause(delay);
    }

    fn reject(&self, id: u64, peer: Peer) {
        let rejected = &self.events.stop.0.rejected;
        let total = rejected.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        self.events
            .emit(ListenerEvent::Rejected { id, peer, total });
    }

    /// Start a connection. Hands the peer back while there is no slot.
    fn admit<N: FnOnce()>(
        &self,
        peer: Waiting,
        run: &Arc<impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static>,
        waiting: &AdmissionQueue<Waiting>,
    ) -> Option<Waiting> {
        {
            let mut state = self.events.stop.lock();
            if state.stopped.is_some() {
                drop(state);
                self.reject(peer.id, peer.origin.peer);
                return None;
            }
            if state.active.len() >= self.admission.max_connections {
                return Some(peer);
            }
            state.active.insert(
                peer.id,
                Entry {
                    socket: peer.socket.clone(),
                    reading_head: true,
                    idle: None,
                    evicted: false,
                    shut: false,
                },
            );
        }
        let Waiting { id, socket, origin } = peer;
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerAccepted {
            id,
            listener: origin.source
        });
        let slot = Slot {
            id,
            peer: origin.peer,
            listener: origin.source,
            socket,
            _registration: Registration {
                id,
                stop: self.events.stop.clone(),
            },
            events: self.events.clone(),
            phase: Mutex::new(Phase::Setup),
        };
        let transport = &self.transport;
        if let Err(error) = slot.socket().setup(transport.tcp, transport.write_timeout) {
            // It fails on macOS once both sides are shut: the peer reset the
            // connection, or a stop came first. That is no reason to keep
            // everybody else waiting, and costs one accepted peer each time.
            if !slot.closing() {
                slot.failure(Phase::Setup, error);
            }
            return None;
        }
        let peer = origin.peer;
        let listener = origin.source;
        let worker = Arc::clone(run);
        let spawned = crate::spawn_named("straumr-conn", move || {
            // Drop application state before releasing registration on unwind too.
            let slot = Arc::new(slot);
            let worker = worker;
            let then = worker(&slot, origin);
            drop(worker);
            drop(slot);
            then();
        });
        if let Err(error) = spawned {
            self.events.emit(ListenerEvent::Failure {
                id,
                peer,
                listener,
                phase: Phase::Spawn,
                cause: FailureCause::Internal,
                error,
            });
            self.pause(self.admission.accept_retry, waiting);
        }
        None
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
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        let errno = Errno::from_io_error(error);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if matches!(
            errno,
            Some(
                Errno::NONET
                    | Errno::PROTO
                    | Errno::NOPROTOOPT
                    | Errno::OPNOTSUPP
                    | Errno::HOSTDOWN
            )
        ) {
            return true;
        }
        matches!(errno, Some(Errno::NFILE | Errno::MFILE | Errno::NOBUFS))
    }
    #[cfg(windows)]
    {
        // Winsock values are defined uniformly across Windows architectures.
        matches!(
            error.raw_os_error(),
            Some(10024 | 10050 | 10051 | 10053 | 10054 | 10055 | 10064 | 10065)
        )
    }
    #[cfg(not(any(unix, windows)))]
    false
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_retries_pending_errors_and_resource_pressure() {
    use rustix::io::Errno;
    for errno in [
        Errno::INTR,
        Errno::NFILE,
        Errno::MFILE,
        Errno::CONNABORTED,
        Errno::CONNRESET,
        Errno::PROTO,
        Errno::NETDOWN,
        Errno::NOPROTOOPT,
        Errno::HOSTDOWN,
        Errno::NONET,
        Errno::HOSTUNREACH,
        Errno::OPNOTSUPP,
        Errno::NETUNREACH,
        Errno::NOBUFS,
        Errno::NOMEM,
    ] {
        assert!(retryable_accept(&errno.into()), "{errno}");
    }
    for errno in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK] {
        assert!(!retryable_accept(&errno.into()));
    }
}
