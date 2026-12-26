//! Registration and request admission share the shutdown lock. No application
//! code executes under it, including on failed spawn and worker unwind.

use super::endpoint::{Bell, Endpoint, Security, Source};
use super::*;
use crate::{
    ListenerError, ListenerEvent, Peer,
    admission::{AdmissionQueue, Demand, Places, Stage},
    events::Counts,
};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError,
    atomic::{AtomicBool, Ordering},
};

struct Registry {
    places: Places<Entry>,
    /// What a stop leaves the connections, once the server serves.
    drain: Duration,
    stop: Stop,
}

#[derive(Clone, Copy)]
enum Stop {
    No,
    /// Stopped before configuration. No connection could have registered,
    /// and none can register now, so there is no drain deadline.
    BeforeStart,
    /// Since then.
    Draining(Instant),
    /// Whatever is left is cut off, for the `reason` that came first: nobody
    /// is told of another one. Whoever finds that the drain time has ended
    /// says so here. The sockets are shut in a step of their own, `cut`, for
    /// it may be found under other locks.
    Over {
        reason: Reason,
        cut: bool,
    },
}

#[derive(Clone, Copy)]
enum Reason {
    Expired,
    Forced,
}
impl From<Reason> for Cancelled {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Expired => Self::DrainExpired,
            Reason::Forced => Self::Forced,
        }
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            places: Places::default(),
            drain: crate::Admission::default().drain_timeout,
            stop: Stop::No,
        }
    }
}

impl Registry {
    fn stopped(&self) -> bool {
        !matches!(self.stop, Stop::No)
    }

    /// When the connections that are left have to end, or why they had to.
    /// Never while there is no stop. This looks at no clock.
    fn deadline(&self) -> Result<Deadline, Cancelled> {
        match self.stop {
            Stop::No | Stop::BeforeStart => Ok(Deadline::NEVER),
            Stop::Draining(start) => Ok(Deadline::after(start, self.drain)),
            Stop::Over { reason, .. } => Err(reason.into()),
        }
    }

    /// The same at `now`. An abort that has come since the clock was asked
    /// counts, and not a time that ended after it.
    fn check(&mut self, now: Instant) -> Result<Deadline, Cancelled> {
        let end = self.deadline()?;
        if end.passed(now) {
            let reason = Reason::Expired;
            self.stop = Stop::Over { reason, cut: false };
            return Err(reason.into());
        }
        Ok(end)
    }
}

struct Entry {
    socket: Endpoint,
    reading_head: bool,
    /// The connection says goodbye itself, and is told that it has to by the
    /// poller. Only force shuts its socket.
    #[cfg(feature = "web")]
    polite: bool,
    /// This server has shut both sides of the socket.
    shut: bool,
}
impl Entry {
    fn wake(&mut self, force: bool) {
        #[cfg(feature = "web")]
        if self.polite && !force {
            return;
        }
        self.shut |= self.socket.wake(force);
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<Registry>,
    clock: OnceLock<fn() -> Instant>,
    changed: Condvar,
    counts: Arc<Counts>,
    accept_wake: Mutex<Option<Arc<Bell>>>,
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
#[derive(Clone)]
pub struct ShutdownHandle(Arc<Shared>);

impl ShutdownHandle {
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        let stop = Self(Arc::default());
        stop.configure(Instant::now, crate::Admission::default());
        stop
    }

    /// Publish the clock and both budgets before admitting anyone. The web
    /// server can hand out handles while all three are still mutable.
    pub(crate) fn configure(&self, clock: fn() -> Instant, admission: crate::Admission) {
        let mut state = self.lock();
        state.drain = admission.drain_timeout;
        state.places.grace = admission.head_grace;
        self.0.clock.set(clock).expect("listener configured twice");
    }

    pub(crate) fn now(&self) -> Instant {
        self.0.clock.get().expect("configured before admission")()
    }

    /// An untimed stop holds the lock continuously from the clock lookup
    /// through the stop, so configuration and admission cannot pass it.
    /// A configured clock can itself call back into the registry.
    fn stopping_at(&self) -> (MutexGuard<'_, Registry>, Option<Instant>) {
        let state = self.lock();
        let Some(clock) = self.0.clock.get() else {
            return (state, None);
        };
        drop(state);
        let now = clock();
        (self.lock(), Some(now))
    }

    fn wake_accept(&self) {
        if let Some(socket) = self
            .0
            .accept_wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            socket.ring();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stop admission and wake idle and partial head readers. Admitted
    /// exchanges get the drain budget measured from the first stop.
    pub fn shutdown(&self) {
        let (mut state, now) = self.stopping_at();
        if state.stopped() {
            return;
        }
        state.stop = now.map_or(Stop::BeforeStart, Stop::Draining);
        for entry in state.places.holders_mut() {
            if entry.reading_head {
                entry.wake(false);
            }
        }
        self.tell(state, false);
    }

    /// Stop immediately, cancel callbacks cooperatively and shut all sockets.
    /// What is cut off is told [`Cancelled::Forced`], unless the drain time has
    /// ended before.
    pub fn abort(&self) {
        let (mut state, now) = self.stopping_at();
        // If it has, that is what ended them. One that ends as this comes may
        // be either, but the same for everybody.
        if let Some(now) = now {
            let _end = state.check(now);
        }
        self.cut(state, Reason::Forced);
    }

    /// Shut all sockets, for `reason` if there is none yet. That is done before
    /// any code of the application runs, which the server may be unwinding over.
    fn cut(&self, mut state: MutexGuard<'_, Registry>, reason: Reason) {
        let late = state.stopped();
        let reason = match state.stop {
            Stop::Over { cut: true, .. } => return,
            Stop::Over { reason, .. } => reason,
            Stop::No | Stop::BeforeStart | Stop::Draining(_) => reason,
        };
        state.stop = Stop::Over { reason, cut: true };
        // Nobody is left to cut off, and nobody comes after a stop.
        if late && state.places.len() == 0 {
            return;
        }
        for entry in state.places.holders_mut() {
            entry.wake(true);
        }
        self.tell(state, true);
    }

    fn tell(&self, state: MutexGuard<'_, Registry>, forced: bool) {
        self.0.changed.notify_all();
        drop(state);
        self.wake_accept();
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerStopping { forced });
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

    /// Have connections make room for whoever waits at `now`. How many, and
    /// when to ask again if those are not enough.
    fn evict(&self, demand: Option<Demand>, limit: usize, now: Instant) -> (usize, Deadline) {
        let mut state = self.lock();
        if state.stopped() {
            return (0, Deadline::NEVER);
        }
        let (evicted, next) = state.places.evict(demand, limit, now);
        for &id in &evicted {
            let entry = state.places.holder_mut(id);
            entry.expect("selected under registry lock").wake(false);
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
        (evicted.len(), next)
    }

    /// Give the connections `drain` for the rest of their work after a stop,
    /// also after one that has come already.
    #[cfg(test)]
    pub(crate) fn set_drain(&self, drain: Duration) {
        self.lock().drain = drain;
    }

    /// See [`Registry::deadline`].
    #[cfg(feature = "web")]
    pub(crate) fn deadline(&self) -> Result<Deadline, Cancelled> {
        self.lock().deadline()
    }

    /// When a stop ends the connections, or why it has, and the time it is by
    /// `clock`. That is asked last, so whatever else it is held against has
    /// lost none to a wait for the lock.
    pub(crate) fn check(
        &self,
        clock: impl FnOnce() -> Instant,
    ) -> Result<(Instant, Deadline), Cancelled> {
        let end = self.lock().deadline()?;
        let now = clock();
        if !end.passed(now) {
            return Ok((now, end));
        }
        // An abort may have come meanwhile. Nobody is told of the end before
        // it is the reason for everybody.
        let mut state = self.lock();
        let first = matches!(state.stop, Stop::Draining(_));
        let end = state.check(now);
        if first && end.is_err() {
            // The listener has yet to shut the sockets, and may think it has
            // time.
            self.0.changed.notify_all();
        }
        end.map(|end| (now, end))
    }

    /// Whether the server stops or wants this connection's place for another.
    /// A connection that reads a head has been woken for that.
    pub(crate) fn woken(&self, id: u64) -> bool {
        let state = self.lock();
        state.stopped() || state.places.evicted(id)
    }

    pub fn active(&self) -> usize {
        self.lock().places.len()
    }
    pub fn rejected(&self) -> u64 {
        self.0.counts.rejected.load(Ordering::Relaxed)
    }
    /// The requests that there was no room for, see [`ListenerEvent::Refused`]. They are
    /// counted without a channel too.
    #[cfg(feature = "web")]
    pub fn refused(&self) -> u64 {
        self.0.counts.refused.load(Ordering::Relaxed)
    }
    /// Events that the channel of
    /// [`Server::with_events`] had no room or no receiver for.
    pub fn dropped_events(&self) -> u64 {
        self.0.counts.dropped.load(Ordering::Relaxed)
    }

    /// Wait without stopping. Returns remaining registered connections.
    /// Zero is final only after stop. A handler counts itself, so wait from
    /// outside handlers. Application-owned worker threads need their own join.
    pub fn wait(&self, timeout: Duration) -> usize {
        let Some(clock) = self.0.clock.get() else {
            // Registration cannot begin until the clock is published.
            return 0;
        };
        let deadline = Deadline::after(clock(), timeout);
        loop {
            let left = deadline.left(self.now());
            let state = self.lock();
            if state.places.len() == 0 || left.is_zero() {
                return state.places.len();
            }
            self.sleep(state, left);
        }
    }

    /// Wait for the connections after a stop. How many are left once they are
    /// to be cut off.
    fn drained(&self) -> usize {
        loop {
            let now = self.now();
            let mut state = self.lock();
            let count = state.places.len();
            match state.check(now) {
                Ok(end) if count > 0 => self.sleep(state, end.left(now)),
                _ => return count,
            }
        }
    }

    /// Until something changes. Test and sleep under one lock, which is
    /// released before anybody samples the clock again.
    fn sleep(&self, state: MutexGuard<'_, Registry>, left: Duration) {
        drop(
            self.0
                .changed
                .wait_timeout(state, straumr_time::wait_step(left))
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Sleep until a stop, `delay` or a day at most.
    fn pause(&self, delay: Duration) {
        let _wait = self
            .0
            .changed
            .wait_timeout_while(self.lock(), straumr_time::wait_step(delay), |s| {
                !s.stopped()
            })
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
        self.0.lock().stopped()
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
    /// Sleep for `timeout`, or less when the server stops or `woken` is set.
    /// Whoever sets it calls [`nudge`](Self::nudge) afterwards. It can end early.
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub(crate) fn wait_or(&self, timeout: Duration, woken: &AtomicBool) {
        let ShutdownHandle(shared) = &self.0;
        let _wait = shared
            .changed
            .wait_timeout_while(self.0.lock(), straumr_time::wait_step(timeout), |state| {
                !state.stopped() && !woken.load(Ordering::Acquire)
            })
            .unwrap_or_else(PoisonError::into_inner);
    }
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub(crate) fn nudge(&self) {
        // A waiter that has just looked holds the lock until it sleeps.
        drop(self.0.lock());
        self.0.0.changed.notify_all();
    }
}

#[derive(Clone)]
pub(crate) struct Events {
    pub stop: ShutdownHandle,
    pub sink: EventSink,
}
impl Default for Events {
    fn default() -> Self {
        let stop = ShutdownHandle(Arc::default());
        let sink = EventSink::counting(Arc::clone(&stop.0.counts));
        Self { stop, sink }
    }
}

impl Events {
    /// The handle knows what is lost, and does not keep the channel open.
    pub fn with_channel(self, tx: mpsc::SyncSender<ListenerEvent>) -> Self {
        let sink = self.sink.with_channel(tx);
        Self { sink, ..self }
    }
}

/// One registered connection, until the last holder drops it.
pub(crate) struct Slot {
    pub whose: Whose,
    /// Keeps the channel open that `whose` only knows of.
    events: Events,
    socket: Endpoint,
    // Fields drop in declaration order. Release admission after dropping the
    // worker's socket reference.
    _registration: Registration,
    phase: Mutex<Phase>,
    /// A panic of this connection has been reported, or none can come.
    panicked: AtomicBool,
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
    /// Report what ended the connection.
    pub fn failure(&self, failed: Failed) {
        let current = self.current();
        if failed.phase.unwrap_or(current) == Phase::Handshake
            && failed.handshake_interrupted(self.stopping())
        {
            return;
        }
        self.whose.failure(current, failed);
    }
    /// Report a panic, once: whoever unwinds may not be the last to hold this.
    pub fn panicked(&self, phase: Phase) {
        if !self.panicked.swap(true, Ordering::Relaxed) {
            self.whose.panicked(phase);
        }
    }

    /// A panic that drops this from here on is none of the connection's.
    #[cfg(feature = "web")]
    pub fn unwatch(&self) {
        self.panicked.store(true, Ordering::Relaxed);
    }

    // Called both before reading the next head and at dispatch, including
    // protocol refusals. Stop cannot miss the transition back to idle.
    pub fn transition(&self, reading_head: bool) -> bool {
        // The application's clock can itself ask how many slots are taken.
        let now = self.stop().now();
        let state = self.stop().lock();
        if state.stopped() {
            return false;
        }
        let stage = if reading_head {
            state.places.head(now)
        } else {
            Stage::Busy
        };
        self.enter(state, stage, Some(reading_head))
    }

    /// False if the place is another's: the connection has to close.
    fn enter(
        &self,
        mut state: MutexGuard<'_, Registry>,
        stage: Stage,
        reading_head: Option<bool>,
    ) -> bool {
        let id = self.whose.id;
        let entered = state.places.enter(id, stage);
        if entered.kept
            && let Some(reading_head) = reading_head
            && let Some(entry) = state.places.holder_mut(id)
        {
            entry.reading_head = reading_head;
        }
        drop(state);
        if entered.wake {
            self.stop().wake_accept();
        }
        entered.kept
    }

    /// The connection is about to close by itself, so from here on nobody
    /// makes it do so but by force. Whether that has happened already: there
    /// is nothing left to shut then, and macOS makes an error of trying.
    pub fn closing(&self) -> bool {
        let mut state = self.stop().lock();
        state.places.close(self.whose.id);
        state.places.holder_mut(self.whose.id).is_some_and(|entry| {
            entry.reading_head = false;
            entry.shut
        })
    }

    /// Between requests, `since` then, anybody may have the place. False if
    /// somebody has it.
    pub fn idle(&self, since: Instant) -> bool {
        self.enter(self.stop().lock(), Stage::Idle(since), None)
    }

    /// Something has come, after which the connection is idle no more. If that
    /// was too late, the next read or [`transition`](Self::transition) says so.
    pub fn resume(&self) {
        let now = self.stop().now();
        let state = self.stop().lock();
        let stage = state.places.head(now);
        let _kept = self.enter(state, stage, None);
    }

    pub fn reading_head(&self) -> bool {
        self.stop()
            .lock()
            .places
            .holder(self.whose.id)
            .is_some_and(|entry| entry.reading_head)
    }

    /// From here on the connection never waits but on the poller, and says
    /// goodbye itself if the server stops or wants the place.
    #[cfg(feature = "web")]
    pub fn never_waits(&self) {
        let mut state = self.stop().lock();
        if let Some(entry) = state.places.holder_mut(self.whose.id) {
            (entry.reading_head, entry.polite) = (false, true);
        }
    }

    /// Whether another peer is to have the place. That peer waits for it.
    #[cfg(any(feature = "tls", feature = "web"))]
    pub fn evicted(&self) -> bool {
        self.stop().lock().places.evicted(self.whose.id)
    }

    /// Whether the server stops or wants the place for another peer. If it
    /// reads a head, it has been woken for that.
    pub fn woken(&self) -> bool {
        self.stop().woken(self.whose.id)
    }
    /// The same for one that reads a head, whose socket may be shut then.
    /// Whoever sees what came of that is told so here: both happen under the
    /// lock.
    pub fn called_back(&self) -> bool {
        let (state, id) = (self.stop().lock(), self.whose.id);
        let reads = state.places.holder(id).is_some_and(|e| e.reading_head);
        reads && (state.stopped() || state.places.evicted(id))
    }
    /// The handle to ask [`ShutdownHandle::woken`] once the slot may belong to
    /// another thread. Holding on to the slot itself would keep it taken, and
    /// could hide a panic over there from its last owner.
    #[cfg(feature = "web")]
    pub fn handle(&self) -> ShutdownHandle {
        self.stop().clone()
    }

    pub fn stopping(&self) -> bool {
        self.stop().lock().stopped()
    }

    /// See [`ShutdownHandle::check`].
    pub(super) fn check(
        &self,
        clock: impl FnOnce() -> Instant,
    ) -> Result<(Instant, Deadline), Cancelled> {
        self.stop().check(clock)
    }

    #[cfg(any(feature = "tls", feature = "web"))]
    pub fn remaining(&self) -> Result<Duration, Cancelled> {
        let (now, end) = self.check(|| self.stop().now())?;
        Ok(end.left(now))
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
        let events = Events {
            stop: ShutdownHandle::detached(),
            sink: EventSink::default(),
        };
        let entry = Entry {
            socket: socket.clone(),
            reading_head,
            #[cfg(feature = "web")]
            polite: false,
            shut: false,
        };
        events.stop.lock().places.admit(1, Instant::now(), entry);
        Self {
            whose: Whose {
                id: 1,
                ..Whose::default()
            },
            panicked: AtomicBool::new(false),
            socket,
            _registration: Registration {
                id: 1,
                stop: events.stop.clone(),
            },
            events,
            phase: Mutex::new(Phase::Setup),
        }
    }
    pub fn set_drain(&self, drain: Duration) {
        self.stop().set_drain(drain);
    }
    pub fn meet(&self, fate: Fate) {
        match fate {
            Fate::Stopped => self.stop().shutdown(),
            Fate::Forced => self.stop().abort(),
            Fate::Evicted => {
                let id = self.whose.id;
                assert!(self.stop().lock().places.evict_now(id));
                self.stop()
                    .lock()
                    .places
                    .holder_mut(id)
                    .unwrap()
                    .wake(false);
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.panicked(self.current());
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
        let entry = self.stop.lock().places.remove(self.id);
        drop(entry);
        self.stop.0.changed.notify_all();
        self.stop.wake_accept();
    }
}

/// Cuts off whoever is left if the listener unwinds.
struct Guard(ShutdownHandle);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.cut(self.0.lock(), Reason::Forced);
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
        config.validate()?;
        Self::open(TcpListener::bind(addr)?, config)
    }

    pub fn from_listener(listener: TcpListener, config: Config) -> io::Result<Self> {
        config.validate()?;
        Self::open(listener, config)
    }

    fn open(listener: TcpListener, config: Config) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let events = Events::default();
        events
            .stop
            .configure(config.transport.clocks.monotonic, config.admission);
        Ok(Self {
            listener,
            config,
            events,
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
    /// senders alive. Without a channel only the process-wide diagnostics hear.
    #[must_use]
    pub fn with_events(mut self, tx: mpsc::SyncSender<ListenerEvent>) -> Self {
        self.events = self.events.with_channel(tx);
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
        // Both constructors validated the immutable listener configuration.
        let (listen, config) = self.into_listener();
        listen.serve(move |slot, origin| {
            let mut driver = Driver::new(config, origin.start, Some(slot), Whose::default());
            match Transport::open(&driver.io, slot, config.admission.handshake_timeout, false) {
                Ok(stream) => {
                    driver.transport = Some(stream);
                    let mut stream = driver.transport.as_ref().expect("installed above");
                    if let Err(failed) = driver.drive(&mut stream, &handler) {
                        slot.failure(failed);
                    }
                }
                Err(failed) => slot.failure(failed),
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
            behind: Box::new(()),
        };
        (listen, config)
    }
}

/// Where a connection came from.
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
    /// Dropped once the sources are closed, before the drain. The paths of Unix
    /// sockets for one: nobody may find one that no listener is behind.
    pub behind: Box<dyn std::any::Any + Send>,
}

impl Listen {
    /// Run until stopped, then drain. Returns the connections left over.
    /// Each connection gets a thread for `run` and then for what that returns,
    /// which may take the slot along to other threads: this one has let go of
    /// it by then. The last to hold it reports a panic, so nobody else may.
    pub fn serve<N: FnOnce()>(
        mut self,
        run: impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static,
    ) -> io::Result<usize> {
        let stop = self.events.stop.clone();
        let _guard = Guard(stop.clone());
        let result = self.accept(run);
        drop(
            stop.0
                .accept_wake
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        stop.shutdown();
        let Self {
            sources,
            events,
            behind,
            ..
        } = self;
        drop((sources, events));
        // A path is removed only if nobody listens there.
        drop(behind);
        let survivors = stop.drained();
        stop.cut(stop.lock(), Reason::Expired);
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerDrained { survivors });
        result.map(|()| survivors)
    }

    fn accept<N: FnOnce()>(
        &mut self,
        run: impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static,
    ) -> io::Result<()> {
        let mut waiting = AdmissionQueue::new(self.admission, self.transport.connection_timeout);
        let result = self.accept_loop(&Arc::new(run), &mut waiting);
        for peer in waiting.drain() {
            self.reject(peer.id, &peer.origin);
        }
        result
    }

    fn accept_loop<N: FnOnce()>(
        &mut self,
        run: &Arc<impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static>,
        waiting: &mut AdmissionQueue<Waiting>,
    ) -> io::Result<()> {
        for (source, bound) in self.sources.iter().enumerate() {
            bound
                .prepare()
                .map_err(|e| ListenerError::wrap(source, "get ready", e))?;
        }
        let stop = &self.events.stop;
        let mut id = 0u64;
        // Keep indices stable for queued peers and workers. Unix path
        // guards stay in behind until the whole set has closed.
        let mut sources: Vec<_> = std::mem::take(&mut self.sources)
            .into_iter()
            .map(|bound| Some((bound, crate::admission::AcceptBackoff::default())))
            .collect();
        let mut live = sources.len();
        let wake = {
            let wake = Arc::new(Bell::new()?);
            *stop
                .0
                .accept_wake
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&wake));
            wake
        };
        while !stop.lock().stopped() {
            loop {
                // Counted first: that may wait for a lock, and nobody whose
                // time is up meanwhile may be let in.
                let free = self.admission.max_connections.saturating_sub(stop.active());
                let Some(peer) = waiting.admit(
                    free,
                    || stop.now(),
                    |peer| self.reject(peer.id, &peer.origin),
                ) else {
                    break;
                };
                // Only this loop adds slots. Workers can only release them.
                let blocked = self.admit(peer, run, waiting);
                debug_assert!(blocked.is_none());
            }
            // Nobody goes for a peer whose time is up by the same clock.
            let now = waiting.expire(|| stop.now(), |peer| self.reject(peer.id, &peer.origin));
            let limit = self.admission.max_connections;
            let (count, next) = stop.evict(waiting.demand(), limit, now);
            if count != 0 {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerEvicted { count });
            }
            let mut quiet = true;
            // One peer from each listener in turn, so none starves another.
            for (source, state) in sources.iter_mut().enumerate() {
                let Some((bound, retry)) = state else {
                    continue;
                };
                if retry.remaining(stop.now()).is_some() {
                    continue;
                }
                let (socket, peer) = match bound.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) if retryable_accept(&error) => {
                        if retry.fail(stop.now(), self.admission.accept_retry) {
                            let listener = source;
                            let event = ListenerEvent::AcceptRetry { listener, error };
                            self.events.sink.emit(event);
                        }
                        continue;
                    }
                    Err(error) => {
                        // Close before reporting. Linux shutdown on a clone
                        // forces EINVAL but already disables connects, so a
                        // refused connect alone cannot test this drop.
                        *state = None;
                        self.events.sink.emit(ListenerEvent::AcceptFailed {
                            listener: source,
                            kind: error.kind(),
                        });
                        // One broken socket does not take down the others.
                        // The event says that it is gone.
                        live -= 1;
                        if live == 0 {
                            return Err(ListenerError::wrap(source, "accept", error));
                        }
                        continue;
                    }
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
                    && let Err(next) = waiting.push(origin_start, next)
                {
                    self.reject(id, &next.origin);
                }
            }
            if quiet {
                let now = stop.now();
                let wait = waiting.next_deadline(now);
                // It may have passed since, which is no wait at all.
                let next = next.step(now);
                let backoff = sources
                    .iter()
                    .flatten()
                    .filter_map(|(_, retry)| retry.remaining(now))
                    .min();
                let timeout = wait.into_iter().chain(next).chain(backoff).min();
                let ready_sources = sources
                    .iter()
                    .flatten()
                    .filter(|(_, retry)| retry.remaining(now).is_none())
                    .map(|(bound, _)| bound);
                use rustix::event::{PollFd, PollFlags, poll};
                let mut fds = Vec::with_capacity(live + 1);
                fds.push(PollFd::new(&wake.0, PollFlags::IN));
                fds.extend(ready_sources.map(Source::poll_fd));
                let limit = timeout.map(super::endpoint::timespec);
                match poll(&mut fds, limit.as_ref()) {
                    Ok(_) | Err(rustix::io::Errno::INTR) => {}
                    Err(error) => {
                        let error = io::Error::from(error);
                        use straumr_diagnostics::{Event, report};
                        let kind = error.kind();
                        if !retryable_wait(&error) {
                            report!(Event::ServerPollWaitFatal { kind });
                            return Err(error);
                        }
                        report!(Event::ServerPollWaitFailed { kind });
                        let delay = self.admission.accept_retry;
                        stop.pause(timeout.map_or(delay, |limit| limit.min(delay)));
                        continue;
                    }
                }
                wake.drain();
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

    fn reject(&self, id: u64, origin: &Origin) {
        let sink = &self.events.sink;
        sink.reject(id, origin.peer, origin.source);
    }

    /// Start a connection. Hands the peer back while there is no slot.
    fn admit<N: FnOnce()>(
        &self,
        peer: Waiting,
        run: &Arc<impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static>,
        waiting: &AdmissionQueue<Waiting>,
    ) -> Option<Waiting> {
        {
            let now = self.events.stop.now();
            let mut state = self.events.stop.lock();
            if state.stopped() {
                drop(state);
                self.reject(peer.id, &peer.origin);
                return None;
            }
            if state.places.free(self.admission.max_connections) == 0 {
                return Some(peer);
            }
            let entry = Entry {
                socket: peer.socket.clone(),
                reading_head: true,
                #[cfg(feature = "web")]
                polite: false,
                shut: false,
            };
            state.places.admit(peer.id, now, entry);
        }
        let Waiting { id, socket, origin } = peer;
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerAccepted {
            id,
            listener: origin.source
        });
        let whose = Whose {
            id,
            peer: origin.peer,
            listener: origin.source,
            events: self.events.sink.weak(),
            #[cfg(feature = "web")]
            busy: None,
            #[cfg(feature = "web")]
            exchange: None,
        };
        let slot = Slot {
            whose: whose.clone(),
            panicked: AtomicBool::new(false),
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
            // Not for a peer that has gone. If a stop has shut the connection,
            // nothing that fails afterwards is worth a word. And that is no reason
            // to keep everybody else waiting: it costs one accepted peer each time.
            if !slot.closing() {
                slot.failure(Failed::wire(error));
            }
            return None;
        }
        let worker = Arc::clone(run);
        let spawned = straumr_diagnostics::NamedThread::new("conn").spawn(move || {
            // Drop application state before releasing registration on unwind too.
            let slot = Arc::new(slot);
            let worker = worker;
            let then = worker(&slot, origin);
            drop(worker);
            drop(slot);
            then();
        });
        if let Err(error) = spawned {
            whose.failure(Phase::Spawn, Failed::internal(error));
            self.pause(self.admission.accept_retry, waiting);
        }
        None
    }
}

fn retryable_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::OutOfMemory | io::ErrorKind::WouldBlock
    )
}

#[test]
fn wait_resource_pressure_and_listener_context() {
    assert!(retryable_wait(&io::ErrorKind::OutOfMemory.into()));
    assert!(retryable_wait(&io::ErrorKind::WouldBlock.into()));
    assert!(!retryable_wait(&io::ErrorKind::InvalidInput.into()));
    let system = || io::Error::from_raw_os_error(13);
    let error = ListenerError::wrap(3, "accept", system());
    assert_eq!(error.kind(), system().kind());
    assert_eq!(error.to_string(), "listener 3 could not accept");
    let payload = error.get_ref().unwrap();
    let payload = payload.downcast_ref::<ListenerError>().unwrap();
    assert_eq!(payload.listener(), 3);
    assert_eq!(payload.error().raw_os_error(), Some(13));
    assert!(std::error::Error::source(payload).is_some());
}

pub(crate) fn retryable_accept(error: &io::Error) -> bool {
    // Only a listener that is broken itself is retired. Unknown errors can concern a single
    // peer (including firewall refusals) or transient resource pressure.
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        !matches!(
            Errno::from_io_error(error),
            Some(Errno::BADF | Errno::INVAL | Errno::NOTSOCK)
        )
    }
    #[cfg(windows)]
    {
        // WSAEINVAL (socket is not listening), WSAENOTSOCK (invalid socket).
        !matches!(error.raw_os_error(), Some(10022 | 10038))
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_retries_pending_errors_and_resource_pressure() {
    use rustix::io::Errno;
    for errno in [
        Errno::PERM,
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

#[cfg(test)]
#[test]
fn the_listener_never_calls_the_clock_under_the_registry_lock() {
    thread_local! {
        static HANDLE: std::cell::OnceCell<ShutdownHandle> = const { std::cell::OnceCell::new() };
    }
    fn clock() -> Instant {
        HANDLE.with(|handle| assert!(handle.get().unwrap().0.state.try_lock().is_ok()));
        Instant::now()
    }
    let stop = Events::default().stop;
    stop.configure(clock, crate::Admission::default());
    HANDLE.with(|handle| assert!(handle.set(stop.clone()).is_ok()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let entry = Entry {
        socket: Endpoint::Tcp(Arc::new(socket), Security::Plain),
        reading_head: false,
        #[cfg(feature = "web")]
        polite: false,
        shut: false,
    };
    stop.lock().places.admit(1, Instant::now(), entry);
    stop.shutdown();
    assert_eq!(stop.wait(Duration::ZERO), 1);
}

#[cfg(test)]
fn draining() -> (ShutdownHandle, straumr_test_support::Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = straumr_test_support::Peer::connect(address, Duration::from_secs(5));
    let socket = listener.accept().unwrap().0;
    let entry = Entry {
        socket: Endpoint::Tcp(Arc::new(socket), Security::Plain),
        reading_head: false,
        #[cfg(feature = "web")]
        polite: false,
        shut: false,
    };
    let stop = ShutdownHandle::detached();
    stop.lock().places.admit(1, Instant::now(), entry);
    stop.shutdown();
    (stop, peer)
}

#[cfg(test)]
#[test]
fn everybody_hears_the_first_reason() {
    let now = Instant::now();
    let late = now + Duration::from_secs(3600);

    // An abort comes while a connection asks its clock, which is late.
    let (stop, _peer) = draining();
    let aborted = || {
        stop.abort();
        late
    };
    assert_eq!(stop.check(aborted), Err(Cancelled::Forced));

    // A connection finds the end of the drain time before the listener does,
    // and an abort has the sockets still to shut.
    let (stop, mut peer) = draining();
    assert_eq!(stop.check(|| late), Err(Cancelled::DrainExpired));
    stop.abort();
    assert_eq!(stop.check(|| now), Err(Cancelled::DrainExpired));
    assert_eq!(io::Read::read(&mut peer, &mut [0]).unwrap(), 0);

    // Nobody has found it before the abort itself.
    let (stop, _peer) = draining();
    stop.set_drain(Duration::ZERO);
    stop.abort();
    assert_eq!(stop.check(|| now), Err(Cancelled::DrainExpired));
}

/// By its own reckoning it has time, as after a clock that was asked too early.
#[cfg(test)]
#[test]
fn a_listener_that_sleeps_hears_that_the_drain_time_has_ended() {
    let (stop, _peer) = draining();
    let listener = stop.clone();
    let (tx, told) = mpsc::channel();
    let _listens = std::thread::spawn(move || {
        let state = listener.lock();
        tx.send(None).unwrap();
        // The lock is free again only once it sleeps.
        listener.sleep(state, straumr_time::MAX_WAIT);
        tx.send(Some(listener.drained())).unwrap();
    });
    let within = Duration::from_secs(5);
    assert_eq!(told.recv_timeout(within), Ok(None));
    let late = Instant::now() + Duration::from_secs(3600);
    assert!(stop.check(|| late).is_err());
    assert_eq!(told.recv_timeout(within), Ok(Some(1)));
}

#[cfg(all(test, feature = "web"))]
#[test]
fn nobody_is_cut_off_after_a_clean_drain() {
    use std::sync::atomic::AtomicU64;
    let told = Arc::new(AtomicU64::new(0));
    let (stop, _peer) = draining();
    let count = Arc::clone(&told);
    stop.on_stop(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    drop(stop.lock().places.remove(1));
    assert_eq!(stop.drained(), 0);
    stop.cut(stop.lock(), Reason::Expired);
    stop.abort();
    assert_eq!(told.load(Ordering::Relaxed), 0);
}

#[cfg(test)]
#[test]
fn configuration_and_stop_have_a_single_order() {
    fn ahead() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }
    let admission = crate::Admission {
        drain_timeout: Duration::from_secs(7),
        head_grace: Duration::from_secs(3),
        ..Default::default()
    };
    for forced in [false, true] {
        let stop = Events::default().stop;
        assert_eq!(stop.wait(Duration::MAX), 0);
        if forced {
            stop.abort();
        } else {
            stop.shutdown();
        }
        stop.configure(ahead, admission);
        if forced {
            assert_eq!(stop.check(ahead), Err(Cancelled::Forced));
        } else {
            assert!(matches!(stop.lock().stop, Stop::BeforeStart));
        }
    }
    let stop = Events::default().stop;
    stop.configure(ahead, admission);
    let before = ahead();
    stop.shutdown();
    let state = stop.lock();
    assert_eq!(state.places.grace, admission.head_grace);
    assert_eq!(state.drain, admission.drain_timeout);
    assert!(matches!(state.stop, Stop::Draining(start) if start >= before));
}

#[cfg(test)]
#[test]
fn abort_during_clock_sampling_wins() {
    thread_local! {
        static HANDLE: std::cell::Cell<Option<ShutdownHandle>> = const { std::cell::Cell::new(None) };
    }
    fn clock() -> Instant {
        if let Some(stop) = HANDLE.with(std::cell::Cell::take) {
            stop.abort();
        }
        Instant::now()
    }
    let stop = Events::default().stop;
    stop.configure(clock, crate::Admission::default());
    HANDLE.with(|handle| handle.set(Some(stop.clone())));
    stop.shutdown();
    assert_eq!(stop.check(clock), Err(Cancelled::Forced));
}
