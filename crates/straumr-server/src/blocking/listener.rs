//! The blocking servers: a thread that accepts, and one for each connection. Registration and
//! request admission share the shutdown lock. No application code executes under it, including on
//! failed spawn and worker unwind.

use super::endpoint::{Bell, Endpoint, Security, Source};
use super::*;
use crate::goodbye::Place;
use crate::locks::{AcceptWakeLock, BellsLock, PhaseLock};
#[cfg(feature = "web")]
use crate::locks::{OnEvictLock, OnStopLock};
use crate::{
    ListenerError, ListenerEvent, ServerStats, Streak, WaitsFor,
    admission::{
        Admitted, Arrival, Change, Door, Drain, Driver as Reaches, Hall, Registry, Seat, Step,
        Term, Why,
    },
    events::{Counts, Failing},
    threads::Threads,
};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::Waker;
use straumr_base::{RankedGuard, Signal, wakers::wake_all};
use straumr_time::{Clock, Timer, Watched};

pub(crate) use crate::admission::Origin;

pub(crate) struct Entry {
    whose: Whose,
    socket: Endpoint,
    /// The connection says goodbye itself, and is told that it has to by the
    /// poller. Only force shuts its socket.
    #[cfg(feature = "web")]
    polite: bool,
    /// This server has shut both sides of the socket.
    shut: bool,
    /// Wakes a handler that waits for an answer, on something else than the socket. It is always
    /// one of this server's own.
    waiting: Option<Waker>,
}
impl Entry {
    fn direct(&self) -> bool {
        #[cfg(feature = "web")]
        {
            !self.polite
        }
        #[cfg(not(feature = "web"))]
        {
            true
        }
    }
    fn new(socket: &Endpoint, whose: Whose) -> Self {
        Self {
            whose,
            socket: socket.clone(),
            #[cfg(feature = "web")]
            polite: false,
            shut: false,
            waiting: None,
        }
    }
    fn wake(&mut self, force: bool) -> io::Result<()> {
        #[cfg(feature = "web")]
        if self.polite && !force {
            return Ok(());
        }
        self.shut |= self.socket.wake(force)?;
        Ok(())
    }
}

/// How the threads of a server are reached.
#[derive(Default)]
pub(crate) struct Blocking {
    changed: Signal,
    accept_wake: AcceptWakeLock<Option<Arc<Bell>>>,
    /// Those that no handler has at the moment. There are none before the server serves, and
    /// none after it.
    bells: BellsLock<Option<Vec<Arc<Bell>>>>,
    /// Told of every stop, outside the registry lock.
    #[cfg(feature = "web")]
    on_stop: OnStopLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Told of every eviction by connection id, outside the registry lock.
    /// A shut socket wakes no readiness wait on Windows, so a connection
    /// parked there has to be handed back by the one who parked it.
    #[cfg(feature = "web")]
    on_evict: OnEvictLock<Option<EvictHook>>,
}

#[cfg(feature = "web")]
type EvictHook = Arc<dyn Fn(crate::ConnectionId) + Send + Sync>;

impl Blocking {
    fn wake_accept(&self) {
        let wake = self.accept_wake.lock().clone();
        if let Some(socket) = wake {
            socket.ring();
        }
    }
}
/// What is left to do for a connection once the registry is free.
pub(crate) struct Call {
    evicted: Option<crate::ConnectionId>,
    waiting: Option<Waker>,
    failure: Option<(Whose, io::Error)>,
}

impl Reaches for Blocking {
    type Holder = Entry;
    #[cfg(all(feature = "web", feature = "tokio"))]
    type Handle = ();
    #[cfg(all(feature = "web", feature = "tokio"))]
    fn handle(_: &Entry) {}
    type Call = Call;
    fn wake(entry: &mut Entry, id: crate::ConnectionId, why: Why, reading: bool) -> Option<Call> {
        let wake = match why {
            Why::Stop if !reading => Ok(()),
            Why::Stop | Why::Evict => entry.wake(false),
            Why::Cut => entry.wake(true),
        };
        let failure = wake.err().map(|error| (entry.whose.clone(), error));
        let evicted = (why == Why::Evict).then_some(id);
        let waiting = if evicted.is_none() {
            entry.waiting.clone()
        } else {
            None
        };
        (evicted.is_some() || waiting.is_some() || failure.is_some()).then_some(Call {
            evicted,
            waiting,
            failure,
        })
    }
    fn call(&self, calls: Vec<Call>) {
        let (mut evicted, mut waiting) = (Vec::new(), Vec::new());
        for call in calls {
            evicted.extend(call.evicted);
            waiting.extend(call.waiting);
            if let Some((whose, error)) = call.failure {
                straumr_base::nothing_locked();
                whose.failure(Phase::Connection, crate::failure::Failed::wire(error));
            }
        }
        wake_all(waiting);
        #[cfg(feature = "web")]
        if !evicted.is_empty() {
            let hook = self.on_evict.lock().clone();
            if let Some(hook) = hook {
                evicted.into_iter().for_each(|id| hook(id));
            }
        }
        #[cfg(not(feature = "web"))]
        drop(evicted);
    }
    fn ring(&self, change: Change) {
        if change != Change::Room {
            self.changed.notify_all();
        }
        self.wake_accept();
        #[cfg(feature = "web")]
        if change == Change::Stopped {
            let hook = self.on_stop.lock().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
    }
    fn expired(&self) {
        self.changed.notify_all();
    }
}

/// May outlive the server, including after a fatal accept error.
#[derive(Clone)]
pub struct ShutdownHandle(Arc<Hall<Blocking>>);

impl ShutdownHandle {
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        let stop = Events::default().stop;
        stop.configure(
            Arc::new(straumr_time::SystemClock),
            crate::Admission::default(),
        );
        stop
    }

    /// See [`Hall::configure`].
    pub(crate) fn configure(&self, clock: Arc<dyn Clock>, admission: crate::Admission) {
        self.0.configure(clock, admission);
    }

    pub(crate) fn now(&self) -> straumr_time::Reading {
        self.0.now()
    }

    fn lock(&self) -> RankedGuard<'_, Registry<Entry>> {
        self.0.lock()
    }

    /// Stop admission and wake idle and partial head readers. Admitted
    /// exchanges get the drain budget measured from the first stop.
    pub fn shutdown(&self) {
        self.0.shutdown();
    }

    /// Stop immediately, cancel callbacks cooperatively and shut all sockets.
    /// What is cut off is told [`Cancelled::Forced`], unless the drain time has
    /// ended before.
    pub fn abort(&self) {
        self.0.abort();
    }

    /// To watch for the stop, without the means to cause one. It can be taken at any time, and
    /// is also what the requests of a web server have in `web::ContextInfo::stop`.
    /// Dropping the server or failing to start it also signals this token.
    pub fn token(&self) -> crate::StopToken {
        self.0.token()
    }

    /// Run `hook` on every stop, after the sockets have been woken.
    #[cfg(feature = "web")]
    pub(crate) fn on_stop(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.0.driver.on_stop.lock() = Some(Arc::new(hook));
    }

    /// Run `hook` with the id of every evicted connection, after its socket
    /// has been woken.
    #[cfg(feature = "web")]
    pub(crate) fn on_evict(&self, hook: impl Fn(crate::ConnectionId) + Send + Sync + 'static) {
        *self.0.driver.on_evict.lock() = Some(Arc::new(hook));
    }

    /// Give the connections `drain` for the rest of their work after a stop,
    /// also after one that has come already.
    #[cfg(test)]
    pub(crate) fn set_drain(&self, drain: straumr_time::Timeout) {
        self.lock().drain = drain;
    }

    /// See [`Registry::deadline`]. This looks at no clock.
    #[cfg(feature = "web")]
    pub(crate) fn deadline(&self) -> Result<Deadline, Cancelled> {
        self.0.deadline()
    }

    /// See [`Hall::check`].
    pub(crate) fn check(
        &self,
        clock: impl FnOnce() -> straumr_time::Reading,
    ) -> Result<(straumr_time::Reading, Deadline), Cancelled> {
        self.0.check(clock)
    }

    /// Whether the server stops or wants this connection's place for another.
    /// A connection that reads a head has been woken for that.
    #[cfg(feature = "web")]
    pub(crate) fn woken(&self, id: crate::ConnectionId) -> bool {
        let state = self.lock();
        state.woken(id)
    }

    /// How many connections the server has, and what it has turned away or could not tell.
    pub fn stats(&self) -> ServerStats {
        ServerStats::new(Arc::clone(&self.0.counts))
    }
    fn left(&self) -> usize {
        self.lock().count()
    }

    /// A bell for a handler that waits for its client too, if somebody has left one.
    pub(super) fn spare_bell(&self) -> Option<Arc<Bell>> {
        self.0.driver.bells.lock().as_mut()?.pop()
    }
    pub(super) fn keep_bell(&self, bell: Arc<Bell>) {
        let mut bells = self.0.driver.bells.lock();
        let left = match &mut *bells {
            Some(kept) if kept.len() < crate::tuning::SPARE_BELLS => {
                kept.push(bell);
                None
            }
            _ => Some(bell),
        };
        drop(bells);
        // Closed without the lock.
        drop(left);
    }

    /// Wait without stopping. Returns remaining registered connections.
    /// Zero is final only after stop. A handler counts itself, so wait from
    /// outside handlers. Application-owned worker threads need their own join.
    pub fn wait(&self, timeout: straumr_time::Timeout) -> usize {
        let Some(clock) = self.0.configured() else {
            // Registration cannot begin until the clock is published.
            return 0;
        };
        self.wait_on(clock, timeout)
    }

    /// The same by the system's time, whatever that of the server says.
    #[cfg(feature = "stub")]
    pub(crate) fn wait_really(&self, timeout: straumr_time::Timeout) -> usize {
        let clock: Arc<dyn Clock> = Arc::new(straumr_time::SystemClock);
        self.wait_on(&clock, timeout)
    }

    fn wait_on(&self, clock: &Arc<dyn Clock>, timeout: straumr_time::Timeout) -> usize {
        let deadline = Deadline::after(straumr_time::now(clock.as_ref()), timeout);
        let mut sleeper = self.sleeper(clock);
        loop {
            sleeper.begin();
            let count = self.left();
            if count == 0
                || !sleeper
                    .sleep(deadline, None, |state| state.count() > 0)
                    .recheck()
            {
                return self.left();
            }
        }
    }

    /// For a thread that sleeps until something happens to the registry, or a time comes on
    /// `clock`.
    pub(crate) fn sleeper(&self, clock: &Arc<dyn Clock>) -> Sleeper {
        Sleeper::new(
            Connections(self.clone()),
            straumr_time::BlockingClock::require(Arc::clone(clock)),
        )
    }

    /// Wait for the connections after a stop, until they have ended or are cut off.
    fn drained(&self, term: &Term<Blocking>) -> crate::DrainReport {
        let mut sleeper = self.sleeper(self.0.clock());
        loop {
            sleeper.begin();
            match term.drain(self.now()) {
                Drain::Wait { until, count } => {
                    // Whoever finds that the time has ended says so there.
                    let same = |state: &Registry<Entry>| {
                        state.count() == count && state.deadline() == Ok(until)
                    };
                    let _late = sleeper.sleep(until, None, same);
                }
                Drain::Over(over) => return over,
            }
        }
    }

    /// Sleep until a stop, until `end`, or until `cap` by the time of the system.
    fn pause(&self, end: Deadline, cap: Instant) {
        let mut sleeper = self.sleeper(self.0.clock());
        sleeper.begin();
        let _late = sleeper.sleep(end, Some(straumr_time::SystemWake::at(cap)), |state| {
            !state.stopped()
        });
    }
}

/// See [`ShutdownHandle::sleeper`].
pub(crate) type Sleeper = straumr_time::Sleeper<Connections>;

/// The registry, for who sleeps until it changes. It is not the handle's that this can be done,
/// which is public.
pub(crate) struct Connections(ShutdownHandle);
impl Watched for Connections {
    type State = Registry<Entry>;
    fn lock(&self) -> RankedGuard<'_, Registry<Entry>> {
        self.0.lock()
    }
    fn changed(&self) -> &Signal {
        &self.0.0.driver.changed
    }
}

#[derive(Clone)]
pub(crate) struct Events {
    pub stop: ShutdownHandle,
    pub sink: EventSink,
}
impl Default for Events {
    fn default() -> Self {
        let counts = Arc::new(Counts::of_server());
        let sink = EventSink::counting(Arc::clone(&counts));
        let driver = Blocking::default();
        let hall = Hall::new(driver, counts);
        Self {
            stop: ShutdownHandle(Arc::new(hall)),
            sink,
        }
    }
}

/// Only the server being started owns this. A handle, a worker or another
/// copy of Events must neither trigger the stop nor postpone it.
pub(crate) struct Startup(Option<ShutdownHandle>);

impl Startup {
    fn begin(mut self, sink: EventSink, listeners: Vec<crate::ListensOn>) -> Term<Blocking> {
        let stop = self.0.take().expect("one start per server");
        Term::begin(stop.0, sink, listeners)
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        if let Some(stop) = &self.0 {
            stop.0.never_started();
        }
    }
}

impl Events {
    pub fn startup(&self) -> Startup {
        Startup(Some(self.stop.clone()))
    }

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
    pub(super) events: Events,
    socket: Endpoint,
    // Fields drop in declaration order. Release admission after dropping the
    // worker's socket reference.
    pub(crate) seat: Seat<Blocking>,
    phase: PhaseLock<Phase>,
    /// A panic of this connection has been reported, or none can come.
    panicked: AtomicBool,
}

impl Slot {
    pub(super) fn stop(&self) -> &ShutdownHandle {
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
        *self.phase.lock() = phase;
    }
    pub fn current(&self) -> Phase {
        *self.phase.lock()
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
        if reading_head {
            self.seat.begin_head()
        } else {
            self.seat.claim()
        }
    }

    /// The connection is about to close by itself, so from here on nobody
    /// makes it do so but by force. If the server has shut the socket already, there
    /// is nothing left to shut, and macOS makes an error of trying. One that was evicted
    /// can still have a goodbye to say.
    pub fn closing(&self) -> Place {
        let (evicted, shut) = self.seat.close(|entry| entry.shut);
        match (shut, evicted) {
            (true, _) => Place::Shut,
            (false, true) => Place::Wanted,
            (false, false) => Place::Kept,
        }
    }

    /// Between requests, `since` then, anybody may have the place. False if
    /// somebody has it.
    pub fn idle(&self, since: straumr_time::Reading) -> bool {
        self.seat.idle(since)
    }

    /// Something has come, after which the connection is idle no more. If that
    /// was too late, the next read or [`transition`](Self::transition) says so.
    pub fn resume(&self) {
        self.seat.resume();
    }

    /// Whom to wake, from here on, when a stop leaves this connection less time, and when that is
    /// over. It is for a handler, which has nothing at the socket that would end its wait. Look
    /// behind this whether that has happened already.
    pub(super) fn wakes(&self, waker: Option<Waker>) {
        let before = self
            .seat
            .update(|entry| std::mem::replace(&mut entry.waiting, waker));
        drop(before);
    }
    pub fn reading_head(&self) -> bool {
        self.seat.reading(Entry::direct).0
    }

    /// From here on the connection never waits but on the poller, and says
    /// goodbye itself if the server stops or wants the place.
    #[cfg(feature = "web")]
    pub fn never_waits(&self) {
        self.seat.update(|entry| entry.polite = true);
    }

    /// Whether another peer is to have the place. That peer waits for it.
    #[cfg(any(feature = "tls", feature = "web"))]
    pub fn evicted(&self) -> bool {
        self.seat.evicted()
    }

    /// Whether the server stops or wants the place for another peer. If it
    /// reads a head, it has been woken for that.
    pub fn woken(&self) -> bool {
        self.seat.woken()
    }
    /// The same for one that reads a head, whose socket may be shut then.
    /// Whoever sees what came of that is told so here: both happen under the
    /// lock.
    pub fn called_back(&self) -> bool {
        self.seat.reading(Entry::direct).1
    }
    /// The handle to ask [`ShutdownHandle::woken`] once the slot may belong to
    /// another thread. Holding on to the slot itself would keep it taken, and
    /// could hide a panic over there from its last owner.
    #[cfg(feature = "web")]
    pub fn handle(&self) -> ShutdownHandle {
        self.stop().clone()
    }

    pub fn stopping(&self) -> bool {
        self.stop().0.stopped()
    }

    /// See [`ShutdownHandle::check`].
    pub(crate) fn check(
        &self,
        clock: impl FnOnce() -> straumr_time::Reading,
    ) -> Result<(straumr_time::Reading, Deadline), Cancelled> {
        self.stop().check(clock)
    }

    #[cfg(feature = "tls")]
    pub fn remaining(&self) -> Result<straumr_time::Remaining, Cancelled> {
        let (now, end) = self.check(|| self.stop().now())?;
        Ok(end.left(now).expect("one server clock"))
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
    pub fn register(socket: Endpoint, reading_head: bool, clock: Arc<dyn Clock>) -> Self {
        let now = straumr_time::now(clock.as_ref());
        let events = Events::default();
        events.stop.configure(clock, crate::Admission::default());
        let seat = events
            .stop
            .0
            .enter(
                crate::test_key(1, 0),
                now,
                Entry::new(&socket, Whose::default()),
            )
            .expect("nobody has stopped it");
        if !reading_head {
            assert!(seat.claim());
        }
        Self {
            whose: Whose {
                info: crate::test_key(1, 0).info(crate::Peer::InProcess),
                ..Whose::default()
            },
            panicked: AtomicBool::new(false),
            socket,
            seat,
            events,
            phase: PhaseLock::new(Phase::Setup),
        }
    }
    pub fn set_drain(&self, drain: straumr_time::Timeout) {
        self.stop().set_drain(drain);
    }
    pub fn meet(&self, fate: Fate) {
        match fate {
            Fate::Stopped => self.stop().shutdown(),
            Fate::Forced => self.stop().abort(),
            Fate::Evicted => {
                self.seat.force_eviction();
                self.seat.update(|entry| entry.wake(false)).unwrap();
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

/// Bounded TCP listener with one thread and one descriptor per connection. A thread that has
/// finished with a connection serves others until it has been idle for
/// [`Config::worker_idle_timeout`] (ten seconds by default). Whatever a handler leaves in a
/// thread local is there for connections of other peers, and may be for good. With
/// [`Config::cancel_on_disconnect`] a handler in [`Context::wait`] has another descriptor on Linux and
/// Android, and two on other systems, and the server keeps those of up to 32 handlers for the next ones.
pub struct Server {
    startup: Startup,
    listener: TcpListener,
    config: Config,
    events: Events,
    security: Security,
    number: crate::ListenerId,
}

impl Server {
    pub fn bind(addr: impl ToSocketAddrs, config: Config) -> io::Result<Self> {
        config.validate()?;
        Ok(Self::open(TcpListener::bind(addr)?, config))
    }

    pub fn from_listener(listener: TcpListener, config: Config) -> io::Result<Self> {
        config.validate()?;
        Ok(Self::open(listener, config))
    }

    fn open(listener: TcpListener, config: Config) -> Self {
        // Listen::ready owns the mode change for every source, once the
        // listener has its final number for setup errors.
        let events = Events::default();
        events.stop.configure(
            Arc::clone(config.transport.clocks.clock()),
            config.admission,
        );
        Self {
            startup: events.startup(),
            listener,
            config,
            events,
            security: Security::Plain,
            number: crate::ListenerId::default(),
        }
    }

    /// The number of the listener in events and errors, which is zero otherwise. It tells
    /// this server from others whose events go to the same place.
    #[must_use]
    pub fn with_listener(mut self, number: crate::ListenerId) -> Self {
        self.number = number;
        self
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
    /// Give each server a channel of its own: an event that is not about a connection does not
    /// say whose it is.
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

    /// Serve until stopped. After startup, an error carries a
    /// [`ServeFailure`](super::ServeFailure) with the drain report.
    /// The report counts connections still registered
    /// when the listener stops waiting. A worker can observe drain expiry and
    /// unregister before the listener counts. Blocking application code cannot
    /// be preempted.
    /// Use the shutdown handle to wait even after a fatal listener error.
    pub fn serve<H, F>(self, handler: H) -> io::Result<crate::DrainReport>
    where
        H: Fn(&RequestHead<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
    {
        // Drop the server before the handler on validation failure. The
        // handler can own something that waits for the stop in its destructor.
        let server = self;
        server.config.validate_for(Mode::SimpleListener)?;
        server.serve_with_context(move |head, _| simple(handler(head)))
    }

    /// Like [serve](Self::serve), with cancellation and connection identity.
    /// Call [Context::check] during work and [Context::wait] for queued work.
    pub fn serve_with_context<H, F>(self, handler: H) -> io::Result<crate::DrainReport>
    where
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, BodyError>, &Context<'_>) -> Result<Response, Cancelled>,
    {
        // Both constructors validated the immutable listener configuration.
        let (listen, config) = self.into_listener();
        listen.ready()?.serve(move |slot, origin| {
            let driver = Driver::attached(config.clone(), origin.start, slot);
            match Transport::open(
                &driver.io,
                slot,
                config.admission.handshake_timeout,
                crate::exchange::Protocols::Http1,
            ) {
                Ok(stream) => {
                    if let Err(failed) = driver.drive_with(&mut &stream, |s| Some(*s), &handler) {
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
        let idle = config.worker_idle_timeout;
        let listen = Listen {
            startup: self.startup,
            threads: Threads::of_server(idle, self.events.sink.weak()),
            sources: vec![Source::Tcp(self.listener, self.security)],
            first: self.number,
            events: self.events,
            transport: config.transport.clone(),
            admission: config.admission,
            behind: Box::new(()),
        };
        (listen, config)
    }
}

/// The accept loop of both blocking servers. One registry covers all sources,
/// so they share the admission limit, the IDs and the drain.
pub(crate) struct Listen {
    pub startup: Startup,
    pub sources: Vec<Source>,
    /// The number of the first of them.
    pub first: crate::ListenerId,
    pub events: Events,
    pub transport: crate::TransportConfig,
    pub admission: crate::Admission,
    /// Where each connection gets its first thread.
    pub threads: Threads,
    /// Dropped once the sources are closed, before the drain. The paths of Unix
    /// sockets for one: nobody may find one that no listener is behind.
    pub behind: Box<dyn std::any::Any + Send>,
}

/// A [`Listen`] that nothing can keep from listening any more. It owns the bell until it
/// serves: a stop from before that has left word in the registry.
pub(crate) struct Ready {
    listen: Listen,
    numbers: crate::admission::ListenerNumbers,
    wake: Arc<Bell>,
}

impl Listen {
    /// Everything that can fail. A server that does not come this far has nothing to report,
    /// neither what goes wrong for it nor its end.
    pub fn ready(self) -> io::Result<Ready> {
        self.ready_with(Bell::new)
    }
    pub(crate) fn ready_with(self, open: impl FnOnce() -> io::Result<Bell>) -> io::Result<Ready> {
        let numbers = crate::admission::ListenerNumbers::new(self.first, self.sources.len())?;
        for (number, bound) in numbers.iter().zip(&self.sources) {
            bound.prepare().map_err(|e| {
                ListenerError::wrap(number, crate::ListenerOperation::Prepare, e.into())
            })?;
        }
        Ok(Ready {
            numbers,
            wake: Arc::new(open()?),
            listen: self,
        })
    }
}

impl Ready {
    /// Run until stopped, then drain. Returns the connections left over.
    /// Each connection gets one of the threads for `run` and then for what that returns,
    /// which may take the slot along to other threads: this one has let go of
    /// it by then. The last to hold it reports a panic, so nobody else may.
    pub fn serve<N: FnOnce()>(
        self,
        run: impl Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static,
    ) -> io::Result<crate::DrainReport> {
        let Self {
            listen,
            wake,
            numbers,
        } = self;
        // A path is removed only if nobody listens there. So whatever unwinds, `behind` is dropped
        // after the sources, which the door has later: what is bound first goes last.
        let Listen {
            startup,
            behind,
            sources,
            first: _,
            events,
            transport,
            admission,
            threads: workers,
        } = listen;
        // The application's, whose drop may look at the stop or wait for it. So that is told
        // first, also if this unwinds.
        let starter = Starter {
            host: Default::default(),
            run: Arc::new(run),
            workers,
            events: events.clone(),
            transport,
            listener_poll_retry: admission.listener_poll_retry,
            worker_retry: admission.worker_retry,
        };
        let Events { stop, sink } = &events;
        let on = numbers.iter().zip(&sources);
        let on = on.map(|(source, bound)| bound.listens_on(source));
        let term = startup.begin(sink.clone(), on.collect());
        *stop.0.driver.accept_wake.lock() = Some(Arc::clone(&wake));
        let bells = Bells::open(&stop.0.driver);
        let mut door = Door::new(
            (Arc::clone(&stop.0), sink.clone()),
            admission,
            starter.transport.connection_timeout,
            (numbers, sources),
            Entry::new,
        );
        let waited = starter.accept(&mut door, &wake);
        drop(stop.0.driver.accept_wake.lock().take());
        let result = waited.and(term.close(door));
        drop(behind);
        let over = stop.drained(&term);
        drop(bells);
        // Any drop of the application's may panic. A server that has drained says so last.
        drop((starter, events));
        term.finish(result, over)
    }
}

/// The server keeps spare bells for as long as this is there.
struct Bells<'a>(&'a Blocking);
impl<'a> Bells<'a> {
    fn open(driver: &'a Blocking) -> Self {
        *driver.bells.lock() = Some(Vec::new());
        Self(driver)
    }
}
impl Drop for Bells<'_> {
    fn drop(&mut self) {
        let left = self.0.bells.lock().take();
        drop(left);
    }
}

/// What gives each connection its first thread, and waits for the next.
struct Starter<R> {
    host: crate::clock::HostTime,
    run: Arc<R>,
    workers: Threads,
    events: Events,
    transport: crate::TransportConfig,
    listener_poll_retry: crate::NonZeroDuration,
    worker_retry: crate::NonZeroDuration,
}

impl<R, N> Starter<R>
where
    R: Fn(&Arc<Slot>, Origin) -> N + Send + Sync + 'static,
    N: FnOnce(),
{
    /// Until the server stops or can go on no more. That no listener is left is for the door to
    /// say.
    fn accept(
        &self,
        door: &mut Door<Source, Endpoint, Blocking>,
        wake: &Arc<Bell>,
    ) -> io::Result<()> {
        let Events { stop, sink } = &self.events;
        let mut timer = Timer::new(
            straumr_time::BlockingClock::require(Arc::clone(stop.0.clock())),
            wake.waker(),
        );
        let mut waits = Failing::default();
        loop {
            let wait = match door.next() {
                Step::Admit(admitted) => {
                    self.start(admitted, door);
                    continue;
                }
                Step::Wait(wait) => wait,
                Step::Close => return Ok(()),
            };
            let given = door
                .open(wait.now)
                .find_map(|(index, source)| match source.accept() {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                    result => Some((index, result)),
                });
            if let Some((index, result)) = given {
                if let Some(admitted) = door.accepted(index, result) {
                    self.start(admitted, door);
                }
                continue;
            }
            let until = timer.wait(wait.until);
            use rustix::event::{PollFd, PollFlags, poll};
            // Made for each wait, since it borrows the listeners from the door, which gives
            // them up in between. It is one allocation, mostly beside an accept and a poll.
            let mut fds = Vec::with_capacity(door.positions() + 1);
            fds.push(PollFd::new(&wake.0, PollFlags::IN));
            fds.extend(door.open(wait.now).map(|(_, source)| source.poll_fd()));
            // It may have passed since, which is no wait at all.
            let Some(timeout) = until.left(wait.retry.map(straumr_time::SystemWake::at)) else {
                continue;
            };
            let limit = super::endpoint::timespec(timeout);
            // real-time: on a clock of another time, the timer rings the bell.
            match poll(&mut fds, Some(&limit)) {
                Ok(_) => {
                    let waited = Streak::Wait(WaitsFor::Listeners);
                    if let Some(event) = waits.succeeded(waited) {
                        sink.emit(event);
                    }
                }
                // That says nothing of the next one.
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => {
                    let error = io::Error::from(error);
                    if !retryable_wait(&error) {
                        let kind = error.kind();
                        sink.emit(ListenerEvent::PollWaitFatal { kind });
                        return Err(error);
                    }
                    if waits.failed() {
                        let waits_for = WaitsFor::Listeners;
                        sink.emit(ListenerEvent::PollWaitFailed { waits_for, error });
                    }
                    // Without a wait nobody is accepted either, whatever a listener's own
                    // pause says.
                    stop.pause(wait.until, self.retry_at(self.listener_poll_retry));
                    continue;
                }
            }
            if !wake.drain() {
                // Nobody could stop this any more, nor would a clock end its waits.
                let kind = io::ErrorKind::BrokenPipe;
                sink.emit(ListenerEvent::PollWaitFatal { kind });
                return Err(kind.into());
            }
        }
    }

    /// When to try again what the system has refused, by its own time.
    fn retry_at(&self, pause: crate::NonZeroDuration) -> Instant {
        // real-time: a clock that stands still must not keep the server from it.
        crate::admission::retry_at(self.host.host_time(), pause)
    }

    /// Start a connection.
    fn start(
        &self,
        Admitted { arrival, seat }: Admitted<Endpoint, Blocking>,
        door: &Door<Source, Endpoint, Blocking>,
    ) {
        let Events { stop, sink } = &self.events;
        let whose = arrival.whose(sink);
        let Arrival { socket, origin, .. } = arrival;
        let slot = Slot {
            whose,
            panicked: AtomicBool::new(false),
            socket,
            seat,
            events: self.events.clone(),
            phase: PhaseLock::new(Phase::Setup),
        };
        let transport = &self.transport;
        if let Err(error) = slot.socket().setup(transport.tcp, transport.write_timeout) {
            // Not for a peer that has gone. If a stop has shut the connection,
            // nothing that fails afterwards is worth a word. And that is no reason
            // to keep everybody else waiting: it costs one accepted peer each time.
            if slot.closing() != Place::Shut {
                slot.failure(Failed::wire(error));
            }
            return;
        }
        let worker = Arc::clone(&self.run);
        // One that has just finished, if there is any: to start a thread for each connection is
        // dear for those that have one request.
        match self.workers.reserve_new() {
            // The slot goes to the thread alone: whoever else held it could be the last, and a
            // panic of the connection would go by unseen.
            Ok(thread) => thread.run(Box::new(move || {
                // Drop application state before releasing registration on unwind too.
                let slot = Arc::new(slot);
                let worker = worker;
                let then = worker(&slot, origin);
                drop(worker);
                drop(slot);
                then();
            })),
            Err(error) => {
                slot.failure(Failed::internal(error).at(Phase::Spawn));
                // The peer is not to wait for the end of the pause.
                drop(slot);
                // Not past the end of anybody's wait.
                stop.pause(door.next_deadline(), self.retry_at(self.worker_retry));
            }
        }
    }
}

fn retryable_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::OutOfMemory | io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests;
