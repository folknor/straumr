//! The blocking servers: a thread that accepts, and one for each connection. Registration and
//! request admission share the shutdown lock. No application code executes under it, including on
//! failed spawn and worker unwind.

use super::bell::Bell;
use super::endpoint::{Endpoint, Shut, WakeBy};
#[cfg(feature = "web")]
use super::park::Poller;
use super::source::{Inbound, Source};
use super::*;
use crate::goodbye::Disposition;
use crate::locks::{BellsLock, PublicationLock};
use crate::{
    Admission, DrainReport, ListenerError, ListenerEvent, Reported, ServerStats, Streak, WaitsFor,
    admission::{
        Admitted, Arrival, Before, Change, Door, Drain, Hall, Pending, Reaches, Registry, Seat,
        Step, Term, Why,
    },
    events::{Counts, Failing},
    threads::Threads,
};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::task::Waker;
#[cfg(test)]
use straumr_base::time::Clock;
use straumr_base::{RankedGuard, Signal, wakers::wake_all};
use straumr_host::BlockingClock;
use straumr_host::{Timer, Watched};

pub(crate) use crate::admission::Origin;

/// How a server ends what a connection waits for, short of cutting it off, which shuts both
/// sides of any socket.
#[derive(Clone, Copy)]
enum Interruption {
    /// The socket wake determines whether the worker still owes a goodbye.
    Direct(WakeBy),
    /// The connection waits on the poller alone, which tells it, and says goodbye itself.
    #[cfg(feature = "h2")]
    Poller,
}

pub(crate) struct Entry {
    whose: Whose,
    socket: Endpoint,
    interruption: Interruption,
    /// What this server has shut so far.
    shut: Shut,
    /// Wakes a handler that waits for an answer, on something else than the socket. It is always
    /// one of this server's own.
    waiting: Option<Waker>,
}
impl Entry {
    fn direct(&self) -> bool {
        matches!(self.interruption, Interruption::Direct(_))
    }
    fn new(inbound: &Inbound, whose: Whose) -> Self {
        Self {
            whose,
            socket: inbound.endpoint(),
            interruption: Interruption::Direct(inbound.wake_by()),
            shut: Shut::Nothing,
            waiting: None,
        }
    }
    fn interrupt(&mut self) -> io::Result<()> {
        match self.interruption {
            Interruption::Direct(by) => self.shut(by),
            #[cfg(feature = "h2")]
            Interruption::Poller => Ok(()),
        }
    }
    fn shut(&mut self, by: WakeBy) -> io::Result<()> {
        self.shut = self.shut.max(self.socket.wake(by)?);
        Ok(())
    }
}

/// How the threads of a server are reached. It holds none of what it wakes: whoever keeps the
/// server's registry for longer keeps no descriptor and no thread of it.
pub(crate) struct Blocking {
    pub(crate) clock: BlockingClock,
    changed: Signal,
    /// That of the accept loop, which has it for as long as it runs.
    accept: Weak<Bell>,
    /// Those that no handler has at the moment. None once the server has drained.
    bells: BellsLock<Option<Vec<Arc<Bell>>>>,
    /// Where the connections of a web server wait, and the output of its sessions.
    #[cfg(feature = "web")]
    poller: Weak<Poller>,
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
            Why::Stop | Why::Evict => entry.interrupt(),
            Why::Cut => entry.shut(WakeBy::Both),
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
        // One that waits on the poller runs again and sees that it is closing, whether or not its
        // shut socket reads as ready. On Windows that wakes no readiness wait at all.
        #[cfg(feature = "web")]
        if !evicted.is_empty()
            && let Some(poller) = self.poller.upgrade()
        {
            for id in evicted {
                poller.notify(id);
            }
        }
        #[cfg(not(feature = "web"))]
        drop(evicted);
    }
    fn ring(&self, change: Change) {
        if change != Change::Room {
            self.changed.notify_all();
        }
        if let Some(bell) = self.accept.upgrade() {
            bell.ring();
        }
        #[cfg(feature = "web")]
        if change == Change::Stopped
            && let Some(poller) = self.poller.upgrade()
        {
            poller.stopping();
        }
    }
    fn expired(&self) {
        self.changed.notify_all();
    }
}

impl Blocking {
    /// Without a poller, as the callback server is.
    fn new(accept: Weak<Bell>, clock: BlockingClock) -> Self {
        Self {
            clock,
            changed: Signal::default(),
            accept,
            bells: BellsLock::new(Some(Vec::new())),
            #[cfg(feature = "web")]
            poller: Weak::new(),
        }
    }

    /// A bell for a handler that waits for its client too, if somebody has left one.
    pub(super) fn spare_bell(&self) -> Option<Arc<Bell>> {
        self.bells.lock().as_mut()?.pop()
    }
    pub(super) fn keep_bell(&self, bell: Arc<Bell>) {
        let mut bells = self.bells.lock();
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
}

/// Stops a server and waits for its connections, from any thread. May outlive the server,
/// including after a fatal accept error, and keeps nothing of it then but its numbers: no
/// descriptor, not its event channel and not its clock.
#[derive(Clone)]
pub struct ShutdownHandle(Arc<Control>);

struct Control {
    stop: crate::StopSource,
    counts: Arc<Counts>,
    phase: PublicationLock<Phases>,
}

/// Who decides on a stop. The lock around this is held for nothing but that: whoever asks the hall
/// for anything has let go of it.
enum Phases {
    /// Nobody yet, so it is written down for the hall to begin with. The server may never serve.
    Unpublished(Pending),
    /// The hall, and only that from here on. Whoever runs the server has it, and every connection
    /// for as long as it is registered, so it is gone once there is nothing left to stop or to
    /// wait for.
    Published(Weak<Hall<Blocking>>),
}

impl ShutdownHandle {
    fn new(counts: Arc<Counts>) -> Self {
        Self(Arc::new(Control {
            stop: crate::StopSource::new(),
            counts,
            phase: PublicationLock::new(Phases::Unpublished(Pending::default())),
        }))
    }

    /// The hall that is to stop, unless there is none any more, or there is none yet: then
    /// `change` is all there is to do, and to tell the application.
    fn stop_with(&self, change: fn(Pending) -> Pending) -> Option<Arc<Hall<Blocking>>> {
        let mut phase = self.0.phase.lock();
        match &mut *phase {
            Phases::Published(hall) => return hall.upgrade(),
            Phases::Unpublished(pending) => *pending = change(*pending),
        }
        // The server may have been stopped before, and that is to be told once.
        let first = self.0.stop.mark();
        drop(phase);
        if first {
            self.0.stop.notify();
        }
        None
    }

    fn hall(&self) -> Option<Arc<Hall<Blocking>>> {
        match &*self.0.phase.lock() {
            Phases::Published(hall) => hall.upgrade(),
            Phases::Unpublished(_) => None,
        }
    }

    /// Stop admission and wake idle and partial head readers. Admitted
    /// exchanges get the drain budget measured from the first stop. Before the server serves it
    /// only has this written down, and ends as soon as it does.
    pub fn shutdown(&self) {
        if let Some(hall) = self.stop_with(Pending::shutdown) {
            hall.shutdown();
        }
    }

    /// Stop immediately, cancel callbacks cooperatively and shut all sockets.
    /// What is cut off is told [`Cancelled::Forced`], unless the drain time has
    /// ended before.
    pub fn abort(&self) {
        if let Some(hall) = self.stop_with(Pending::abort) {
            hall.abort();
        }
    }

    /// To watch for the stop, without the means to cause one. It can be taken at any time, and
    /// is also what the requests of a web server have in `web::ContextInfo::stop`.
    /// Dropping the server or failing to start it also signals this token.
    pub fn token(&self) -> crate::StopToken {
        self.0.stop.token()
    }

    /// How many connections the server has, and what it has turned away or could not tell.
    pub fn stats(&self) -> ServerStats {
        ServerStats::new(Arc::clone(&self.0.counts))
    }

    /// Wait without stopping. Returns remaining registered connections.
    /// Zero is final only after stop. A handler counts itself, so wait from
    /// outside handlers. Application-owned worker threads need their own join.
    pub fn wait(&self, timeout: straumr_base::time::Timeout) -> usize {
        // Nobody is registered without a hall.
        self.hall()
            .map_or(0, |hall| hall.wait_on(&hall.driver.clock, timeout))
    }

    /// The same by the system's time, whatever that of the server says.
    #[cfg(feature = "stub")]
    pub(crate) fn wait_really(&self, timeout: straumr_base::time::Timeout) -> usize {
        let clock = BlockingClock::system();
        self.hall().map_or(0, |hall| hall.wait_on(&clock, timeout))
    }
}

impl Hall<Blocking> {
    /// That of a server that listens nowhere.
    #[cfg(test)]
    pub(crate) fn detached() -> Arc<Self> {
        Self::detached_on(straumr_base::Shared::new(Arc::new(
            straumr_host::SystemClock,
        )))
    }
    #[cfg(test)]
    pub(crate) fn detached_on(clock: straumr_base::Shared<dyn Clock>) -> Arc<Self> {
        Arc::new(Self::new(
            Blocking::new(Weak::new(), BlockingClock::new(clock.clone()).unwrap()),
            clock,
            &Admission::default(),
            Before::default(),
        ))
    }

    /// Give the connections `drain` for the rest of their work after a stop,
    /// also after one that has come already.
    #[cfg(test)]
    pub(crate) fn set_drain(&self, drain: straumr_base::time::Timeout) {
        self.lock().drain = drain;
    }

    /// Whether the server stops or wants this connection's place for another.
    /// A connection that reads a head has been woken for that.
    #[cfg(feature = "web")]
    pub(crate) fn woken(&self, id: crate::ConnectionId) -> bool {
        self.lock().woken(id)
    }

    fn left(&self) -> usize {
        self.lock().count()
    }

    fn wait_on(
        self: &Arc<Self>,
        clock: &BlockingClock,
        timeout: straumr_base::time::Timeout,
    ) -> usize {
        let deadline = Deadline::after(straumr_base::time::now(clock.clock().as_ref()), timeout);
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
    pub(crate) fn sleeper(self: &Arc<Self>, clock: &BlockingClock) -> Sleeper {
        Sleeper::new(Registered(Arc::clone(self)), clock.clone())
    }

    /// Wait for the connections after a stop, until they have ended or are cut off.
    fn drained(self: &Arc<Self>, term: &Term<Blocking>) -> DrainReport {
        let mut sleeper = self.sleeper(&self.driver.clock);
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
    fn pause(self: &Arc<Self>, end: Deadline, cap: Instant) {
        let mut sleeper = self.sleeper(&self.driver.clock);
        sleeper.begin();
        let _late = sleeper.sleep(end, Some(straumr_host::SystemWake::at(cap)), |state| {
            !state.stopped()
        });
    }
}

/// See [`Hall::sleeper`].
pub(crate) type Sleeper = straumr_host::Sleeper<Registered>;

/// The registry, for who sleeps until it changes.
pub(crate) struct Registered(Arc<Hall<Blocking>>);
impl Watched for Registered {
    type State = Registry<Entry>;
    fn lock(&self) -> RankedGuard<'_, Registry<Entry>> {
        self.0.lock()
    }
    fn changed(&self) -> &Signal {
        &self.0.driver.changed
    }
}

/// What a server has for the outside before it serves.
pub(crate) struct Events {
    pub stop: ShutdownHandle,
    pub sink: EventSink,
}
impl Default for Events {
    fn default() -> Self {
        let counts = Arc::new(Counts::of_server());
        let sink = EventSink::counting(Arc::clone(&counts));
        Self {
            stop: ShutdownHandle::new(counts),
            sink,
        }
    }
}

/// Only the server being started owns this. A handle or a worker must neither trigger the stop
/// nor postpone it.
pub(crate) struct Startup(Option<ShutdownHandle>);

impl Startup {
    /// Build the hall, which begins with what was asked of the server until now, and have every
    /// handle know it. This is settled under one lock, so no stop is lost in between. From there
    /// on the term sees to the end of the server.
    fn begin(
        mut self,
        driver: Blocking,
        admission: &Admission,
        sink: EventSink,
        listeners: Vec<crate::ListensOn>,
    ) -> (Arc<Hall<Blocking>>, Term<Blocking>) {
        let control = self.0.as_ref().expect("one start per server");
        let mut phase = control.0.phase.lock();
        let Phases::Unpublished(pending) = &*phase else {
            unreachable!("only this publishes, and it is gone after that")
        };
        let clock = driver.clock.clock().clone();
        let hall = Arc::new(Hall::new(
            driver,
            clock,
            admission,
            Before {
                counts: Arc::clone(&control.0.counts),
                stop: control.0.stop.clone(),
                pending: *pending,
            },
        ));
        *phase = Phases::Published(Arc::downgrade(&hall));
        drop(phase);
        self.0 = None;
        let term = Term::begin(Arc::clone(&hall), sink, listeners);
        (hall, term)
    }
}

impl Drop for Startup {
    /// This asks no clock of the application's.
    fn drop(&mut self) {
        if let Some(stop) = self.0.take() {
            stop.shutdown();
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
    pub(super) sink: EventSink,
    socket: Endpoint,
    // Fields drop in declaration order. Release admission after dropping the
    // worker's socket reference.
    pub(crate) seat: Seat<Blocking>,
    pub(crate) record: crate::life::Record,
    /// A panic of this connection has been reported, or none can come.
    panicked: AtomicBool,
}

impl Slot {
    /// The server of it. A connection that hands its slot to another thread and asks for
    /// [`woken`](Hall::woken) after that keeps this: holding on to the slot itself would keep it
    /// taken, and could hide a panic over there from its last owner.
    pub(crate) fn hall(&self) -> &Arc<Hall<Blocking>> {
        &self.seat.hall
    }

    pub fn socket(&self) -> &Endpoint {
        &self.socket
    }
    #[cfg(all(test, feature = "web", feature = "tls"))]
    pub fn phase(&self, phase: Phase) {
        self.record.phase(phase);
    }
    pub fn current(&self) -> Phase {
        self.record.current()
    }
    pub fn failure(&self, failed: Failed) {
        drop(self.record.failure(&self.whose, self.stopping(), failed));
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

    /// The connection is about to close by itself, so from here on nobody
    /// makes it do so but by force. If the server has shut the socket already, there
    /// is nothing left to shut, and macOS makes an error of trying. One that was evicted
    /// can still have a goodbye to say.
    pub fn closing(&self) -> Disposition {
        let (evicted, shut) = self.seat.close(|entry| entry.shut);
        match (shut == Shut::Both, evicted) {
            (true, _) => Disposition::Shut,
            (false, true) => Disposition::Wanted,
            (false, false) => Disposition::Kept,
        }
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
        self.seat.reading(Entry::direct) != crate::admission::HeadRead::NotInterruptible
    }

    /// See [`Life::never_waits`](crate::life::Life::never_waits).
    #[cfg(feature = "h2")]
    pub fn never_waits(&self) {
        self.seat
            .update(|entry| entry.interruption = Interruption::Poller);
    }

    /// Whether another peer is to have the place. That peer waits for it.
    #[cfg(any(
        feature = "tls",
        feature = "h2",
        all(feature = "web", feature = "tokio")
    ))]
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
        self.seat.reading(Entry::direct) == crate::admission::HeadRead::CalledBack
    }

    pub fn stopping(&self) -> bool {
        self.hall().stopped()
    }

    #[cfg(feature = "tls")]
    pub fn remaining(&self) -> Result<straumr_base::time::Remaining, Cancelled> {
        let hall = self.hall();
        let (now, end) = hall.check(|| hall.now())?;
        Ok(end.left(now).expect("one server clock"))
    }
}

#[cfg(all(test, feature = "tls"))]
#[derive(Clone, Copy, Debug)]
pub(crate) enum Registration {
    Head,
    Claimed,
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
    pub fn register(
        inbound: &Inbound,
        registration: Registration,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        let hall = Hall::detached_on(clock);
        let entry = Entry::new(inbound, Whose::default());
        let seat = hall.enter(crate::test_key(1, 0), hall.now(), entry);
        let seat = seat.expect("nobody has stopped it");
        if matches!(registration, Registration::Claimed) {
            assert!(seat.claim());
        }
        Self {
            whose: Whose {
                info: crate::test_key(1, 0).info(crate::Peer::InProcess),
                ..Whose::default()
            },
            panicked: AtomicBool::new(false),
            socket: inbound.endpoint(),
            seat,
            sink: EventSink::default(),
            record: Default::default(),
        }
    }
    pub fn set_drain(&self, drain: straumr_base::time::Timeout) {
        self.hall().set_drain(drain);
    }
    pub fn meet(&self, fate: Fate) {
        match fate {
            Fate::Stopped => self.hall().shutdown(),
            Fate::Forced => self.hall().abort(),
            Fate::Evicted => {
                self.seat.force_eviction();
                self.seat.update(Entry::interrupt).unwrap();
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

/// A connection that has its place and its thread, and whose transport is yet to be opened, which
/// takes it: then whoever has the slot knows nothing of how it came. Both are of the same
/// connection, for only the accept loop makes one.
pub(crate) struct Unopened {
    // The socket goes before the place.
    inbound: Inbound,
    slot: Arc<Slot>,
}
impl Unopened {
    pub fn slot(&self) -> &Arc<Slot> {
        &self.slot
    }
    pub(super) fn into_inbound(self) -> (Inbound, Arc<Slot>) {
        (self.inbound, self.slot)
    }
    /// Without an accept loop.
    #[cfg(all(test, feature = "web", feature = "tls"))]
    pub fn register(
        inbound: Inbound,
        registration: Registration,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        let slot = Arc::new(Slot::register(&inbound, registration, clock));
        Self { inbound, slot }
    }
}

/// Bounded TCP listener with one thread and one descriptor per connection. A thread that has
/// finished with a connection serves others until it has been idle for
/// [`Config::worker_idle_timeout`] (ten seconds by default). Whatever a handler leaves in a
/// thread local is there for connections of other peers, and may be for good. With
/// [`Monitoring::Disconnect`] a handler in [`Context::wait`] has another descriptor on Linux and
/// Android, and two on other systems, and the server keeps those of up to 32 handlers for the next ones.
pub struct Server {
    startup: Startup,
    listener: TcpListener,
    config: Config,
    events: Events,
    #[cfg(feature = "tls")]
    acceptor: Option<crate::tls::Acceptor>,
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
        Self {
            startup: events.startup(),
            listener,
            config,
            events,
            #[cfg(feature = "tls")]
            acceptor: None,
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
        self.acceptor = Some(acceptor);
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
        F: FnOnce(Result<Vec<u8>, ReceiveError>) -> Response,
    {
        self.serve_with_context(Monitoring::Off, move |head, _| simple(handler(head)))
    }

    /// Like [serve](Self::serve), with cancellation and connection identity.
    /// Call [Context::check] during work and [Context::wait] for queued work.
    pub fn serve_with_context<H, F>(
        self,
        monitoring: Monitoring,
        handler: H,
    ) -> io::Result<crate::DrainReport>
    where
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, ReceiveError>, &Context<'_>) -> Result<Response, Cancelled>,
    {
        // The handler may wait for the stop in its destructor. Drop the server first.
        let server = self;
        server.config.validate_context(monitoring)?;
        let (listen, config) = server.into_listener();
        listen.ready()?.serve(move |unopened, origin| {
            let slot = Arc::clone(unopened.slot());
            let mut driver = Driver::attached(config.clone(), origin.start, &slot);
            driver.monitoring = monitoring;
            match Transport::open(
                &driver.io,
                unopened,
                config.admission.handshake_timeout,
                crate::HttpProtocol::Http1,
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
        #[cfg(feature = "tls")]
        let source = match self.acceptor {
            Some(acceptor) => Source::Tls(self.listener, acceptor),
            None => Source::Tcp(self.listener),
        };
        #[cfg(not(feature = "tls"))]
        let source = Source::Tcp(self.listener);
        let listen = Listen {
            startup: self.startup,
            threads: Threads::of_server(idle, self.events.sink.weak()),
            sources: vec![source],
            first: self.number,
            events: self.events,
            transport: config.transport.clone(),
            admission: config.admission,
            retries: config.retries,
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
    pub retries: HostRetries,
    /// Where each connection gets its first thread.
    pub threads: Threads,
    /// Dropped once the sources are closed, before the drain. The paths of Unix
    /// sockets for one: nobody may find one that no listener is behind.
    pub behind: Box<dyn std::any::Any + Send>,
}

/// A [`Listen`] that nothing can keep from listening any more.
pub(crate) struct Ready {
    listen: Listen,
    numbers: crate::admission::ListenerNumbers,
    wake: Arc<Bell>,
    driver: Blocking,
}

impl Listen {
    /// Everything that can fail. A server that does not come this far has nothing to report,
    /// neither what goes wrong for it nor its end.
    pub fn ready(self) -> io::Result<Ready> {
        self.ready_with(Bell::new)
    }
    pub(crate) fn ready_with(self, open: impl FnOnce() -> io::Result<Bell>) -> io::Result<Ready> {
        let clock = self.transport.clocks.blocking()?;
        let numbers = crate::admission::ListenerNumbers::new(self.first, self.sources.len())?;
        for (number, bound) in numbers.iter().zip(&self.sources) {
            bound.prepare().map_err(|e| {
                ListenerError::wrap(number, crate::ListenerOperation::Prepare, e.into())
            })?;
        }
        let wake = Arc::new(open()?);
        Ok(Ready {
            numbers,
            driver: Blocking::new(Arc::downgrade(&wake), clock),
            wake,
            listen: self,
        })
    }
}

impl Ready {
    #[cfg(feature = "web")]
    pub(crate) fn clock(&self) -> &BlockingClock {
        &self.driver.clock
    }

    /// Its connections wait there. Whoever runs the server has it.
    #[cfg(feature = "web")]
    pub fn with_poller(mut self, poller: &Arc<Poller>) -> Self {
        self.driver.poller = Arc::downgrade(poller);
        self
    }

    /// Run until stopped, then drain. Returns the connections left over.
    /// Each connection gets one of the threads for `run` and then for what that returns,
    /// which may take the slot along to other threads: this one has let go of
    /// it by then. The last to hold it reports a panic, so nobody else may.
    pub fn serve<N: FnOnce()>(
        self,
        run: impl Fn(Unopened, Origin) -> N + Send + Sync + 'static,
    ) -> io::Result<DrainReport> {
        let Self {
            listen,
            wake,
            numbers,
            driver,
        } = self;
        // A path is removed only if nobody listens there. So whatever unwinds, `behind` is dropped
        // after the sources, which the door has later: what is bound first goes last.
        let Listen {
            startup,
            behind,
            sources,
            first: _,
            events: Events { stop, sink },
            transport,
            admission,
            retries,
            threads: workers,
        } = listen;
        // Whoever runs the server needs no handle of it.
        drop(stop);
        // The application's, whose drop may look at the stop or wait for it. So that is told
        // first, also if this unwinds.
        let run = Arc::new(run);
        let on = numbers.iter().zip(&sources);
        let on = on.map(|(source, bound)| bound.listens_on(source));
        let starter;
        let (hall, term) = startup.begin(driver, &admission, sink.clone(), on.collect());
        starter = Starter {
            host: Default::default(),
            run,
            workers,
            hall: Arc::clone(&hall),
            sink,
            transport,
            retries,
        };
        let bells = Bells(&hall.driver);
        let mut door = Door::new(
            (Arc::clone(&hall), starter.sink.clone()),
            admission,
            starter.transport.connection_timeout,
            (numbers, sources),
            Entry::new,
        );
        let waited = starter.accept(&mut door, &wake);
        drop(wake);
        let result = waited.and(term.close(door));
        drop(behind);
        let over = hall.drained(&term);
        drop(bells);
        // Any drop of the application's may panic. A server that has drained says so last.
        drop((starter, hall));
        term.finish(result, over)
    }
}

/// The server keeps spare bells for as long as this is there.
struct Bells<'a>(&'a Blocking);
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
    hall: Arc<Hall<Blocking>>,
    sink: EventSink,
    transport: crate::TransportConfig,
    retries: HostRetries,
}

impl<R, N> Starter<R>
where
    R: Fn(Unopened, Origin) -> N + Send + Sync + 'static,
    N: FnOnce(),
{
    /// Until the server stops or can go on no more. That no listener is left is for the door to
    /// say.
    fn accept(
        &self,
        door: &mut Door<Source, Inbound, Blocking>,
        wake: &Arc<Bell>,
    ) -> io::Result<()> {
        let Self { hall, sink, .. } = self;
        let mut timer = Timer::new(hall.driver.clock.clone(), wake.waker());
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
            use rustix::event::poll;
            // Made for each wait, since it borrows the listeners from the door, which gives
            // them up in between. It is one allocation, mostly beside an accept and a poll.
            let mut fds = Vec::with_capacity(door.positions() + 1);
            fds.push(wake.poll_fd());
            fds.extend(door.open(wait.now).map(|(_, source)| source.poll_fd()));
            // It may have passed since, which is no wait at all.
            let Some(timeout) = until.left(wait.retry.map(straumr_host::SystemWake::at)) else {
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
                    if !straumr_host::failure::poll_shortage(&error) {
                        let kind = error.kind();
                        sink.emit(ListenerEvent::PollWaitFatal { kind });
                        return Err(error);
                    }
                    if waits.failed() {
                        sink.emit(ListenerEvent::PollWaitFailed {
                            waits_for: WaitsFor::Listeners,
                            error: Reported::new(error),
                        });
                    }
                    // Without a wait nobody is accepted either, whatever a listener's own
                    // pause says.
                    hall.pause(wait.until, self.retry_at(self.retries.listener_poll_retry));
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
        Admitted { arrival, seat }: Admitted<Inbound, Blocking>,
        door: &Door<Source, Inbound, Blocking>,
    ) {
        let whose = arrival.whose(&self.sink);
        let Arrival {
            socket: inbound,
            origin,
        } = arrival;
        let slot = Slot {
            whose,
            panicked: AtomicBool::new(false),
            socket: inbound.endpoint(),
            seat,
            sink: self.sink.clone(),
            record: Default::default(),
        };
        let transport = &self.transport;
        if let Err(error) = slot.socket().setup(transport.tcp, transport.write_timeout) {
            // The socket goes before the place.
            drop(inbound);
            // Not for a peer that has gone. If a stop has shut the connection,
            // nothing that fails afterwards is worth a word. And that is no reason
            // to keep everybody else waiting: it costs one accepted peer each time.
            if slot.closing() != Disposition::Shut {
                slot.failure(Failed::socket_setup(error));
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
                let unopened = Unopened {
                    inbound,
                    slot: Arc::clone(&slot),
                };
                let then = worker(unopened, origin);
                drop(worker);
                drop(slot);
                then();
            })),
            Err(error) => {
                slot.failure(Failed::internal(error).at(Phase::Spawn));
                // The peer is not to wait for the end of the pause.
                drop(inbound);
                drop(slot);
                // Not past the end of anybody's wait.
                self.hall.pause(
                    door.next_deadline(),
                    self.retry_at(self.retries.worker_retry),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
