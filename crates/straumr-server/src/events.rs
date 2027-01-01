//! What a server tells about itself and its connections: to its own channel, if it
//! has one, and in short to the process-wide diagnostics. All of it goes through
//! here, so that the channel misses nothing the diagnostics hear of this server but
//! what [`EventSink::accepted`] and `Whose::secured` say.
//!
//! The channel belongs to the driver, its connections, its poller, and a worker that
//! still owes a report. Everybody else knows it weakly, so that a receiver hears the
//! end once the server is done and nothing is left to report, whatever requests
//! the application has kept.
mod event;
mod reported;
/// Between a listener and HTTP, in [`ListensOn`].
pub use crate::model::ServerSecurity as Security;
/// What a server has recovered from, in [`ListenerEvent::Recovered`].
pub use crate::model::ServerStreak as Streak;
/// What the server could not wait for, in [`ListenerEvent::PollWaitFailed`].
pub use crate::model::ServerWaitsFor as WaitsFor;
use crate::{ConnectionInfo, ConnectionKey, Phase, ReceiveError, failure::Failed};
#[cfg(feature = "web")]
use crate::{issues::Refusal, reports::Reports};
pub use event::{ListenerEvent, ListenerTransport, ListensOn};
pub use reported::Reported;
#[cfg(feature = "web")]
use std::sync::atomic::AtomicUsize;
use std::{
    fmt, io,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
        mpsc::{SyncSender, TrySendError},
    },
    time::Instant,
};

/// A running server failed and drained its connections. This is the direct
/// payload of the returned [`io::Error`], with the same kind. Startup errors
/// have no drain and are returned directly.
pub struct ServeFailure {
    /// The error that ended admission. For a failed accept its payload is
    /// [`crate::ListenerError`]. A fatal poll failure keeps its system code.
    pub error: io::Error,
    /// The same snapshot as [`ListenerEvent::Drained`], even if that event was lost.
    pub drain: crate::DrainReport,
}

impl ServeFailure {
    /// The admission error and drain report, if serving had started.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl fmt::Debug for ServeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeFailure")
            .field("error", &straumr_base::Shown::new(&self.error))
            .field("drain", &self.drain)
            .finish()
    }
}

impl fmt::Display for ServeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("server stopped because admission failed")
    }
}

impl std::error::Error for ServeFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
impl straumr_base::QuotesNobody for ServeFailure {}

impl ConnectionInfo {
    fn diagnostic(
        self,
        server: Option<straumr_base::ids::ServerId>,
    ) -> crate::model::ServerConnection {
        crate::model::ServerConnection {
            server,
            id: self.id,
            listener: self.listener,
        }
    }
}
impl ConnectionKey {
    fn diagnostic(
        self,
        server: Option<straumr_base::ids::ServerId>,
    ) -> crate::model::ServerConnection {
        crate::model::ServerConnection {
            server,
            id: Some(self.id),
            listener: self.listener,
        }
    }
}
impl ListenerEvent {
    /// Tell the process-wide diagnostics, for this server.
    fn report(&self, server: Option<straumr_base::ids::ServerId>) {
        if let Self::Listening { listeners } = self {
            for on in listeners {
                straumr_diagnostics::report!(on.diagnostic(server));
            }
        } else if straumr_diagnostics::REPORTING
            && let Some(event) = self.diagnostic(server)
        {
            straumr_diagnostics::report!(event);
        }
    }
}

/// Tries that fail one after the other. A single caller can emit directly.
/// Concurrent callers must serialize the transition and the local send together.
#[derive(Default)]
pub(crate) struct Failing(Option<Instant>);
impl Failing {
    /// Keep the caller's exclusive access through the send. Registration needs
    /// the whole table locked, since one success ends several streaks. Only the
    /// diagnostic callbacks may run after unlocking.
    pub fn defer(
        &mut self,
        sink: &WeakSink,
        attempt: Result<Streak, ListenerEvent>,
    ) -> Option<impl FnOnce() + use<>> {
        let event = match attempt {
            Ok(from) => self.succeeded(from)?,
            Err(event) if self.failed() => event,
            Err(_) => return None,
        };
        Some(sink.defer(event))
    }

    /// Whether this is the first one.
    pub fn failed(&mut self) -> bool {
        self.failed_at(crate::clock::HostTime::default().host_time())
    }
    pub fn failed_at(&mut self, now: Instant) -> bool {
        let first = self.0.is_none();
        self.0.get_or_insert(now);
        first
    }
    /// One has succeeded. What there is to tell of that, if any had failed.
    pub fn succeeded(&mut self, from: Streak) -> Option<ListenerEvent> {
        self.0?;
        self.succeeded_at(from, crate::clock::HostTime::default().host_time())
    }
    pub fn succeeded_at(&mut self, from: Streak, now: Instant) -> Option<ListenerEvent> {
        let first = self.0.take()?;
        Some(ListenerEvent::Recovered {
            from,
            since_first_failure: now.saturating_duration_since(first),
        })
    }
}

/// What a server counts whether anybody hears its events or not, and which one it is. The
/// default is that of no server.
#[derive(Default)]
pub(crate) struct Counts {
    server: Option<straumr_base::ids::ServerId>,
    pub rejected: AtomicU64,
    sampled: AtomicU64,
    sampling: crate::locks::RefusingLock<Failing>,
    #[cfg(feature = "web")]
    pub refused: AtomicU64,
    /// Events that got nowhere, for whatever reason.
    pub dropped: AtomicU64,
    /// Those of them that found the channel full. This has to be a count of its own: a
    /// receiver can leave between a send that finds no room and its counting, and others that
    /// find nobody there would take the first number from it.
    full: AtomicU64,
    /// Both numbers of [`Connections`] in one, so that they are of the same moment.
    connections: AtomicU64,
}
impl Counts {
    /// To be called with the registry of the server locked that they are from, or an older
    /// pair could come after a newer one.
    pub fn publish(&self, open: usize, idle: usize) {
        let half = |count| u64::from(u32::try_from(count).unwrap_or(u32::MAX));
        let both = half(open) << 32 | half(idle);
        self.connections.store(both, Ordering::Release);
    }
    fn connections(&self) -> Connections {
        let both = self.connections.load(Ordering::Acquire);
        let half = |bits: u64| u32::try_from(bits & u64::from(u32::MAX)).unwrap_or(u32::MAX);
        Connections {
            open: half(both >> 32),
            idle: half(both),
        }
    }
    /// Those of a server, which this gives its number.
    pub fn of_server() -> Self {
        Self {
            server: Some(straumr_base::ids::ServerId::next()),
            ..Self::default()
        }
    }
    pub fn server(&self) -> Option<straumr_base::ids::ServerId> {
        self.server
    }
}
/// How many connections a server has. Both numbers are of one moment, and may have changed since.
/// Each stops at `u32::MAX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Connections {
    /// Those that have a place, which [`Admission::max_connections`](crate::Admission) limits. A
    /// connection has it from before any handshake until the server is done with it: also while the
    /// application has it after an upgrade, and as it closes. A request of HTTP/2 that was cut off
    /// may still be on its way out after that. Peers that wait for a place are not among them.
    pub open: u32,
    /// Those of them that are between two requests and were not told to make room for another
    /// peer. The others need not have a request in progress: one that has yet to send its first
    /// is among them, and one whose next request has only begun to come.
    pub idle: u32,
}

/// The numbers of a server, for a monitor. Clones share them. They can outlive the server, and
/// keep neither its event channel open nor its clock.
///
/// They come from [`blocking::ShutdownHandle::stats`](crate::blocking::ShutdownHandle::stats) and
/// from `web::runtime::Server::stats`.
#[derive(Clone)]
pub struct ServerStats(Arc<Counts>);
impl ServerStats {
    pub(crate) fn new(counts: Arc<Counts>) -> Self {
        Self(counts)
    }
    /// The number of this server in the process-wide diagnostics.
    pub fn server(&self) -> Option<straumr_base::ids::ServerId> {
        self.0.server()
    }
    /// How many connections there are now. This waits for nobody.
    pub fn connections(&self) -> Connections {
        self.0.connections()
    }
    /// Handler waits that fell back to periodic disconnect checks.
    pub fn sampled_waits(&self) -> u64 {
        self.0.sampled.load(Ordering::Relaxed)
    }
    /// Sockets turned away by admission, including those still waiting at a stop.
    /// Setup failures before admission are reported separately as [`ListenerEvent::Failure`].
    pub fn rejected(&self) -> u64 {
        self.0.rejected.load(Ordering::Relaxed)
    }
    /// The requests that there was no room for, see [`ListenerEvent::Refused`]. They are
    /// counted without a channel too.
    #[cfg(feature = "web")]
    pub fn refused(&self) -> u64 {
        self.0.refused.load(Ordering::Relaxed)
    }
    /// Events that the channel of the server had no room or no receiver for.
    pub fn dropped_events(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }
}
impl fmt::Debug for ServerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerStats")
            .field("server", &self.server())
            .field("connections", &self.connections())
            .finish_non_exhaustive()
    }
}

/// One more of them, and how many that makes.
fn count(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

type Channel = SyncSender<ListenerEvent>;
/// The channel was full, and it is time to say so.
#[must_use]
pub(crate) struct Loss {
    server: Option<straumr_base::ids::ServerId>,
    total: u64,
}
impl Loss {
    /// This can run a logger of the application's, so not under a lock.
    pub fn report(self) {
        let Self { server, total } = self;
        straumr_diagnostics::report!(crate::telemetry::Event::ServerEventsDropped {
            server,
            total
        });
    }
}
/// A receiver that is slow or gone loses it. That it is slow is told for the first loss, and
/// then each time that their number has doubled: whoever falls behind for good is told of it
/// a few times and not with every event. That it is gone is the application's own doing, and
/// told would be a warning at the end of nearly every server.
fn send(channel: &Channel, counts: Option<&Counts>, event: ListenerEvent) -> Option<Loss> {
    let refused = channel.try_send(event).err()?;
    let counts = counts?;
    count(&counts.dropped);
    let TrySendError::Full(_) = refused else {
        return None;
    };
    let total = count(&counts.full);
    total.is_power_of_two().then_some(Loss {
        server: counts.server,
        total,
    })
}
/// Where a driver of a single connection, such as
/// [`blocking::serve_connection`](crate::blocking::serve_connection), reports
/// what it has dealt with itself. What ends the connection it returns instead,
/// and never both. The default is nowhere.
///
/// Clones share the channel and the counts, one for each connection of an accept
/// loop. The channel closes with the last of them, and with the last work on
/// another thread for one of these connections. Such work may still have a panic
/// to report, until it is done and whoever waits for it has heard so or is gone.
/// An application that has started some and keeps the future of a `web::Next::run` or the
/// reader of a `web::Reply::into_reader` without polling it holds the channel open.
#[derive(Clone, Default)]
pub struct EventSink {
    channel: Option<Arc<Channel>>,
    counts: Arc<Counts>,
}
impl EventSink {
    /// A receiver that is slow or gone loses events and holds up nothing.
    pub fn new(tx: SyncSender<ListenerEvent>) -> Self {
        Self::default().with_channel(tx)
    }
    /// Without a channel. Whoever else has the counts does not keep one open.
    pub(crate) fn counting(counts: Arc<Counts>) -> Self {
        Self {
            channel: None,
            counts,
        }
    }
    pub(crate) fn with_channel(self, tx: SyncSender<ListenerEvent>) -> Self {
        Self {
            channel: Some(Arc::new(tx)),
            ..self
        }
    }
    /// The events that found no room or no receiver.
    pub fn dropped_events(&self) -> u64 {
        self.counts.dropped.load(Ordering::Relaxed)
    }
    /// The requests that there was no room for, see
    /// [`ListenerEvent::Refused`]. They are counted without a channel too.
    #[cfg(feature = "web")]
    pub fn refused(&self) -> u64 {
        self.counts.refused.load(Ordering::Relaxed)
    }
    pub(crate) fn handler_wait(&self, outcome: Result<(), crate::model::HandlerWaitFailure>) {
        let report = {
            let mut sampling = self.counts.sampling.lock();
            let attempt = match outcome {
                Ok(()) => Ok(Streak::HandlerWait),
                Err(reason) => Err(ListenerEvent::HandlerSampling {
                    reason,
                    total: count(&self.counts.sampled),
                }),
            };
            sampling.defer(&self.weak(), attempt)
        };
        if let Some(report) = report {
            report();
        }
    }
    pub(crate) fn emit(&self, event: ListenerEvent) {
        event.report(self.counts.server);
        if let Some(channel) = &self.channel
            && let Some(loss) = send(channel, Some(&self.counts), event)
        {
            loss.report();
        }
    }
    /// A peer that got no place on the server.
    pub(crate) fn reject(&self, info: ConnectionInfo, reason: crate::model::AdmissionRejection) {
        let total = count(&self.counts.rejected);
        self.emit(ListenerEvent::Rejected {
            reason,
            info,
            total,
        });
    }
    /// A peer that got a place. This is for the diagnostics alone: there is one for each
    /// connection that nothing is wrong with, and in a channel with little room they would
    /// take that of the failures.
    pub(crate) fn accepted(&self, key: ConnectionKey) {
        straumr_diagnostics::report!(crate::telemetry::Event::ServerAccepted {
            connection: key.diagnostic(self.counts.server),
        });
    }
    /// Connections that have to make room, if there are any. The channel has them in one
    /// event, and the diagnostics one for each.
    pub(crate) fn evicted(&self, victims: &[ConnectionKey]) {
        if victims.is_empty() {
            return;
        }
        for key in victims {
            straumr_diagnostics::report!(crate::telemetry::Event::ServerEvicted {
                connection: key.diagnostic(self.counts.server),
            });
        }
        self.emit(ListenerEvent::Evicted {
            ids: victims.iter().map(|victim| victim.id).collect(),
        });
    }
    pub(crate) fn weak(&self) -> WeakSink {
        WeakSink {
            channel: self.channel.as_ref().map(Arc::downgrade),
            counts: Some(Arc::clone(&self.counts)),
        }
    }
}
impl fmt::Debug for EventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSink")
            .field("open", &self.channel.is_some())
            .finish_non_exhaustive()
    }
}

/// The default has neither, as for a request that no driver has made.
#[derive(Clone, Default)]
pub(crate) struct WeakSink {
    channel: Option<Weak<Channel>>,
    /// These outlive the channel.
    counts: Option<Arc<Counts>>,
}
impl WeakSink {
    fn channel(&self) -> Option<Arc<Channel>> {
        self.channel.as_ref().and_then(Weak::upgrade)
    }
    /// Keeps the channel open for as long as a report is owed.
    #[cfg(feature = "web")]
    pub fn hold(&self) -> Hold {
        Hold(self.channel())
    }
    pub fn emit(&self, event: ListenerEvent) {
        event.report(self.counts.as_ref().and_then(|counts| counts.server));
        if let Some(loss) = self.send(event) {
            loss.report();
        }
    }
    fn send(&self, event: ListenerEvent) -> Option<Loss> {
        send(&*self.channel()?, self.counts.as_deref(), event)
    }
    /// Serialize local sends with the streak transition. Invoke callbacks only afterwards.
    pub fn defer(&self, event: ListenerEvent) -> impl FnOnce() + use<> {
        let diagnostic = self
            .counts
            .as_ref()
            .and_then(|counts| event.diagnostic(counts.server));
        let loss = self.send(event);
        move || {
            if let Some(event) = diagnostic {
                straumr_diagnostics::report!(event);
            }
            if let Some(loss) = loss {
                loss.report();
            }
        }
    }
}

/// See [`WeakSink::hold`]. Nothing is in it if there is no channel, or none any more.
#[cfg(feature = "web")]
pub(crate) struct Hold(#[expect(dead_code, reason = "held for its drop")] Option<Arc<Channel>>);

/// The connection that something is reported for, and where to.
#[derive(Clone, Default)]
pub(crate) struct Whose {
    pub stream: Option<crate::StreamId>,
    pub info: ConnectionInfo,
    pub events: WeakSink,
    /// How many [`Owing`]s there are, if this is for one request alone and its
    /// connection wants to know what goes on for it.
    #[cfg(feature = "web")]
    pub busy: Option<Arc<AtomicUsize>>,
    /// That of the request, for what becomes of its upload and its reply.
    #[cfg(feature = "web")]
    pub reports: Option<Arc<Reports>>,
}
impl Whose {
    #[cfg(feature = "web")]
    #[cfg(feature = "h2")]
    pub(crate) fn on_stream(&self, number: crate::StreamId) -> Self {
        Self {
            stream: Some(number),
            ..self.clone()
        }
    }

    /// For an event of the diagnostics.
    #[cfg(any(
        feature = "stub",
        feature = "tls",
        all(feature = "web", feature = "tokio")
    ))]
    pub fn connection(&self) -> crate::model::ServerConnection {
        let counts = self.events.counts.as_ref();
        self.info
            .diagnostic(counts.and_then(|counts| counts.server))
    }
    /// The server has run a TLS handshake for this connection and found it to be in time. For the
    /// diagnostics alone, as [`EventSink::accepted`] is and for the same reason. The application
    /// finds the same in the `Info` of the connection.
    #[cfg(feature = "tls")]
    pub fn secured(&self, info: &crate::tls::Info) {
        straumr_diagnostics::report!(crate::telemetry::Event::ServerTlsEstablished {
            connection: self.connection(),
            handshake: info.handshake.negotiated,
        });
    }
    pub fn failure(&self, phase: Phase, failed: Failed) {
        self.events.emit(ListenerEvent::Failure {
            stream: self.stream,
            info: self.info,
            phase: failed.phase.unwrap_or(phase),
            cause: failed.cause,
            error: Reported::new(failed.into_error()),
        });
    }
    /// An upload that failed and was answered.
    pub fn upload_failure(&self, error: &ReceiveError) {
        self.failure(Phase::Body, error.clone().into());
    }
    /// Report how the upload of the request has failed, if it has and nobody did so
    /// before. Whoever may be the last to know calls this: the handler need not
    /// come back.
    #[cfg(feature = "web")]
    pub fn upload_over(&self) {
        if let Some(error) = self.reports.as_ref().and_then(|e| e.untold()) {
            self.failure(Phase::Body, error.clone().into());
        }
    }
    /// There was no room for this request, wherever that has come up. The first to say so
    /// is heard, and nobody is for a request that no driver has made.
    #[cfg(feature = "web")]
    pub fn refused(&self, refusal: &Refusal) {
        if self.reports.as_ref().is_some_and(|e| e.claim_refusal()) {
            self.turned_away(refusal.clone());
        }
    }
    /// The same before there is a request.
    #[cfg(feature = "web")]
    pub fn turned_away(&self, refusal: Refusal) {
        let counts = self.events.counts.as_ref();
        self.events.emit(ListenerEvent::Refused {
            stream: self.stream,
            info: self.info,
            refusal,
            total: counts.map_or(1, |counts| count(&counts.refused)),
        });
    }
    /// Share a response failure with just the workers whose readers are still present.
    #[cfg(feature = "web")]
    pub fn break_off(&self, failed: Failed) -> Failed {
        match &self.reports {
            Some(reports) => reports.reply.break_off(failed),
            None => failed,
        }
    }
    pub fn panicked(&self, phase: Phase) {
        self.events.emit(ListenerEvent::Panicked {
            stream: self.stream,
            info: self.info,
            phase,
        });
    }
    pub fn linger_limit(&self) {
        self.events
            .emit(ListenerEvent::LingerLimit { info: self.info });
    }
    /// For work that may outlast the connection. Ask while that is there: a
    /// worker could find the channel closed.
    #[cfg(feature = "web")]
    pub fn owing(self) -> Owing {
        if let Some(busy) = &self.busy {
            busy.fetch_add(1, Ordering::AcqRel);
        }
        Owing {
            _open: self.events.hold(),
            whose: self,
        }
    }
}
/// Held by whoever still has to report how some work went.
#[cfg(feature = "web")]
pub(crate) struct Owing {
    whose: Whose,
    _open: Hold,
}
#[cfg(feature = "web")]
impl Owing {
    pub fn panicked(&self, phase: Phase) {
        self.whose.panicked(phase);
    }
}
#[cfg(feature = "web")]
impl Drop for Owing {
    fn drop(&mut self) {
        if let Some(busy) = &self.whose.busy {
            busy.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[test]
fn dropped_events_counts_each_send_after_receiver_drop() {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let sink = EventSink::new(tx);
    drop(rx);
    assert_eq!(sink.dropped_events(), 0);
    for id in 1..=2 {
        sink.emit(ListenerEvent::AcceptFailed {
            listener: crate::ListenerId::default(),
            error: Reported::new(Arc::new(io::ErrorKind::Other.into())),
        });
        assert_eq!(sink.dropped_events(), id);
    }
}

/// However many find nobody there first, a loss by a full channel is the first of its kind.
#[test]
fn a_full_channel_is_told_at_each_doubling_and_one_without_a_reader_never() {
    let counts = Counts::of_server();
    let (tx, rx) = std::sync::mpsc::sync_channel(0);
    let (gone, _) = std::sync::mpsc::sync_channel(1);
    let event = || ListenerEvent::Stopping {
        kind: crate::StopKind::Graceful,
    };
    let mut told = Vec::new();
    for _ in 0..9 {
        assert!(send(&gone, Some(&counts), event()).is_none());
        if let Some(loss) = send(&tx, Some(&counts), event()) {
            assert_eq!(loss.server, counts.server());
            told.push(loss.total);
        }
    }
    drop(rx);
    assert_eq!(told, [1, 2, 4, 8]);
    assert_eq!(counts.dropped.load(Ordering::Relaxed), 18);
}

#[test]
fn the_connections_come_as_a_pair_that_stops_at_its_limit() {
    let counts = Arc::new(Counts::of_server());
    let stats = ServerStats::new(Arc::clone(&counts));
    assert_eq!(stats.connections(), Connections::default());
    for (open, idle) in [(3, 2), (u32::MAX, 0), (u32::MAX, u32::MAX)] {
        counts.publish(open as usize, idle as usize);
        assert_eq!(stats.connections(), Connections { open, idle });
    }
    #[cfg(target_pointer_width = "64")]
    {
        counts.publish(1 << 40, 1);
        let (open, idle) = (u32::MAX, 1);
        assert_eq!(stats.connections(), Connections { open, idle });
    }
}

#[test]
fn only_a_streak_has_an_end() {
    use std::time::Duration;
    let from = Streak::Wait(WaitsFor::Listeners);
    let mut failing = Failing::default();
    for _ in 0..2 {
        assert!(failing.succeeded(from).is_none());
        let start = Instant::now();
        assert!(failing.failed_at(start));
        assert!(!failing.failed_at(start + Duration::from_secs(1)));
        let ended = failing.succeeded_at(from, start + Duration::from_secs(3));
        assert!(
            matches!(ended, Some(ListenerEvent::Recovered { from: told, since_first_failure }) if told == from && since_first_failure==Duration::from_secs(3))
        );
    }
}
