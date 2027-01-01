//! Who is connected to a server, and how the server ends. This is one for every driver: a stop,
//! a cut, an eviction and the end of the drain are decided here, under one lock, and told to the
//! others in one order. A driver has only the means to reach a connection and to wake whoever
//! waits, see [`Reaches`].
use super::{ConnectionKey, Demand, Places, Stage};
use crate::{
    Admission, Cancelled, DrainReport, EventSink, ListenerEvent, ListensOn, StopKind, StopSource,
    events::Counts, locks::RegistryLock, time::Deadline,
};
use std::sync::Arc;
use straumr_base::time::Clock;
use straumr_base::{RankedGuard, panics::contain};

/// Why a connection is woken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// The server stops, and there is time for what goes on.
    Stop,
    /// Another peer needs the place.
    Evict,
    /// It is over, whatever goes on.
    Cut,
}

/// What the accept loop, or whoever waits for the end of the server, may want to hear of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// A connection has given its place back.
    Left,
    /// Somebody could make room for those that wait.
    Room,
    /// The server stops, or cuts off whoever is left.
    Stopped,
}

/// How the threads or the tasks of a server are reached. What to tell them, and when, is none of
/// its business.
pub(crate) trait Reaches {
    /// By what a connection is reached.
    type Holder;
    #[cfg(all(feature = "web", feature = "tokio"))]
    type Handle;
    #[cfg(all(feature = "web", feature = "tokio"))]
    fn handle(holder: &Self::Holder) -> Self::Handle;
    /// What is left to do for a connection once nothing is locked.
    type Call;
    /// Under the lock of the registry, so that the connection and whoever wakes it agree on what
    /// has been done to its socket. It runs no code of others.
    fn wake(
        holder: &mut Self::Holder,
        id: crate::ConnectionId,
        why: Why,
        reading: bool,
    ) -> Option<Self::Call>;
    /// The calls that came of that, with nothing locked.
    fn call(&self, calls: Vec<Self::Call>);
    /// With nothing locked. If nobody waits right now, whoever does so next has to find it.
    fn ring(&self, change: Change);
    /// Somebody has found that the drain time is over, before whoever waits for the drain. Where
    /// a session has its output behind a lock, that is held here, so this takes no other and calls
    /// nobody who does.
    fn expired(&self);
}

pub(crate) struct Registry<W> {
    pub(super) places: Places<W>,
    /// What a stop leaves the connections, once the server serves.
    pub drain: straumr_base::time::Timeout,
    pub stop: Stop,
    news: News,
}

/// What the run of the server has yet to tell of the stop. Whoever stops the server may be
/// anywhere, and the server may have ended before that thread gets to run again. So it only leaves
/// word here, and the run tells all of it, in order.
#[derive(Clone, Copy, Default)]
enum News {
    #[default]
    None,
    Graceful,
    Forced,
    GracefulThenForced,
}

/// The read and its interruption are observed under the same registry lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadRead {
    NotInterruptible,
    Waiting,
    CalledBack,
}

#[derive(Clone, Copy)]
pub(crate) enum Stop {
    No,
    /// Since then.
    Draining(straumr_base::time::Reading),
    /// A worker noticed the deadline under another lock. The listener
    /// still owes everyone the interruption.
    ExpiryPending,
    Cut(Cutoff),
    /// Nobody is left, or nobody could come.
    Clean,
}

#[derive(Clone, Copy)]
pub(crate) enum Cutoff {
    Expired,
    Forced,
}
impl From<Cutoff> for Cancelled {
    fn from(cutoff: Cutoff) -> Self {
        match cutoff {
            Cutoff::Expired => Self::DrainExpired,
            Cutoff::Forced => Self::Forced,
        }
    }
}

/// What has been asked of a server before it serves. There is nobody to tell of it and nobody to
/// drain yet, so only what it comes to counts, and no clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Pending {
    #[default]
    Running,
    Stopped,
    Aborted,
}
impl Pending {
    pub fn shutdown(self) -> Self {
        match self {
            Self::Running | Self::Stopped => Self::Stopped,
            Self::Aborted => Self::Aborted,
        }
    }
    pub fn abort(self) -> Self {
        Self::Aborted
    }
    /// How the registry of such a server begins. Nobody can come in after a stop, so the end of
    /// it is there already.
    fn begins(self) -> (Stop, News) {
        match self {
            Self::Running => (Stop::No, News::None),
            Self::Stopped => (Stop::Clean, News::Graceful),
            Self::Aborted => (Stop::Cut(Cutoff::Forced), News::Forced),
        }
    }
}

impl<W> Registry<W> {
    pub fn count(&self) -> usize {
        self.places.len()
    }
    pub fn woken(&self, id: crate::ConnectionId) -> bool {
        self.stopped() || self.places.evicted(id)
    }
    #[cfg(test)]
    pub fn grace(&self) -> straumr_base::time::Timeout {
        self.places.grace
    }
    pub fn stopped(&self) -> bool {
        !matches!(self.stop, Stop::No)
    }

    /// When the connections that are left have to end, or why they had to.
    /// Never while there is no stop. This looks at no clock.
    pub fn deadline(&self) -> Result<Deadline, Cancelled> {
        match self.stop {
            Stop::No | Stop::Clean => Ok(Deadline::Never),
            Stop::Draining(start) => Ok(Deadline::after(start, self.drain)),
            Stop::ExpiryPending => Err(Cancelled::DrainExpired),
            Stop::Cut(reason) => Err(reason.into()),
        }
    }

    /// The same at `now`. An abort that has come since the clock was asked
    /// counts, and not a time that ended after it.
    fn check(&mut self, now: straumr_base::time::Reading) -> Result<Deadline, Cancelled> {
        let end = self.deadline()?;
        if end.passed(now).expect("one server clock") {
            self.stop = Stop::ExpiryPending;
            return Err(Cutoff::Expired.into());
        }
        Ok(end)
    }
}

/// What there is of a server before it serves: whom it counts, who stops it, and whether somebody
/// has.
#[derive(Default)]
pub(crate) struct Before {
    pub counts: Arc<Counts>,
    /// Marked already unless `pending` is [`Running`](Pending::Running).
    pub stop: StopSource,
    pub pending: Pending,
}

/// The registry of a server that serves, with its stop and its clock.
pub(crate) struct Hall<D: Reaches> {
    state: RegistryLock<Registry<D::Holder>>,
    clock: straumr_base::Shared<dyn Clock>,
    /// The same stop for the application, which it hears of without this registry. It has its
    /// mark whenever `state` says that the server stops, for whoever hears of it there may ask
    /// here next.
    stop: StopSource,
    pub driver: D,
}

impl<D: Reaches> Hall<D> {
    /// How many connections there are is told to the counts. This asks no clock and runs no code
    /// of others.
    pub fn new(
        driver: D,
        clock: straumr_base::Shared<dyn Clock>,
        admission: &Admission,
        before: Before,
    ) -> Self {
        let Before {
            counts,
            stop: source,
            pending,
        } = before;
        let (stop, news) = pending.begins();
        debug_assert_eq!(source.is_marked(), pending != Pending::Running);
        Self {
            state: RegistryLock::new(Registry {
                places: Places::new(counts, admission.head_grace),
                drain: admission.drain_timeout,
                stop,
                news,
            }),
            clock,
            stop: source,
            driver,
        }
    }

    pub fn clock(&self) -> &straumr_base::Shared<dyn Clock> {
        &self.clock
    }
    pub fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.clock.as_ref())
    }
    pub fn lock(&self) -> RankedGuard<'_, Registry<D::Holder>> {
        self.state.lock()
    }
    #[cfg(test)]
    pub fn is_locked(&self) -> bool {
        self.state.try_lock().is_none()
    }
    #[cfg(any(test, feature = "web"))]
    pub fn token(&self) -> crate::StopToken {
        self.stop.token()
    }

    /// Take nobody any more, and give those that are there the drain time from now on. The
    /// clock can itself call back in here, so it is asked with nothing locked. Of several stops
    /// the first one that gets here counts, with its time.
    pub fn shutdown(&self) {
        if self.stopped() {
            return;
        }
        let now = self.now();
        let mut state = self.lock();
        if state.stopped() {
            return;
        }
        state.stop = Stop::Draining(now);
        state.news = News::Graceful;
        self.tell(state, Why::Stop);
    }

    /// Cut off everybody at once, unless the drain time has ended before.
    pub fn abort(&self) {
        // That is settled, and needs no clock.
        if matches!(self.lock().stop, Stop::Clean | Stop::Cut(_)) {
            return;
        }
        let now = self.now();
        let mut state = self.lock();
        // If it has, that is what ended them. One that ends as this comes may
        // be either, but the same for everybody.
        let _end = state.check(now);
        self.cut(state, Cutoff::Forced);
    }

    /// Cut off everybody, for `reason` if there is none yet. That is settled, and done as far as
    /// [`Reaches::wake`] does it, before any code of the application runs, which the server may
    /// be unwinding over. It is told also if nobody was left, for the report names it then.
    fn cut(&self, mut state: RankedGuard<'_, Registry<D::Holder>>, reason: Cutoff) {
        let reason = match state.stop {
            Stop::Clean | Stop::Cut(_) => return,
            Stop::ExpiryPending => Cutoff::Expired,
            Stop::No | Stop::Draining(_) => reason,
        };
        state.stop = Stop::Cut(reason);
        state.news = match state.news {
            News::Graceful | News::GracefulThenForced => News::GracefulThenForced,
            News::None | News::Forced => News::Forced,
        };
        self.tell(state, Why::Cut);
    }

    /// Of a stop that `state` has.
    fn tell(&self, mut state: RankedGuard<'_, Registry<D::Holder>>, why: Why) {
        self.stop.mark();
        let woken = state.places.holders_mut();
        let calls = woken.filter_map(|(id, reading, holder)| D::wake(holder, id, why, reading));
        let calls = calls.collect();
        drop(state);
        self.driver.ring(Change::Stopped);
        self.driver.call(calls);
        // Code of others, so it comes once the server has done its own part.
        self.stop.notify();
    }

    /// The next thing there is to tell of a stop, once each. Only the [`Term`] does.
    fn news(&self) -> Option<ListenerEvent> {
        let mut state = self.lock();
        let kind = match std::mem::take(&mut state.news) {
            News::None => return None,
            News::Graceful => StopKind::Graceful,
            News::Forced => StopKind::Forced,
            News::GracefulThenForced => {
                state.news = News::Forced;
                StopKind::Graceful
            }
        };
        Some(ListenerEvent::Stopping { kind })
    }

    /// How many more could come, which is nobody after a stop.
    pub fn free(&self, limit: usize) -> usize {
        let state = self.lock();
        if state.stopped() {
            return 0;
        }
        state.places.free(limit)
    }

    /// Take a place. None after a stop: that and the place are settled together.
    pub fn enter(
        self: &Arc<Self>,
        key: ConnectionKey,
        now: straumr_base::time::Reading,
        holder: D::Holder,
    ) -> Option<Seat<D>> {
        #[cfg(all(feature = "web", feature = "tokio"))]
        let handle = D::handle(&holder);
        let mut state = self.lock();
        if state.stopped() {
            return None;
        }
        state.places.admit(key, now, holder);
        Some(Seat {
            #[cfg(all(feature = "web", feature = "tokio"))]
            handle,
            hall: Arc::clone(self),
            key,
        })
    }

    /// Have connections make room for whoever waits at `now`. Which ones, and
    /// when to ask again if those are not enough.
    pub fn evict(
        &self,
        demand: Option<Demand>,
        limit: usize,
        now: straumr_base::time::Reading,
    ) -> (Vec<ConnectionKey>, Deadline) {
        let mut state = self.lock();
        if state.stopped() {
            return (Vec::new(), Deadline::Never);
        }
        let (victims, next) = state.places.evict(demand, limit, now);
        let calls = victims.iter().filter_map(|victim| {
            let reading = state.places.reading(victim.id);
            let holder = state.places.holder_mut(victim.id);
            D::wake(
                holder.expect("chosen under this lock"),
                victim.id,
                Why::Evict,
                reading,
            )
        });
        let calls = calls.collect();
        drop(state);
        self.driver.call(calls);
        (victims, next)
    }

    /// Whether the server stops. This takes no lock: every way into a stop leaves the mark
    /// before it lets go of the registry. What has been done to the sockets by then, only the
    /// registry says.
    pub fn stopped(&self) -> bool {
        self.stop.is_marked()
    }

    /// See [`Registry::deadline`]. While there is no stop this takes no lock. A connection asks
    /// before and after everything that it does, and all of them have the one registry.
    pub fn deadline(&self) -> Result<Deadline, Cancelled> {
        if !self.stopped() {
            return Ok(Deadline::Never);
        }
        self.lock().deadline()
    }

    /// When a stop ends the connections, or why it has, and the time it is by
    /// `clock`. Do not ask the clock once the connection is known to be over.
    /// The clock itself can stop the server or abort a drain, so check the
    /// registry after the sample whenever there is a stop.
    pub fn check(
        &self,
        clock: impl FnOnce() -> straumr_base::time::Reading,
    ) -> Result<(straumr_base::time::Reading, Deadline), Cancelled> {
        self.deadline()?;
        let now = clock();
        if !self.stopped() {
            return Ok((now, Deadline::Never));
        }
        // An abort may have come meanwhile. Nobody is told of the end before
        // it is the reason for everybody.
        let mut state = self.lock();
        let first = matches!(state.stop, Stop::Draining(_));
        let end = state.check(now);
        drop(state);
        if first && end.is_err() {
            // The run has yet to cut off the others, and may think it has time.
            self.driver.expired();
        }
        end.map(|end| (now, end))
    }

    /// Whoever is left once the drain is over is counted and cut off in one step.
    fn drain(&self, now: straumr_base::time::Reading) -> Drain {
        let mut state = self.lock();
        let count = state.places.len();
        if count > 0
            && let Ok(until) = state.check(now)
        {
            return Drain::Wait { until, count };
        }
        let report = match state.stop {
            Stop::ExpiryPending | Stop::Cut(Cutoff::Expired) => {
                DrainReport::Expired { survivors: count }
            }
            Stop::Cut(Cutoff::Forced) => DrainReport::Forced { survivors: count },
            Stop::Draining(_) | Stop::Clean | Stop::No => {
                state.stop = Stop::Clean;
                DrainReport::Clean
            }
        };
        if matches!(state.stop, Stop::ExpiryPending) {
            self.cut(state, Cutoff::Expired);
        }
        Drain::Over(report)
    }
}

/// The place of a connection, until this is dropped.
pub(crate) struct Seat<D: Reaches> {
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub handle: D::Handle,
    pub hall: Arc<Hall<D>>,
    pub key: ConnectionKey,
}
#[cfg(all(test, feature = "web", feature = "tokio"))]
impl<D: Reaches> Seat<D> {
    /// That of a connection without a server. Nobody waits for it, and nobody stops it here.
    pub fn alone(
        driver: D,
        whose: ConnectionKey,
        clock: straumr_base::Shared<dyn Clock>,
        holder: D::Holder,
    ) -> Self {
        let admission = Admission::default();
        let hall = Arc::new(Hall::new(driver, clock, &admission, Before::default()));
        let seat = hall.enter(whose, hall.now(), holder);
        seat.expect("nobody knows of the hall yet")
    }
}
/// What the connection does, for every driver. False if the place is another's: the connection has to close.
impl<D: Reaches> Seat<D> {
    /// A stop or an eviction, including one whose notification is still on its way.
    pub fn woken(&self) -> bool {
        self.hall.lock().woken(self.key.id)
    }
    pub fn begin_head(&self) -> bool {
        let now = self.hall.now();
        self.enter(|state| (!state.stopped()).then(|| state.places.head(now)))
    }
    pub fn claim(&self) -> bool {
        self.enter(|state| (!state.stopped()).then_some(Stage::Busy))
    }
    pub fn close<T>(&self, read: impl FnOnce(&D::Holder) -> T) -> (bool, T) {
        let mut state = self.hall.lock();
        let evicted = state.places.close(self.key.id);
        (
            evicted,
            read(
                state
                    .places
                    .holder(self.key.id)
                    .expect("seat owns its place"),
            ),
        )
    }
    pub fn reading(&self, interruptible: impl FnOnce(&D::Holder) -> bool) -> HeadRead {
        let state = self.hall.lock();
        let reads = state.places.reading(self.key.id)
            && state.places.holder(self.key.id).is_some_and(interruptible);
        if !reads {
            HeadRead::NotInterruptible
        } else if state.woken(self.key.id) {
            HeadRead::CalledBack
        } else {
            HeadRead::Waiting
        }
    }
    #[cfg(any(
        feature = "tls",
        feature = "h2",
        all(feature = "web", feature = "tokio")
    ))]
    pub fn evicted(&self) -> bool {
        self.hall.lock().places.evicted(self.key.id)
    }
    pub fn update<T>(&self, change: impl FnOnce(&mut D::Holder) -> T) -> T {
        let mut state = self.hall.lock();
        change(
            state
                .places
                .holder_mut(self.key.id)
                .expect("seat owns its place"),
        )
    }
    #[cfg(all(test, feature = "tls"))]
    pub fn force_eviction(&self) {
        assert!(self.hall.lock().places.evict_now(self.key.id));
    }
    #[cfg(all(test, feature = "web", feature = "tokio"))]
    #[cfg(feature = "h2")]
    pub fn mark_evicted(&self, demand: Option<Demand>, now: straumr_base::time::Reading) -> usize {
        self.hall.lock().places.evict(demand, 1, now).0.len()
    }
    pub fn idle(&self, since: straumr_base::time::Reading) -> bool {
        self.enter(|_| Some(Stage::Idle(since)))
    }
    pub fn resume(&self) {
        let now = self.hall.now();
        let _kept = self.enter(|state| Some(state.places.head(now)));
    }
    fn enter(&self, stage: impl FnOnce(&Registry<D::Holder>) -> Option<Stage>) -> bool {
        let mut state = self.hall.lock();
        let Some(stage) = stage(&state) else {
            return false;
        };
        let super::Entered::Kept { wake } = state.places.enter(self.key.id, stage) else {
            return false;
        };
        drop(state);
        if wake {
            self.hall.driver.ring(Change::Room);
        }
        true
    }
}
impl<D: Reaches> Drop for Seat<D> {
    fn drop(&mut self) {
        let holder = self.hall.lock().places.remove(self.key.id);
        // Closing a socket is none of the registry's business.
        drop(holder);
        self.hall.driver.ring(Change::Left);
    }
}

/// How a drain goes.
pub(crate) enum Drain {
    /// For this many connections. Ask again then, or when there is a [`Change`].
    Wait {
        until: Deadline,
        count: usize,
    },
    Over(DrainReport),
}
/// A server from the time it listens until it has ended, which this tells of. The channel is
/// open for as long as this is there. If it is dropped before the end, then whoever ran the
/// server was dropped or has panicked: that cuts off everybody, and there is no
/// [`Drained`](ListenerEvent::Drained).
pub(crate) struct Term<D: Reaches> {
    hall: Arc<Hall<D>>,
    sink: EventSink,
}
impl<D: Reaches> Term<D> {
    pub fn begin(hall: Arc<Hall<D>>, sink: EventSink, listeners: Vec<ListensOn>) -> Self {
        let term = Self { hall, sink };
        term.sink.emit(ListenerEvent::Listening { listeners });
        term
    }
    /// Close admission and start the drain together. Waiting for retired listener
    /// paths comes afterwards, even when the last listener failed.
    pub fn close<L, S>(&self, door: super::Door<L, S, D>) -> std::io::Result<()> {
        let result = door.close();
        self.hall.shutdown();
        self.tell();
        result
    }
    /// How it goes with the connections that are left after that, at `now`.
    pub fn drain(&self, now: straumr_base::time::Reading) -> Drain {
        let drain = self.hall.drain(now);
        self.tell();
        drain
    }
    /// The driver has let go of the application. Return the same snapshot we
    /// tell the channel, even when admission ended with an error.
    pub fn finish(
        self,
        admission: std::io::Result<()>,
        report: DrainReport,
    ) -> std::io::Result<DrainReport> {
        let sink = self.sink.clone();
        // Release the clock before reporting that the server drained.
        drop(self);
        sink.emit(ListenerEvent::Drained { report });
        match admission {
            Ok(()) => Ok(report),
            Err(error) => {
                let failure = crate::events::ServeFailure {
                    error,
                    drain: report,
                };
                Err(std::io::Error::new(failure.error.kind(), failure))
            }
        }
    }
    /// One at a time: if telling the first panics, the other is still there for the drop.
    fn tell(&self) {
        while let Some(event) = self.hall.news() {
            self.sink.emit(event);
        }
    }
}
impl<D: Reaches> Drop for Term<D> {
    /// This asks no clock, which may be what has panicked.
    fn drop(&mut self) {
        contain(|| self.hall.cut(self.hall.lock(), Cutoff::Forced));
        while let Some(event) = self.hall.news() {
            contain(|| self.sink.emit(event));
        }
    }
}
