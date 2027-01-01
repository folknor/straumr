//! A place belongs to a connection, even while its stream is lent out or
//! already gone. A timer or an output queue may observe its limits without
//! keeping the place occupied.
#[cfg(all(feature = "web", feature = "tokio"))]
use crate::admission::{Seat, Tokio};
use crate::{
    Cancelled, Phase, StopToken, TransportConfig,
    admission::Hall,
    blocking::listener::{Blocking, Slot},
    events::Whose,
    failure::Failed,
    goodbye::Disposition,
    locks::PhaseLock,
};
use std::sync::Arc;
use straumr_base::time::{Clock, Deadline, Reading};

#[derive(Clone)]
pub(crate) struct Limits(Arc<Bounds>);
struct Bounds {
    clock: straumr_base::Shared<dyn Clock>,
    total: Deadline,
    drain: Drain,
    ended: std::sync::OnceLock<Cancelled>,
}
enum Drain {
    None,
    Listener(Arc<Hall<Blocking>>),
    #[cfg(all(feature = "web", feature = "tokio"))]
    Task(Arc<Hall<Tokio>>),
}
impl Limits {
    fn new(clock: straumr_base::Shared<dyn Clock>, total: Deadline, drain: Drain) -> Self {
        Self(Arc::new(Bounds {
            clock,
            total,
            drain,
            ended: Default::default(),
        }))
    }
    #[cfg(all(test, feature = "web"))]
    pub fn hall(&self) -> &Arc<Hall<Blocking>> {
        let Drain::Listener(hall) = &self.0.drain else {
            panic!("a test listener")
        };
        hall
    }
    #[cfg(all(test, feature = "web"))]
    pub fn listener(
        hall: Arc<Hall<Blocking>>,
        total: Deadline,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        Self::new(clock, total, Drain::Listener(hall))
    }
    pub fn clock(&self) -> &straumr_base::Shared<dyn Clock> {
        &self.0.clock
    }
    #[cfg(any(feature = "web", feature = "tls"))]
    pub fn total(&self) -> Deadline {
        self.0.total
    }
    pub fn budget(&self) -> Result<(Reading, Deadline), Cancelled> {
        self.sample(|| straumr_base::time::now(self.clock().as_ref()))
    }
    pub fn sample(&self, now: impl FnOnce() -> Reading) -> Result<(Reading, Deadline), Cancelled> {
        if let Some(reason) = self.0.ended.get() {
            return Err(*reason);
        }
        let observed = match &self.0.drain {
            Drain::None => Ok((now(), Deadline::Never)),
            Drain::Listener(hall) => hall.check(now),
            #[cfg(all(feature = "web", feature = "tokio"))]
            Drain::Task(hall) => hall.check(now),
        };
        let result = crate::time::budget(self.0.total, observed);
        match result {
            Err(reason) => Err(self.remember(reason)),
            Ok(budget) => self.0.ended.get().map_or(Ok(budget), |reason| Err(*reason)),
        }
    }
    fn remember(&self, reason: Cancelled) -> Cancelled {
        *self.0.ended.get_or_init(|| reason)
    }
    #[cfg(feature = "web")]
    /// The wake and drop paths may be holding an output lock. Use the
    /// verdict already reached, or consult the registry without a clock.
    pub fn drain(&self) -> Result<Deadline, Cancelled> {
        if let Some(reason) = self.0.ended.get() {
            return Err(*reason);
        }
        match &self.0.drain {
            Drain::None => Ok(Deadline::Never),
            Drain::Listener(hall) => hall.deadline(),
            #[cfg(all(feature = "web", feature = "tokio"))]
            Drain::Task(hall) => hall.deadline(),
        }
        .map_err(|reason| self.remember(reason))
    }
    #[cfg(feature = "web")]
    pub fn deadline(&self) -> Result<Deadline, Cancelled> {
        Ok(crate::time::first(self.total(), self.drain()?))
    }
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub fn expire(&self) -> Cancelled {
        self.drain()
            .err()
            .unwrap_or_else(|| self.remember(Cancelled::ConnectionDeadline))
    }
    #[cfg(feature = "web")]
    pub fn lost(&self) -> Option<crate::failure::Loss> {
        (!std::thread::panicking()).then(|| crate::time::Halt::Over(self.reason()))
    }
    #[cfg(feature = "web")]
    pub fn reason(&self) -> Cancelled {
        // Whoever drops a task may be outside its runtime. A timer or
        // the server records its decision before dropping the task.
        self.drain().err().unwrap_or(Cancelled::Forced)
    }
}

#[must_use]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    Kept,
    Lost,
}
impl From<bool> for Claim {
    fn from(kept: bool) -> Self {
        if kept { Self::Kept } else { Self::Lost }
    }
}
#[derive(Clone, Copy)]
enum Change {
    Begin,
    Claim,
    Idle(Reading),
    Resume,
}

/// The phase is published to whoever may have to report an interrupted
/// connection. HTTP/2 can excuse an end provisionally, until another request.
pub(crate) struct Record(PhaseLock<State>);
struct State {
    phase: Phase,
    #[cfg(feature = "web")]
    end: End,
}
#[cfg(feature = "web")]
enum End {
    Active,
    Excused,
    Settled(Option<Failed>),
}
impl Default for Record {
    fn default() -> Self {
        Self(PhaseLock::new(State {
            phase: Phase::Setup,
            #[cfg(feature = "web")]
            end: End::Active,
        }))
    }
}
impl Record {
    pub fn phase(&self, phase: Phase) {
        self.0.lock().phase = phase;
    }
    pub fn current(&self) -> Phase {
        self.0.lock().phase
    }
    pub fn failure(&self, whose: &Whose, stopping: bool, failed: Failed) {
        let phase = self.current();
        if failed.phase.unwrap_or(phase) == Phase::Handshake
            && failed.handshake_interrupted(stopping)
        {
            return;
        }
        whose.failure(phase, failed);
    }
}

#[derive(Clone)]
pub(crate) struct Life(Arc<Connection>);
struct Connection {
    #[cfg(all(test, feature = "h2"))]
    trial: Option<Trial>,
    limits: Limits,
    place: Tenure,
}
enum Tenure {
    Listener(Arc<Slot>),
    Own {
        stop: StopToken,
        record: Record,
        whose: Whose,
    },
    #[cfg(all(feature = "web", feature = "tokio"))]
    Task {
        seat: Arc<Seat<Tokio>>,
        record: Record,
        whose: Whose,
    },
}
impl Life {
    fn new(cfg: &TransportConfig, start: Reading, place: Tenure) -> Self {
        let drain = match &place {
            Tenure::Own { .. } => Drain::None,
            Tenure::Listener(slot) => Drain::Listener(Arc::clone(slot.hall())),
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { seat, .. } => Drain::Task(Arc::clone(&seat.hall)),
        };
        let limits = Limits::new(
            cfg.clocks.clock().clone(),
            Deadline::after(start, cfg.connection_timeout),
            drain,
        );
        Self(Arc::new(Connection {
            limits,
            place,
            #[cfg(all(test, feature = "h2"))]
            trial: None,
        }))
    }
    pub fn attached(cfg: &TransportConfig, start: Reading, slot: &Arc<Slot>) -> Self {
        Self::new(cfg, start, Tenure::Listener(Arc::clone(slot)))
    }
    pub fn own(cfg: &TransportConfig, start: Reading, whose: Whose, stop: StopToken) -> Self {
        Self::new(
            cfg,
            start,
            Tenure::Own {
                whose,
                stop,
                record: Record::default(),
            },
        )
    }
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub fn task(
        cfg: &TransportConfig,
        start: Reading,
        seat: Arc<Seat<Tokio>>,
        whose: Whose,
    ) -> Self {
        Self::new(
            cfg,
            start,
            Tenure::Task {
                seat,
                whose,
                record: Record::default(),
            },
        )
    }
    pub fn limits(&self) -> &Limits {
        &self.0.limits
    }
    pub fn budget(&self) -> Result<(Reading, Deadline), Cancelled> {
        self.limits().budget()
    }
    /// Bound the operation by the connection and any drain in progress.
    /// Always charge an expired connection before a local timeout.
    pub fn until(
        &self,
        crate::time::Wait(local, budget): crate::time::Wait,
    ) -> crate::time::Transfer<(straumr_base::time::Remaining, Deadline)> {
        let (now, end) = self.budget()?;
        let end = local.earlier(end).expect("one connection clock");
        Ok((crate::time::left(end, now, budget)?, end))
    }
    pub fn time(&self) -> Reading {
        straumr_base::time::now(self.limits().clock().as_ref())
    }
    pub fn alive(&self) -> Result<(), Cancelled> {
        #[cfg(all(test, feature = "h2"))]
        if let Some(t) = &self.0.trial
            && t.expired.load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(Cancelled::ConnectionDeadline);
        }
        self.budget().map(drop)
    }
    pub fn slot(&self) -> Option<&Slot> {
        if let Tenure::Listener(slot) = &self.0.place {
            Some(slot)
        } else {
            None
        }
    }
    pub fn whose(&self) -> &Whose {
        match &self.0.place {
            Tenure::Listener(slot) => &slot.whose,
            Tenure::Own { whose, .. } => whose,
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { whose, .. } => whose,
        }
    }
    fn record(&self) -> &Record {
        match &self.0.place {
            Tenure::Listener(slot) => &slot.record,
            Tenure::Own { record, .. } => record,
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { record, .. } => record,
        }
    }
    pub fn phase(&self, phase: Phase) {
        self.record().phase(phase);
    }
    pub fn current(&self) -> Phase {
        self.record().current()
    }
    #[cfg(feature = "web")]
    pub fn token(&self) -> StopToken {
        match &self.0.place {
            Tenure::Listener(slot) => slot.hall().token(),
            Tenure::Own { stop, .. } => stop.clone(),
            #[cfg(feature = "tokio")]
            Tenure::Task { seat, .. } => seat.hall.token(),
        }
    }
    pub fn stopping(&self) -> bool {
        #[cfg(all(test, feature = "h2"))]
        if let Some(t) = &self.0.trial {
            return t.stopped.load(std::sync::atomic::Ordering::SeqCst);
        }
        match &self.0.place {
            Tenure::Listener(slot) => slot.stopping(),
            Tenure::Own { stop, .. } => stop.stopping(),
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { seat, .. } => seat.hall.stopped(),
        }
    }
    #[cfg(any(feature = "h2", all(feature = "web", feature = "tokio")))]
    pub fn evicted(&self) -> bool {
        #[cfg(all(test, feature = "h2"))]
        if let Some(t) = &self.0.trial {
            return t.evicted.load(std::sync::atomic::Ordering::SeqCst);
        }
        match &self.0.place {
            Tenure::Listener(slot) => slot.evicted(),
            Tenure::Own { .. } => false,
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { seat, .. } => seat.evicted(),
        }
    }
    pub fn woken(&self) -> bool {
        #[cfg(all(test, feature = "h2"))]
        if self.0.trial.is_some() {
            return self.stopping() || self.evicted();
        }
        match &self.0.place {
            Tenure::Listener(slot) => slot.woken(),
            Tenure::Own { stop, .. } => stop.stopping(),
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { seat, .. } => seat.woken(),
        }
    }
    /// From here on the connection never waits but on the poller, and says goodbye itself if its
    /// server stops or wants the place. Only a listener with threads ends a wait by the socket.
    #[cfg(feature = "h2")]
    pub fn never_waits(&self) {
        match &self.0.place {
            Tenure::Listener(slot) => slot.never_waits(),
            Tenure::Own { .. } => {}
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { .. } => {}
        }
    }
    pub fn watches(&self) -> bool {
        matches!(&self.0.place, Tenure::Own { stop, .. } if self.current() == Phase::Head && stop.can_stop())
    }
    pub fn reading(&self) -> bool {
        match &self.0.place {
            Tenure::Listener(slot) => slot.reading_head(),
            Tenure::Own { .. } => self.current() == Phase::Head,
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { .. } => self.current() == Phase::Head,
        }
    }
    pub fn leave(&self) -> Disposition {
        match &self.0.place {
            Tenure::Listener(slot) => slot.closing(),
            Tenure::Own { .. } => Disposition::Kept,
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { seat, .. } => {
                if seat.close(|_| ()).0 {
                    Disposition::Wanted
                } else {
                    Disposition::Kept
                }
            }
        }
    }
    fn change(&self, change: Change) -> Claim {
        #[cfg(all(test, feature = "h2"))]
        if let Some(t) = &self.0.trial {
            return t.change(change);
        }

        fn enter<D: crate::admission::Reaches>(
            seat: &crate::admission::Seat<D>,
            change: Change,
        ) -> bool {
            match change {
                Change::Claim => seat.claim(),
                Change::Begin => seat.begin_head(),
                Change::Idle(since) => seat.idle(since),
                Change::Resume => {
                    seat.resume();
                    true
                }
            }
        }
        match &self.0.place {
            Tenure::Listener(slot) => enter(&slot.seat, change),
            Tenure::Own { stop, .. } => !stop.stopping(),
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { seat, .. } => enter(seat, change),
        }
        .into()
    }
    /// Claim and begin_head are separate transitions. A claim also sets the phase.
    pub fn claim(&self, phase: Phase) -> Claim {
        let claim = self.change(Change::Claim);
        if claim == Claim::Kept {
            self.phase(phase);
        }
        claim
    }
    /// An additional HTTP/2 stream shares a busy place. Check the same
    /// registry under lock without changing the phase of the other streams.
    #[cfg(feature = "web")]
    #[cfg(feature = "h2")]
    pub fn additional(&self) -> Claim {
        (!self.woken()).into()
    }
    pub fn begin_head(&self) -> Claim {
        self.phase(Phase::Head);
        self.change(Change::Begin)
    }
    pub fn idle(&self, since: Reading) -> Claim {
        self.change(Change::Idle(since))
    }
    pub fn resume(&self) {
        let _place = self.change(Change::Resume);
    }
}

#[cfg(feature = "web")]
impl Life {
    fn listener(&self) -> bool {
        match &self.0.place {
            Tenure::Listener(_) => true,
            Tenure::Own { .. } => false,
            #[cfg(all(feature = "web", feature = "tokio"))]
            Tenure::Task { .. } => true,
        }
    }
    fn is_task(&self) -> bool {
        match &self.0.place {
            Tenure::Listener(_) | Tenure::Own { .. } => false,
            #[cfg(feature = "tokio")]
            Tenure::Task { .. } => true,
        }
    }
    pub fn excuse(&self, excused: bool) {
        let mut state = self.record().0.lock();
        if !matches!(state.end, End::Settled(_)) {
            state.end = if excused { End::Excused } else { End::Active };
        }
    }
    pub fn settle(&self, failure: Option<Failed>) {
        let mut state = self.record().0.lock();
        if matches!(state.end, End::Settled(_)) {
            return;
        }
        #[cfg(all(test, feature = "h2"))]
        if let Some(t) = &self.0.trial
            && t.listener
        {
            state.end = End::Settled(None);
            drop(state);
            if let Some(failed) = failure {
                t.reports.lock().push(failed);
            }
            return;
        }
        if !self.listener() {
            state.end = End::Settled(failure);
            return;
        }
        state.end = End::Settled(None);
        drop(state);
        if let Some(failed) = failure {
            self.record().failure(self.whose(), self.stopping(), failed);
        }
    }
    pub fn result(&self) -> Option<Result<(), Failed>> {
        match &mut self.record().0.lock().end {
            End::Active => None,
            End::Excused => Some(Ok(())),
            End::Settled(failed) => Some(failed.take().map_or(Ok(()), Err)),
        }
    }
    pub fn abandoned(&self) {
        let state = self.record().0.lock();
        if !matches!(state.end, End::Active) || state.phase.waits() {
            return;
        }
        drop(state);
        self.settle(Some(self.limits().reason().into()));
    }
}

#[cfg(feature = "web")]
pub(crate) struct Guard<'a> {
    life: &'a Life,
    done: bool,
}
#[cfg(feature = "web")]
impl<'a> Guard<'a> {
    pub fn new(life: &'a Life) -> Self {
        Self { life, done: false }
    }
    pub fn finish(&mut self, ran: Result<(), Failed>) {
        self.done = true;
        self.life.settle(ran.err());
    }
}
#[cfg(feature = "web")]
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        // A panic of the connection is told as one. That of a task is caught before it gets
        // here, so whatever unwinds over a task is another's, and cuts this one off.
        if !self.done && (self.life.is_task() || !std::thread::panicking()) {
            self.life.abandoned();
        }
    }
}
#[cfg(all(test, feature = "web"))]
impl Default for Life {
    fn default() -> Self {
        let cfg = TransportConfig {
            connection_timeout: straumr_base::time::Timeout::Off,
            ..Default::default()
        };
        Self::own(
            &cfg,
            cfg.clocks.now(),
            Whose::default(),
            StopToken::default(),
        )
    }
}

#[cfg(all(test, feature = "h2"))]
mod trial;
#[cfg(all(test, feature = "h2"))]
use trial::Trial;

#[cfg(all(feature = "web", feature = "tokio"))]
pub(crate) enum Unfinished {
    Over(Cancelled),
    Failed(Failed),
}
#[cfg(all(feature = "web", feature = "tokio"))]
impl Life {
    /// A timer may win the race with the wake of a recalled connection.
    /// An independent failure still counts, even if it looks like a timeout.
    pub fn interrupted(&self, unfinished: Unfinished) -> Option<Failed> {
        match unfinished {
            Unfinished::Failed(failed) => Some(failed),
            Unfinished::Over(_) if !matches!(self.record().0.lock().end, End::Active) => None,
            Unfinished::Over(_) if self.current().waits() && self.woken() => None,
            Unfinished::Over(reason) => Some(reason.into()),
        }
    }
}

#[cfg(feature = "web")]
#[test]
fn a_later_abort_cannot_change_what_ended_the_connection() {
    let hall = Hall::detached();
    let clock = crate::clock::system();
    let now = straumr_base::time::now(clock.as_ref());
    let limits = Limits::listener(Arc::clone(&hall), Deadline::At(now), clock);
    let ended = Cancelled::ConnectionDeadline;
    assert_eq!(limits.sample(|| now).unwrap_err(), ended);
    hall.abort();
    assert_eq!(limits.deadline().unwrap_err(), ended);
    assert_eq!(limits.reason(), ended);
    assert_eq!(
        limits.sample(|| panic!("the end is known")).unwrap_err(),
        ended
    );
}

#[cfg(feature = "web")]
#[test]
fn an_abandoned_listener_task_never_asks_the_clock() {
    let clock = straumr_test_host::AskedClock::new(|| panic!("clock in teardown"));
    let limits = Limits::listener(Hall::detached(), Deadline::Never, clock.handle());
    assert_eq!(limits.reason(), Cancelled::Forced);
    assert!(matches!(
        limits.lost(),
        Some(crate::time::Halt::Over(Cancelled::Forced))
    ));
}
