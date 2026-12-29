//! Admission to a connection, and a single-producer, single-reader
//! response pipe.
use super::*;
use crate::{
    error::{Evidence, Phase},
    locks::{BinLock, CapacityLock, LastWordLock, PipeLock, ProgressLock, StageLock},
};
use futures_util::task::AtomicWaker;
use std::{
    collections::VecDeque,
    sync::{Weak, atomic::AtomicUsize},
};
use straumr_base::{RankedGuard, wakers::CallerWaker};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
enum ConnState {
    #[default]
    Open,
    // The initial reservation is the only job that may be admitted.
    SingleUse(Retirement),
    /// `None` says that a failure ended it, which is told once the pump is done. A reason that
    /// comes after that is none.
    Draining(Option<Retirement>),
    Closed,
}

/// One lock over everything that a reservation, an admission, an abandoned
/// exchange, a retirement and an expiry decide from, so that each of them
/// is a single step to the others.
#[derive(Default)]
struct Shared {
    state: ConnState,
    /// Requests the pump has not taken yet. They own this capacity through
    /// their places. [`Line`] belongs to the pump alone and empties the
    /// queue for good when that goes away, which breaks the cycle.
    queue: VecDeque<Job>,
    /// What an admitted exchange does to the connection when its caller
    /// gives it up, if it cannot be ended on its own.
    abandoned: Option<Retirement>,
    /// Such an exchange still waits for the pump to end it.
    reap: bool,
    /// Places that are not free: what admission counts, which also bounds
    /// the bodies callers hold on to.
    used: usize,
    max: usize,
    /// From checkin on.
    site: Option<Site>,
    /// Places that need the wire. A complete body still waiting for its
    /// reader does not.
    leases: usize,
    /// So many requests have begun, whatever has become of them.
    requests: u64,
    /// Set when the pump observes an idle wire. The next reservation
    /// checks and clears it under this same lock, even if the timer
    /// has fired but the pump has yet to run.
    idle_end: Option<Deadline>,
    /// Set when the pump first sees the connection idle without a permit, and cleared with the
    /// next reservation or permit. It is never before that one's time, which goes on as well.
    excess_end: Option<Deadline>,
    /// So many have been queued. Each has the number that this was then.
    jobs: u64,
    /// The connection failed before any request began on it, and the pump
    /// still looks whether the peer said why. Requests wait for that.
    settling: bool,
    /// The last `GOAWAY` of the peer. An exchange has it from here when it is
    /// done with the wire, which every one is by [`Self::settle`], whether it
    /// ended, was refused or was given up.
    goaway: Option<PeerGoAway>,
    /// When the pool lost the connection: a number in the same order as
    /// [`Site::opened`], from the step in which it stopped being open. An
    /// exchange has it from here as it has the `goaway`, so all that go down
    /// with one connection have the same, whenever their callers run. `None`
    /// also if it was over before it was in the pool, where nobody else had a
    /// place on it.
    retired: Option<Stamp>,
    /// See [`Error::connection_ended_without_input`]. The pump sets it once it has seen that end,
    /// and never while it still looks. An exchange has it from here as it has the `goaway`.
    ended_without_input: bool,
}
/// What a connection shares with others of its origin. With it, the pump can retire an excess
/// connection without taking the pool lock or waiting for another checkout.
struct Site {
    /// The idle permits, shared across all routes of the origin.
    idle_room: Arc<AtomicUsize>,
    /// Held only while idle. An idle connection without one is there for a moment more: see
    /// [`Shared::excess_end`].
    permit: bool,
    waiting: Arc<Waiting>,
    /// The connection itself, for the offers there.
    cap: Weak<dyn Room>,
    /// When it came into the pool, in the order of `count`.
    opened: Stamp,
    /// The pool's, for what comes in and what goes.
    count: Arc<Sequence>,
}
impl Site {
    /// Whether the connection, which is idle, has a permit to stay so, or gets one now.
    fn permitted(&mut self) -> bool {
        self.permit = self.permit
            || self
                .idle_room
                .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                .is_ok();
        self.permit
    }
    fn leave_idle(&mut self) {
        if std::mem::take(&mut self.permit) {
            self.idle_room.fetch_add(1, SeqCst);
        }
    }
}
impl Shared {
    /// Places that a new request can have.
    fn free(&self) -> usize {
        match self.state {
            ConnState::Open => self.max.saturating_sub(self.used),
            _ => 0,
        }
    }
    /// Offers what is free to the callers that wait.
    fn offer(&self) -> Calls {
        match &self.site {
            Some(site) => site.waiting.offer(&site.cap, site.opened, self.free()),
            None => Calls::default(),
        }
    }
    /// There may be fewer places than were offered.
    fn trim(&self) {
        if let Some(site) = &self.site {
            site.waiting.trim(&site.cap, self.free());
        }
    }
    /// Returns what stage the place was at. Unless the connection is retired,
    /// one that comes free takes [`Capacity::release`] before the lock goes.
    fn settle(&mut self, place: &Place, to: Stage) -> Stage {
        let mut stage = place.stage.lock();
        let from = std::mem::replace(&mut *stage, to);
        if from != Stage::Free && to == Stage::Free {
            if from == Stage::Admitted
                && let Some(reason) = self.abandoned
            {
                self.drain(reason);
            }
            self.used -= 1;
        }
        if from.on_wire() && !to.on_wire() {
            self.leases -= 1;
            place.pipe.progress.over(self);
        }
        from
    }
    /// The pump has no more to do for the place. Whether the wire is free now, and was
    /// not before this.
    fn leave_wire(&mut self, place: &Place) -> bool {
        let on_wire = place.stage.lock().on_wire();
        on_wire && {
            self.settle(place, Stage::Read);
            self.leases == 0
        }
    }
    /// Settled here and not when the pump gets to answer it, so that a
    /// caller giving up in between cannot cost the connection.
    fn refuse<N>(&mut self, job: &Job<N>) {
        job.place().pipe.progress.finish(Dispatch::NotSent);
        self.settle(job.place(), Stage::Free);
    }
    /// The pump has nothing left to wait for and only has to run to its
    /// end. This is for good: no place can be reserved any more.
    fn leaving(&self) -> bool {
        match self.state {
            ConnState::Open => false,
            ConnState::SingleUse(_) | ConnState::Draining(_) => self.leases == 0,
            ConnState::Closed => true,
        }
    }
    fn leave_idle(&mut self) {
        if self.idle()
            && let Some(site) = &mut self.site
        {
            site.leave_idle();
        }
    }
    /// Idle beyond the limit of its origin.
    fn excess(&mut self) -> bool {
        self.idle() && self.site.as_mut().is_some_and(|site| !site.permitted())
    }
    /// The connection may have become idle. Returns whether the pump has yet to see that it is
    /// excess, and to count the time of that.
    fn rest(&mut self) -> bool {
        if self.excess() {
            return self.excess_end.is_none();
        }
        self.excess_end = None;
        false
    }
    /// Retires a connection that nobody holds and whose time is up. The pump asks, and so does
    /// every reservation, since the pump can be late. A permit can have come free by the end of
    /// an excess connection's time.
    fn over(&mut self, now: Instant) -> bool {
        let passed = |end: Option<Deadline>| end.is_some_and(|end| end.passed(now));
        if passed(self.idle_end) {
            self.drain(Retirement::IdleTimeout);
            return true;
        }
        if !passed(self.excess_end) {
            return false;
        }
        if self.excess() {
            self.drain(Retirement::IdleLimit);
            return true;
        }
        self.excess_end = None;
        false
    }
    /// Without a reason it is for a failure.
    fn drain(&mut self, reason: impl Into<Option<Retirement>>) {
        self.leave_idle();
        self.retire();
        self.state.drain(reason.into());
        self.trim();
    }
    /// Before the state changes, for good. The first time is what counts.
    fn retire(&mut self) {
        if self.state == ConnState::Open
            && let Some(site) = &self.site
        {
            self.retired = Some(site.count.issue());
        }
    }
    fn idle(&self) -> bool {
        self.state == ConnState::Open && self.used == 0
    }
}

/// The answer to whether an idle connection's time is up.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Expiry {
    /// Somebody holds the wire, or is about to use it.
    Leased,
    At(Deadline),
    /// The connection now drains: no reservation can be made any more.
    Expired,
}

/// What a request is told that can no longer begin on the connection, if
/// there is more to say than that it is closed.
///
/// The cause in it can be anybody's, and can do anything when it is dropped,
/// or hold a response of this very connection. So only the pump and the
/// requests that have not begun own it. The capacity, which the pool has too,
/// knows of it while one of those is there.
#[derive(Default)]
struct LastWord(LastWordLock<Option<Error>>);
impl LastWord {
    fn set(&self, error: Error) -> Option<Error> {
        let mut word = self.0.lock();
        word.replace(error)
    }
    fn get(&self) -> Error {
        let word = self.0.lock();
        word.clone()
            .unwrap_or_else(|| Error::new(ErrorKind::ConnectionClosed))
    }
}

/// How a connection ended for the requests that are still waiting.
pub(super) struct Ending {
    /// For diagnostics, which hear of it even if nobody waits.
    pub(super) failure: HttpFailure,
    pub(super) refusal: Error,
    /// The peer said why, which is worth more than a failure of our own to
    /// write to it.
    pub(super) explained: bool,
}

/// A connection as the slots and the callers that wait know it. They, the pool and the requests that
/// a connection has lead from one to the other in circles, and whoever spawns a request has the
/// compiler look through all of them to see that it is `Send`. It gives up at 128 types within each
/// other. With this it does not get from those to the connection. `tests/send_depth.rs` keeps an eye
/// on how much is left.
pub(super) trait Room: Send + Sync {
    /// See [`Capacity::leaving`].
    fn leaving(&self) -> bool;
    /// Wakes the pump.
    fn call(&self);
    /// See [`Capacity::withdraw`].
    fn withdraw(&self, waiter: waiting::WaiterId) -> Calls;
}
impl Room for Capacity {
    fn leaving(&self) -> bool {
        Self::leaving(self)
    }
    fn call(&self) {
        self.wake.wake();
    }
    fn withdraw(&self, waiter: waiting::WaiterId) -> Calls {
        Self::withdraw(self, waiter)
    }
}

pub(super) struct Capacity {
    connection: ClientConnection,
    shared: CapacityLock<Shared>,
    /// Of the pump, a task of our own. So it can be woken with a lock held.
    pub(super) wake: AtomicWaker,
    last_word: Weak<LastWord>,
}
impl Capacity {
    fn lock(&self) -> RankedGuard<'_, Shared> {
        self.shared.lock()
    }
    #[cfg(test)]
    pub(super) fn retired(&self) -> Option<Stamp> {
        self.lock().retired
    }
    #[cfg(test)]
    pub(super) fn set_max(&self, max: usize) {
        self.update(max, None, None);
    }
    /// What the engine knows now. In one step with the retirement that comes of
    /// it, so that a request refused for a `GOAWAY` learns of that. Without a
    /// `goaway` an earlier one stays.
    pub(super) fn update(
        &self,
        max: usize,
        goaway: Option<PeerGoAway>,
        retire: Option<Retirement>,
    ) {
        let mut shared = self.lock();
        shared.max = max;
        shared.goaway = goaway.or(shared.goaway);
        if let Some(reason) = retire {
            shared.drain(reason);
        }
        let _released = Self::release(shared);
    }
    /// There may be a free place. Returns whether the pump has to be woken, and
    /// what wakes the callers that wait for a place.
    fn release(mut shared: RankedGuard<'_, Shared>) -> (bool, Calls) {
        let excess = shared.rest();
        let calls = shared.offer();
        (excess || shared.leaving() || calls.offered, calls)
    }
    /// A caller does not take the place that it was offered.
    pub(super) fn withdraw(&self, waiter: waiting::WaiterId) -> Calls {
        let shared = self.lock();
        let calls = match &shared.site {
            Some(site) => {
                let (cap, free) = (&site.cap, shared.free());
                site.waiting.withdraw(cap, site.opened, free, waiter)
            }
            None => Calls::default(),
        };
        drop(shared);
        if calls.offered {
            self.wake.wake();
        }
        calls
    }
    /// Sees to the offers whose time is over. Returns when the next one's is.
    pub(super) fn lapse(&self, now: Instant) -> Deadline {
        let shared = self.lock();
        let Some(site) = &shared.site else {
            return Deadline::NEVER;
        };
        let (calls, next) = site
            .waiting
            .lapse(&site.cap, site.opened, shared.free(), now);
        drop(shared);
        drop(calls);
        next
    }
    /// Takes the next request out of the queue, if it is one that can begin. One that can never
    /// go out does not wait for that.
    ///
    /// Whoever gives up a request before this admits it can be sure that
    /// nothing of it is sent, and the connection does not suffer.
    pub(super) fn next(&self, now: Instant, ready: Ready) -> Next {
        let mut shared = self.lock();
        if shared.reap {
            return Next::Reap;
        }
        if shared.settling {
            return Next::Idle;
        }
        let Some(first) = shared.queue.front() else {
            return Next::Idle;
        };
        let refusal = if first.end.passed(now) {
            Some(Error::new(ErrorKind::TotalTimeout))
        } else if !shared.state.admits() {
            Some(self.last_word().get())
        } else {
            None
        };
        let ready = match ready {
            Ready::Nobody => false,
            Ready::Anybody => true,
            Ready::Only(number) => first.number == number,
        };
        if refusal.is_none() && !ready {
            return Next::Idle;
        }
        let Some(job) = shared.queue.pop_front() else {
            return Next::Idle;
        };
        if let ConnState::SingleUse(reason) = shared.state {
            shared.state = ConnState::Draining(Some(reason));
        }
        if let Some(error) = refusal {
            shared.refuse(&job);
            let _released = Self::release(shared);
            return Next::Refused(job, error);
        }
        shared.settle(job.place(), Stage::Admitted);
        Next::Admitted(job)
    }
    /// The next request, if there is one that may still begin.
    pub(super) fn queued(&self) -> Option<Queued> {
        let shared = self.lock();
        let admits = shared.state.admits() && !shared.settling;
        let job = shared.queue.front().filter(|_| admits)?;
        Some(Queued {
            number: job.number,
            host: job.req.head.host.clone(),
            connect_end: job.connect_end,
            end: job.end,
        })
    }
    /// Whether callers have given up exchanges since this was last asked.
    /// Look for them after this, and [`Pipe::cancel`] shows every one.
    pub(super) fn take_reap(&self) -> bool {
        std::mem::take(&mut self.lock().reap)
    }
    /// Gives the request back if it can no longer go out.
    fn push(&self, job: Job<()>) -> Option<Job<()>> {
        let mut shared = self.lock();
        if !shared.state.admits() && !shared.settling {
            shared.refuse(&job);
            return Some(job);
        }
        shared.jobs = shared
            .jobs
            .checked_add(1)
            .expect("job identities exhausted");
        let number = JobId(shared.jobs);
        let Job {
            delivery,
            req,
            connect_end,
            end,
            ..
        } = job;
        shared.queue.push_back(Job {
            number,
            delivery,
            req,
            connect_end,
            end,
        });
        drop(shared);
        self.wake.wake();
        None
    }
    pub(super) fn leaving(&self) -> bool {
        self.lock().leaving()
    }
    pub(super) fn drain(&self, reason: Retirement) {
        self.lock().drain(reason);
    }
    /// Nobody has the pool's side of it any more.
    fn let_go(&self) {
        let mut shared = self.lock();
        let reason = if shared.site.is_some() {
            Retirement::PoolClosed
        } else {
            Retirement::AdmissionAbandoned
        };
        shared.drain(reason);
    }
    fn last_word(&self) -> Arc<LastWord> {
        self.last_word.upgrade().unwrap_or_default()
    }
    /// A request has begun. Returns its one-based ordinal.
    pub(super) fn begun(&self) -> u64 {
        let mut shared = self.lock();
        shared.requests += 1;
        shared.requests
    }
    /// Whether a request has begun.
    pub(super) fn served(&self) -> bool {
        self.lock().requests > 0
    }
    /// Whoever has not begun is told `refusal`. If something else had closed the
    /// connection to them before, that stays the reason. Without a `reason` the
    /// connection itself failed, and the pump ends with that.
    /// With `settle` nobody is told yet: see [`Shared::settling`].
    pub(super) fn fail(&self, reason: Option<Retirement>, refusal: Error, settle: bool) {
        let mut shared = self.lock();
        let mut displaced = None;
        if shared.state.admits() {
            displaced = self.last_word().set(refusal);
            shared.settling = settle;
        }
        shared.drain(reason);
        drop(shared);
        drop(displaced);
    }
    /// The transport has given its end, and nothing before that. To be said before anybody is
    /// told of the end.
    pub(super) fn ended_without_input(&self) {
        self.lock().ended_without_input = true;
    }
    /// Whether the pump is done once no exchange is active. Unlike for
    /// `leaving`, requests may be queued: they are refused.
    pub(super) fn drained(&self) -> bool {
        let shared = self.lock();
        if shared.settling && shared.leases > 0 {
            return false;
        }
        match shared.state {
            ConnState::Open => false,
            ConnState::SingleUse(_) => shared.leases == 0,
            ConnState::Draining(_) | ConnState::Closed => true,
        }
    }
    /// Retire the connection if nobody has leased it for `timeout`, or if it has been idle beyond
    /// the limit of its origin for [`EXCESS_TIME`]. Each time runs from when the pump first saw
    /// that, which the wake of the last lease, or of the last reader, asks it to do at once.
    pub(super) fn expire(&self, now: Instant, timeout: Duration) -> Expiry {
        let mut shared = self.lock();
        if shared.leases != 0 {
            return Expiry::Leased;
        }
        let mut end = *shared
            .idle_end
            .get_or_insert_with(|| Deadline::after(now, timeout));
        // First, or one that goes now could take the permit for which another waits.
        if shared.over(now) {
            return Expiry::Expired;
        }
        if shared.rest() {
            shared.excess_end = Some(Deadline::after(now, EXCESS_TIME));
        }
        if let Some(excess) = shared.excess_end {
            end = end.min(excess);
        }
        Expiry::At(end)
    }
    /// Something the first time only.
    pub(super) fn close(&self, mut ending: Option<Ending>) -> Option<Closed> {
        let mut shared = self.lock();
        let earlier = match shared.state {
            ConnState::Open => None,
            ConnState::SingleUse(reason) => Some(reason),
            ConnState::Draining(reason) => reason,
            ConnState::Closed => return None,
        };
        let admitted = shared.state.admits();
        let settling = std::mem::take(&mut shared.settling);
        shared.leave_idle();
        shared.retire();
        shared.state = ConnState::Closed;
        shared.trim();
        let end = match &ending {
            Some(Ending { failure, .. }) => Some(HttpConnectionEnd::Failed {
                earlier,
                failure: *failure,
            }),
            None => earlier.map(HttpConnectionEnd::Retired),
        };
        let requests = shared.requests;
        let code = shared.goaway.map(|goaway| goaway.code.value());
        let word = self.last_word();
        // What first closed the connection to new requests is what they are
        // told. An ending that comes too late for that has a cause, so it goes with the
        // parameter, after the lock.
        let displaced = ending
            .take_if(|ending| admitted || settling && ending.explained)
            .and_then(|ending| word.set(ending.refusal));
        let left = std::mem::take(&mut shared.queue);
        for job in &left {
            shared.refuse(job);
        }
        Some(Closed {
            end,
            requests,
            code,
            left,
            refusal: word.get(),
            displaced,
        })
    }
}
pub(super) struct Closed {
    /// `None` if nothing says why, which cannot happen.
    pub(super) end: Option<HttpConnectionEnd>,
    pub(super) requests: u64,
    code: Option<u32>,
    left: VecDeque<Job>,
    refusal: Error,
    displaced: Option<Error>,
}

/// What the pump is done with and somebody else made: the readers of requests
/// and the causes of failures. Dropping one can panic, or wait for a place in
/// the pool. So it comes last, when everybody has an answer and the
/// connection's own place is free.
#[derive(Default)]
pub(super) struct Bin(BinLock<Vec<Box<dyn Send>>>);
impl Bin {
    pub(super) fn keep(&self, spent: impl Send + 'static) {
        let mut bin = self.0.lock();
        bin.push(Box::new(spent));
    }
}
impl Drop for Bin {
    fn drop(&mut self) {
        to_each(std::mem::take(&mut self.0).into_inner(), drop);
    }
}
impl ConnState {
    /// Whether a request that has a reservation may still go out.
    fn admits(self) -> bool {
        matches!(self, Self::Open | Self::SingleUse(_))
    }
    fn drain(&mut self, reason: Option<Retirement>) {
        match *self {
            Self::Open => *self = Self::Draining(reason),
            Self::SingleUse(first) => *self = Self::Draining(Some(first)),
            Self::Draining(_) | Self::Closed => {}
        }
    }
}

#[test]
fn entry_drop_preserves_explicit_retirement() {
    // A failure that is still to be told comes first too.
    for first in [Some(Retirement::EvictedForHost), None] {
        let mut state = ConnState::Open;
        state.drain(first);
        state.drain(Some(Retirement::PoolClosed));
        assert_eq!(state, ConnState::Draining(first));
    }
}

/// How far an exchange has come, as far as its connection is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Reserved, or queued. Nothing of it has been encoded.
    Waiting,
    Admitted,
    /// Done with the wire. The caller still holds the response.
    Read,
    Free,
}
impl Stage {
    fn on_wire(self) -> bool {
        matches!(self, Self::Waiting | Self::Admitted)
    }
}
/// One exchange's place in the capacity of its connection. The caller has
/// it through a [`Hold`] and the pump through a [`Lease`].
pub(super) struct Place {
    cap: Arc<Capacity>,
    pipe: Arc<Pipe>,
    /// Changed only by [`Shared::settle`], under the capacity's lock.
    stage: StageLock<Stage>,
}
#[cfg(test)]
impl Place {
    pub(super) fn stage(&self) -> Stage {
        *self.stage.lock()
    }
}
/// The pump's side of a place: the claim on the wire.
struct Lease(Arc<Place>);
impl Drop for Lease {
    fn drop(&mut self) {
        let cap = &self.0.cap;
        let last = {
            let mut shared = cap.lock();
            shared.leave_wire(&self.0)
        };
        if last {
            cap.wake.wake();
        }
    }
}
/// The caller's side of a place, from the reservation until the response
/// has been read. Dropping it gives up the exchange, and that takes effect
/// here and not when the pump gets to it: a caller that goes on to send
/// again finds the place free, or the connection out of its way.
struct Hold(Arc<Place>);
impl Drop for Hold {
    fn drop(&mut self) {
        let Place { cap, pipe, .. } = &*self.0;
        // The pump can have the pipe for longer, and is not to be the one that drops this. It
        // goes behind everything below: it is the caller's, and can do anything then.
        let _waker = pipe.data.lock().reader.take();
        let mut withdrawn = None;
        let calls = {
            let mut shared = cap.lock();
            match shared.settle(&self.0, Stage::Free) {
                Stage::Waiting => {
                    pipe.progress.finish(Dispatch::NotSent);
                    let mut jobs = shared.queue.iter();
                    let at = jobs.position(|job| Arc::ptr_eq(job.place(), &self.0));
                    withdrawn = at.and_then(|at| shared.queue.remove(at));
                }
                Stage::Admitted => {
                    // Whoever gets the place next must not reach the peer
                    // before the pump has ended this exchange.
                    pipe.cancel.store(true, SeqCst);
                    shared.reap = true;
                }
                Stage::Read => {
                    let (wake, _calls) = Capacity::release(shared);
                    if wake {
                        cap.wake.wake();
                    }
                    return;
                }
                Stage::Free => return,
            }
            Capacity::release(shared).1
        };
        // The pump comes first: a waker of a caller can run any code.
        cap.wake.wake();
        drop(calls);
        // Last: a reader of the caller's can take its time to drop, or
        // panic.
        drop(withdrawn);
    }
}

/// The pool's side of a connection. Dropping it retires the connection,
/// which ends once the exchanges under way are over.
pub(crate) struct Entry {
    cap: Arc<Capacity>,
}
impl Entry {
    pub(super) fn open(
        connection: ClientConnection,
        protocol: Protocol,
        limit: usize,
        single: Option<Retirement>,
        abandoned: Option<Retirement>,
    ) -> (Self, Reservation, Line) {
        let last_word = Arc::default();
        let bin = Arc::<Bin>::default();
        bin.keep(Arc::clone(&last_word));
        let cap = Arc::new(Capacity {
            connection,
            shared: CapacityLock::default(),
            wake: AtomicWaker::default(),
            last_word: Arc::downgrade(&last_word),
        });
        cap.update(limit, None, None);
        cap.lock().abandoned = abandoned;
        let entry = Entry { cap };
        let line = Line {
            starting_thread: false,
            cap: entry.capacity(),
            protocol,
            _last_word: last_word,
            bin,
        };
        // The request it was opened for, whatever the limit.
        let reservation = entry.place(&mut entry.cap.lock());
        if let Some(reason) = single {
            entry.cap.lock().state = ConnState::SingleUse(reason);
        }
        (entry, reservation, line)
    }
    pub(super) fn capacity(&self) -> Arc<Capacity> {
        Arc::clone(&self.cap)
    }

    /// The connection takes no more requests and has none under way.
    pub fn leaving(&self) -> bool {
        self.cap.leaving()
    }
    /// Installed at checkin while the initial reservation is held. Returns when
    /// that was, in the order of `count`.
    pub fn join(
        &self,
        idle_room: Arc<AtomicUsize>,
        waiting: Arc<Waiting>,
        count: &Arc<Sequence>,
    ) -> Stamp {
        let mut shared = self.cap.lock();
        let opened = count.issue();
        let cap: Weak<Capacity> = Arc::downgrade(&self.cap);
        shared.site = Some(Site {
            idle_room,
            permit: false,
            waiting,
            cap,
            opened,
            count: Arc::clone(count),
        });
        opened
    }
    #[cfg(test)]
    pub fn idle(&self) -> bool {
        self.cap.lock().idle()
    }
    #[cfg(test)]
    pub fn counts(&self) -> (usize, usize) {
        let shared = self.cap.lock();
        (shared.used, shared.leases)
    }
    /// Idle, and to be closed in a moment. It can get a permit right after this.
    pub fn excess(&self) -> bool {
        self.cap.lock().excess()
    }
    /// Neither idle nor leaving.
    pub fn busy(&self) -> bool {
        let shared = self.cap.lock();
        !shared.idle() && !shared.leaving()
    }
    #[cfg(test)]
    pub fn reserve(&self) -> Option<Reservation> {
        self.reserve_at(Instant::now(), Claim::Any)
    }
    /// Whether a place is free, for whomever.
    pub fn has_room(&self) -> bool {
        self.cap.lock().free() > 0
    }
    pub fn reserve_at(&self, now: Instant, claim: Claim<'_>) -> Option<Reservation> {
        let mut shared = self.cap.lock();
        if shared.state != ConnState::Open {
            return None;
        }
        if shared.over(now) {
            drop(shared);
            self.cap.wake.wake();
            return None;
        }
        let free = shared.free();
        if free == 0 {
            return None;
        }
        if let Some(site) = &shared.site
            && !site.waiting.take(&site.cap, free, claim)
        {
            return None;
        }
        Some(self.place(&mut shared))
    }
    fn place(&self, shared: &mut Shared) -> Reservation {
        shared.leave_idle();
        shared.used += 1;
        shared.leases += 1;
        shared.idle_end = None;
        shared.excess_end = None;
        let pipe = Arc::new(Pipe::new(self.cap.connection));
        Reservation {
            hold: Hold(Arc::new(Place {
                cap: self.capacity(),
                pipe,
                stage: StageLock::new(Stage::Waiting),
            })),
            // The line is there: the connection still takes requests.
            last_word: self.cap.last_word(),
        }
    }
}
impl Entry {
    // Drop wakes the pump. Draining preserves the first reason.
    pub(crate) fn retire(self, reason: Retirement) {
        self.cap.drain(reason);
    }
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.cap.let_go();
        self.cap.wake.wake();
    }
}

/// The pump's end of the job queue.
pub(super) struct Line {
    /// A blocking spawn refusal drops the closure before returning the OS error.
    pub(super) starting_thread: bool,
    cap: Arc<Capacity>,
    protocol: Protocol,
    _last_word: Arc<LastWord>,
    bin: Arc<Bin>,
}
impl Line {
    /// Admit no more, then answer what is still queued.
    pub(super) fn close(&mut self, ending: Option<Ending>) {
        let Some(closed) = self.cap.close(ending) else {
            return;
        };
        // A pump that is done has a failure, or was let go for a reason.
        let end = closed.end.unwrap_or_else(|| HttpConnectionEnd::Failed {
            earlier: None,
            failure: Error::invariant().diagnostic(),
        });
        straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionRetired {
            connection: self.cap.connection,
            protocol: match self.protocol {
                Protocol::Http1 => straumr_diagnostics::HttpRetiredProtocol::Http1,
                Protocol::Http2 => straumr_diagnostics::HttpRetiredProtocol::Http2 {
                    last_goaway: closed.code.map(straumr_diagnostics::H2ErrorCode),
                },
            },
            requests: closed.requests,
            end,
        });
        self.bin.keep(closed.displaced);
        for job in closed.left {
            self.bin.keep(job.reject(closed.refusal.clone()));
        }
    }
    pub(super) fn bin(&self) -> Arc<Bin> {
        Arc::clone(&self.bin)
    }
}
impl Drop for Line {
    fn drop(&mut self) {
        // A panic unwinds the pump before the driver's catch boundary. Runtime
        // cancellation drops a suspended future without entering that boundary.
        let kind = if self.starting_thread {
            LocalKind::Thread
        } else {
            LocalKind::Task
        };
        let gone = Error::new(ErrorKind::Local(kind));
        let ending = Ending {
            failure: if std::thread::panicking() {
                straumr_diagnostics::HttpFailure::TaskPanicked
            } else {
                gone.diagnostic()
            },
            refusal: Error::with_source(ErrorKind::ConnectionClosed, gone),
            explained: false,
        };
        self.close(Some(ending));
    }
}

/// A place, and what to say if it comes to nothing.
pub(crate) struct Reservation {
    hold: Hold,
    last_word: Arc<LastWord>,
}
pub(crate) struct Head {
    pub status: straumr_http_core::Status,
    pub headers: HeaderMap,
    pub protocol: Protocol,
    pub handshake: Option<straumr_tls::tls::HandshakeInfo>,
}
impl Reservation {
    #[cfg(test)]
    pub(super) fn place(&self) -> Arc<Place> {
        Arc::clone(&self.hold.0)
    }
    /// Offers what else is free on the connection, which is new, to the callers
    /// that wait. The pool must not be locked.
    pub fn share(&self) {
        let cap = &self.hold.0.cap;
        let (wake, calls) = Capacity::release(cap.lock());
        if wake {
            cap.wake.wake();
        }
        drop(calls);
    }
    /// What tells the caller how far the request came if it fails.
    pub fn progress(&self) -> Arc<Progress> {
        Arc::clone(&self.hold.0.pipe.progress)
    }
    #[cfg(test)]
    pub(super) fn pipe(&self) -> Arc<Pipe> {
        Arc::clone(&self.hold.0.pipe)
    }
    /// `connect_end` is for what the connection may still have to wait for before the request can
    /// go out, and `end` for all of the request.
    pub async fn submit(
        self,
        req: Submission,
        Deadlines {
            connect: connect_end,
            total: end,
        }: Deadlines,
    ) -> Result<(Head, Reader)> {
        let Self { hold, last_word } = self;
        let place = Arc::clone(&hold.0);
        let job = Job {
            delivery: Delivery {
                reply: Reply(Arc::clone(&place.pipe)),
                lease: Lease(place),
            },
            number: (),
            req,
            connect_end,
            end,
        };
        if hold.0.cap.push(job).is_some() {
            return Err(last_word.get());
        }
        // The pump answers from here on.
        drop(last_word);
        let head = std::future::poll_fn(|cx| hold.0.pipe.poll_head(cx)).await?;
        Ok((head, Box::new(hold)))
    }
}
/// Which request can begin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ready {
    Nobody,
    /// Whichever is the next.
    Anybody,
    /// The one with this number, for which something was made ready.
    Only(JobId),
}
/// What the wire has to know of a request to make itself ready for it.
pub(super) struct Queued {
    pub(super) number: JobId,
    pub(super) host: OriginHost,
    pub(super) connect_end: Deadline,
    pub(super) end: Deadline,
}
/// What the pump can do about the queue.
pub(super) enum Next {
    Idle,
    /// Exchanges have been given up. End them first: the next request may
    /// have the place of one, and a peer that counts streams must see the
    /// old one end before the new one begins. The request stays queued,
    /// since dropping what an exchange owns can panic.
    Reap,
    Refused(Job, Error),
    Admitted(Job),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct JobId(u64);
#[cfg(test)]
impl JobId {
    pub(super) const FIRST: Self = Self(1);
    pub(super) const SECOND: Self = Self(2);
}

/// The caller is answered before the request, with any reader in it, drops.
pub(super) struct Job<N = JobId> {
    pub(super) delivery: Delivery,
    /// Its own on this connection. A place can be given up and taken again between two looks at
    /// the queue. Set as it is queued.
    pub(super) number: N,
    pub(super) req: Submission,
    pub(super) connect_end: Deadline,
    pub(super) end: Deadline,
}
impl<N> Job<N> {
    fn place(&self) -> &Arc<Place> {
        &self.delivery.lease.0
    }
    pub(super) fn pipe(&self) -> &Arc<Pipe> {
        &self.delivery.reply.0
    }
    pub(super) fn reject(self, error: Error) -> Submission {
        self.pipe().progress.finish(Dispatch::NotSent);
        self.delivery.finish(None, Err(error));
        self.req
    }
}

/// The way back to the caller, and the lease that ends with it.
///
/// A caller that sees the end can send again at once, so the lease goes
/// first: every last word is said by a [`Reply`] taken out with
/// `release`. Whatever keeps the connection from being used again must be
/// recorded in its [`Capacity`] before that. A delivery that is dropped
/// keeps the same order by the order of its fields.
pub(super) struct Delivery {
    lease: Lease,
    reply: Reply,
}
struct Reply(Arc<Pipe>);
impl Drop for Reply {
    fn drop(&mut self) {
        // Only the pump writes it.
        let finished = self.0.data.lock().done.is_some();
        if !finished {
            let gone = Error::new(ErrorKind::Local(LocalKind::Task));
            self.0.publish(|data| data.done = Some(Err(gone)));
        }
    }
}
/// What the caller has not taken yet: the head, the body, and how it all ended. An end can
/// be there beside a head, which then comes first.
#[derive(Default)]
struct Buffer {
    /// Bytes removed by the reader since the last pump tick.
    released: usize,
    head: Option<Head>,
    bytes: VecDeque<u8>,
    /// Without a head before it, an error here is the answer to the request.
    done: Option<Result<()>>,
    /// The task of the caller, while that waits for the head or for more of the body.
    reader: Option<CallerWaker>,
}
/// What is known of one exchange. The pump writes it down before it tells
/// the caller of a failure, or lets code of others run that can fail. So the
/// caller finds it here also if it gave up first, and no error has to be
/// believed about what it says of a request.
pub(crate) struct Progress {
    /// The one that it was given a place on.
    connection: ClientConnection,
    /// One lock: facts from two moments could together say something that
    /// never was so.
    record: ProgressLock<Record>,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Observation {
    #[default]
    Nothing,
    Partial,
    Head,
}

#[derive(Clone, Copy, Default)]
struct Record {
    /// A bodyless request has no upload even before its head is dispatched.
    upload_complete: bool,
    /// Set as soon as it is certain. That nothing was sent is recorded
    /// wherever a request is refused or withdrawn from the queue, and when
    /// the connection ends for all that wait in the output until then.
    dispatch: Option<Dispatch>,
    begun: Option<Begun>,
    /// A partial input excludes silence. A head, including an interim
    /// or rejected head, also rules out an unprocessed request.
    observation: Observation,
    /// The peer gave its word that it did nothing with the request.
    refused: bool,
    /// The last `GOAWAY` on the connection when this was done with the wire.
    goaway: Option<PeerGoAway>,
    /// When the pool lost the connection, if it had by then.
    retired: Option<Stamp>,
    /// The connection had ended by then without a word.
    ended_without_input: bool,
}
#[derive(Clone, Copy)]
struct Begun {
    stream: Option<StreamId>,
    ordinal: u64,
}
impl Record {
    /// Without a certain answer some of it may have been sent.
    fn dispatch(&self) -> Dispatch {
        self.dispatch.unwrap_or(Dispatch::MaybeSent)
    }
    /// Nobody acted on the request of this one exchange.
    fn unprocessed(&self) -> bool {
        self.observation != Observation::Head
            && (self.refused || self.dispatch() == Dispatch::NotSent)
    }
}
/// What there is to know of an exchange that has failed, for whoever would make
/// its request again.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Loss {
    /// Nothing came that belongs to an answer.
    silent: bool,
    /// Nobody acted on it, whatever became of the redirects before it.
    unprocessed: bool,
    /// When the pool lost the connection, if it has.
    pub retired: Option<Stamp>,
}
impl Loss {
    pub(crate) fn silent(self) -> bool {
        self.silent
    }
    pub(crate) fn unprocessed(self) -> bool {
        self.unprocessed
    }
    #[cfg(test)]
    pub(crate) fn observed(silent: bool, unprocessed: bool) -> Self {
        Self {
            silent,
            unprocessed,
            retired: None,
        }
    }
}
impl Progress {
    fn lock(&self) -> RankedGuard<'_, Record> {
        // Nothing under the lock can panic halfway.
        self.record.lock()
    }
    pub(crate) fn new(connection: ClientConnection) -> Self {
        Self {
            connection,
            record: ProgressLock::default(),
        }
    }
    pub(crate) fn connection(&self) -> ClientConnection {
        self.connection
    }
    /// The first answer stays.
    pub(crate) fn finish(&self, dispatch: Dispatch) {
        self.lock().dispatch.get_or_insert(dispatch);
    }
    /// The transport took the last byte of the request.
    pub(super) fn complete(&self) {
        let mut record = self.lock();
        record.dispatch.get_or_insert(Dispatch::Sent);
        record.upload_complete = true;
    }
    pub(super) fn no_body(&self) {
        self.lock().upload_complete = true;
    }
    pub(crate) fn upload_complete(&self) -> bool {
        self.lock().upload_complete
    }
    /// Whoever waits for the head can give up before it comes, and still
    /// learns the stream.
    pub(super) fn begun(&self, stream: Option<StreamId>, ordinal: u64) {
        self.lock().begun = Some(Begun { stream, ordinal });
    }
    /// Only called after the response head, which requires a committed request.
    pub(crate) fn exchange(&self) -> straumr_diagnostics::HttpExchange {
        let begun = self.lock().begun.expect("response before request");
        straumr_diagnostics::HttpExchange {
            connection: self.connection,
            ordinal: begun.ordinal,
            stream: begun.stream.map(StreamId::value),
        }
    }
    pub(super) fn observed_head(&self) {
        self.lock().observation = Observation::Head;
    }
    #[cfg(test)]
    pub(super) fn is_answered(&self) -> bool {
        self.lock().observation == Observation::Head
    }
    /// The exchange is done with the wire. What comes there later is not about it.
    fn over(&self, connection: &Shared) {
        let mut record = self.lock();
        record.goaway = connection.goaway;
        record.retired = connection.retired;
        record.ended_without_input = connection.ended_without_input;
    }
    pub(super) fn partial_input(&self) {
        let mut record = self.lock();
        if record.observation == Observation::Nothing {
            record.observation = Observation::Partial;
        }
    }
    pub(crate) fn loss(&self) -> Loss {
        let record = *self.lock();
        Loss {
            silent: record.observation == Observation::Nothing,
            unprocessed: record.unprocessed(),
            retired: record.retired,
        }
    }
    pub(super) fn refused(&self) {
        self.lock().refused = true;
    }
    pub(crate) fn dispatch(&self) -> Dispatch {
        self.lock().dispatch()
    }
    /// Only a settled dispatch can be folded permanently into call history.
    pub(crate) fn settled(&self) -> Option<Dispatch> {
        self.lock().dispatch
    }

    pub(crate) fn snapshot(&self) -> Evidence {
        let record = *self.lock();
        let connection = self.connection();
        Evidence {
            phase: match record.begun {
                None => Phase::Reserved(connection),
                Some(begun) => Phase::Begun {
                    connection,
                    reused: begun.ordinal > 1,
                    stream: begun.stream,
                },
            },
            dispatch: record.dispatch(),
            unprocessed: record.unprocessed(),
            redirected: false,
            goaway: record.goaway,
            ended_without_input: record.ended_without_input,
        }
    }
}

pub(super) struct Pipe {
    pub(crate) progress: Arc<Progress>,
    /// Partial data never passes for a whole body: only [`Delivery::finish`] says that all
    /// is there, and a pump that panics drops the [`Reply`], which says that it is not. No
    /// code of the caller's runs under this lock, and its waker is some.
    data: PipeLock<Buffer>,
    pub(super) cancel: AtomicBool,
}
impl Pipe {
    fn new(connection: ClientConnection) -> Self {
        Self {
            progress: Arc::new(Progress::new(connection)),
            data: PipeLock::default(),
            cancel: AtomicBool::default(),
        }
    }
    pub(super) fn buffered(&self) -> usize {
        self.data.lock().bytes.len()
    }

    pub(super) fn take_credit(&self) -> usize {
        std::mem::take(&mut self.data.lock().released)
    }

    /// Removing the last byte must also publish credit. Until the pump drains
    /// it and refreshes the idle deadline, the previous deadline cannot win.
    pub(super) fn idle_eligible(&self) -> bool {
        let data = self.data.lock();
        data.bytes.is_empty() && data.released == 0
    }

    /// The pump has something for the caller.
    fn publish(&self, change: impl FnOnce(&mut Buffer)) {
        let mut data = self.data.lock();
        change(&mut data);
        let reader = data.reader.take();
        drop(data);
        if let Some(reader) = reader {
            wake(reader);
        }
    }
    /// Waits until `look` finds something. It is called under the lock.
    fn poll_for<T>(
        &self,
        cx: &Context<'_>,
        mut look: impl FnMut(&mut Buffer) -> Option<T>,
    ) -> Poll<T> {
        let mut waker = None;
        let (found, left) = loop {
            let mut data = self.data.lock();
            let found = look(&mut data);
            if found.is_some() {
                break (found, [waker, data.reader.take()]);
            }
            let same = |last: &CallerWaker| last.will_wake(cx.waker());
            if data.reader.as_ref().is_some_and(same) {
                break (None, [waker, None]);
            }
            if waker.is_some() {
                break (None, [std::mem::replace(&mut data.reader, waker), None]);
            }
            drop(data);
            waker = Some(CallerWaker::new(cx.waker()));
        };
        left.into_iter().for_each(discard);
        found.map_or(Poll::Pending, Poll::Ready)
    }
    fn poll_head(&self, cx: &Context<'_>) -> Poll<Result<Head>> {
        let found = self.poll_for(cx, |data| match (data.head.take(), &data.done) {
            (Some(head), _) => Some(Some(Ok(head))),
            (None, Some(Err(error))) => Some(Some(Err(error.clone()))),
            (None, Some(Ok(()))) => Some(None),
            (None, None) => None,
        });
        // That is reported, so not in there.
        found.map(|found| found.unwrap_or_else(|| Err(Error::invariant())))
    }
}
#[cfg(test)]
impl Pipe {
    pub(super) fn finished(&self) -> bool {
        self.data.lock().done.is_some()
    }
    /// Somebody has panicked with the data of this one.
    pub(super) fn poison(&self) {
        let panics = std::panic::AssertUnwindSafe(|| {
            let _data = self.data.lock();
            panic!("with the lock");
        });
        assert!(std::panic::catch_unwind(panics).is_err());
    }
}
impl AsyncRead for Hold {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Place { cap, pipe: p, .. } = &*self.0;
        let (read, live) = std::task::ready!(p.poll_for(cx, |b| {
            if b.bytes.is_empty() {
                let end = b.done.clone()?;
                return Some((end.map(|()| 0).map_err(io::Error::from), false));
            }
            let read = io::Read::read(&mut b.bytes, out).inspect(|&n| {
                b.released += n;
            });
            Some((read, b.done.is_none()))
        }));
        // The pump only wants to know of an exchange it still has.
        if live {
            cap.wake.wake();
        }
        Poll::Ready(read)
    }
}

impl Delivery {
    fn release(self) -> Reply {
        drop(self.lease);
        self.reply
    }
    /// `head` is one the caller has not been given yet: the response ended
    /// with it. An error without any is the answer.
    pub(super) fn finish(self, head: Option<Head>, result: Result<()>) {
        let reply = self.release();
        reply.0.publish(|data| {
            if head.is_some() {
                data.head = head;
            }
            data.done = Some(result);
        });
    }
    /// The head of a response that goes on.
    pub(super) fn head(&self, head: Head) {
        self.reply.0.publish(|data| data.head = Some(head));
    }
    pub(super) fn data(&self, bytes: &[u8]) {
        let pipe = &self.reply.0;
        pipe.publish(|data| {
            data.bytes.extend(bytes);
        });
    }
}
