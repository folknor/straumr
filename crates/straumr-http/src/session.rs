//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::{
    body::Reader,
    client::Settings,
    limits::{
        FAREWELL_BYTES, FAREWELL_TIME, OFFER_TIME, OUTPUT_HIGH_WATER, PUMP_STEPS_PER_POLL,
        READ_BLOCK, UPLOAD_BLOCK,
    },
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
};
use straumr_base::panics::{Contained, discard, to_each, wake};
use straumr_diagnostics::{HttpFailure, HttpRetirement as Retirement};
use straumr_http_core::h2::{conn::PeerGoAway, frame::StreamId};
use straumr_time::{Asked, ask};

mod home;
mod http1;
mod http2;
mod slots;
mod waiting;

pub(crate) use home::{Home, HomeId};

use pipe::{Bin, Capacity, Ending, Expiry, Job, Line, Next};
pub(crate) use pipe::{Entry, Head, Loss, Progress, Reservation};
pub(crate) use slots::{Slot, Slots};
use waiting::Calls;
pub(crate) use waiting::{Claim, Waiter, Waiting};

mod pipe {
    //! Admission to a connection, and a single-producer, single-reader
    //! response pipe.
    use super::*;
    use crate::error::Evidence;
    use futures_util::task::AtomicWaker;
    use std::{
        collections::VecDeque,
        sync::{
            Weak,
            atomic::{AtomicU64, AtomicUsize},
        },
    };
    use straumr_base::Lock;

    #[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
    enum ConnState {
        #[default]
        Open,
        // The initial reservation is the only job that may be admitted.
        SingleUse(Retirement),
        Draining(Retirement),
        Closed(Retirement),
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
        /// Set when the pump observes an idle wire. The next reservation
        /// checks and clears it under this same lock, even if the timer
        /// has fired but the pump has yet to run.
        idle_end: Option<Deadline>,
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
        retired: Option<u64>,
    }
    /// What a connection shares with others of its origin. With it, the last
    /// caller can retire an excess connection without taking the pool lock or
    /// waiting for another checkout.
    struct Site {
        /// The idle permits, shared across all routes of the origin.
        idle_room: Arc<AtomicUsize>,
        /// Held only while idle. An idle connection without one is a spare in
        /// `waiting`, or about to be asked by whoever took it off that list.
        permit: bool,
        waiting: Arc<Waiting>,
        /// The connection itself, to put on that list.
        cap: Weak<Capacity>,
        /// When it came into the pool, in the order of `count`.
        opened: u64,
        /// The pool's, for what comes in and what goes.
        count: Arc<AtomicU64>,
    }
    fn number(count: &AtomicU64) -> u64 {
        count.fetch_add(1, SeqCst) + 1
    }
    impl Site {
        /// Whether the connection, which is idle, may stay open. The answer
        /// depends on nothing but what is so now, so it can be asked for at any time.
        fn stay(&mut self) -> bool {
            if self.permit {
                return true;
            }
            self.permit = self
                .idle_room
                .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if self.permit {
                self.waiting.forget(&self.cap);
            }
            self.permit || self.waiting.keep(&self.cap, self.opened)
        }
        fn leave_idle(&mut self) {
            if std::mem::take(&mut self.permit) {
                self.idle_room.fetch_add(1, SeqCst);
            } else {
                self.waiting.forget(&self.cap);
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
                place.pipe.progress.over(self.goaway, self.retired);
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
        fn refuse(&mut self, job: &Job) {
            job.place().pipe.progress.finish(Dispatch::NotSent);
            self.settle(job.place(), Stage::Free);
        }
        /// The pump has nothing left to wait for and only has to run to its
        /// end. This is for good: no place can be reserved any more.
        fn leaving(&self) -> bool {
            match self.state {
                ConnState::Open => false,
                ConnState::SingleUse(_) | ConnState::Draining(_) => self.leases == 0,
                ConnState::Closed(_) => true,
            }
        }
        fn leave_idle(&mut self) {
            if self.idle()
                && let Some(site) = &mut self.site
            {
                site.leave_idle();
            }
        }
        /// Retires an idle connection that is over the limit and that nobody
        /// waits for.
        fn rest(&mut self) {
            if self.idle()
                && let Some(site) = &mut self.site
                && !site.stay()
            {
                self.drain(Retirement::IdleLimit);
            }
        }
        fn drain(&mut self, reason: Retirement) {
            self.leave_idle();
            self.retire();
            self.state.drain(reason);
            self.trim();
        }
        /// Before the state changes, for good. The first time is what counts.
        fn retire(&mut self) {
            if self.state == ConnState::Open
                && let Some(site) = &self.site
            {
                self.retired = Some(number(&site.count));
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
    struct LastWord(Lock<Option<Error>>);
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

    #[derive(Default)]
    pub(super) struct Capacity {
        /// The number of the connection.
        connection: u64,
        shared: Lock<Shared>,
        pub(super) wake: AtomicWaker,
        last_word: Weak<LastWord>,
    }
    impl Capacity {
        fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
            self.shared.lock()
        }
        #[cfg(test)]
        pub(super) fn retired(&self) -> Option<u64> {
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
        fn release(mut shared: std::sync::MutexGuard<'_, Shared>) -> (bool, Calls) {
            shared.rest();
            let calls = shared.offer();
            (shared.leaving() || calls.offered, calls)
        }
        /// A caller does not take the place that it was offered.
        pub(super) fn withdraw(&self, waiter: u64) -> Calls {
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
        /// Somebody no longer waits, for whom this connection may have stayed open.
        pub(super) fn rest(&self) {
            let mut shared = self.lock();
            shared.rest();
            let leaving = shared.leaving();
            drop(shared);
            if leaving {
                self.wake.wake();
            }
        }
        /// Takes the next request out of the queue. `room`: another head may be
        /// encoded. A request that can never go out does not wait for that.
        ///
        /// Whoever gives up a request before this admits it can be sure that
        /// nothing of it is sent, and the connection does not suffer.
        pub(super) fn next(&self, now: Instant, room: bool) -> Next {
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
            if refusal.is_none() && !room {
                return Next::Idle;
            }
            let Some(job) = shared.queue.pop_front() else {
                return Next::Idle;
            };
            if let ConnState::SingleUse(reason) = shared.state {
                shared.state = ConnState::Draining(reason);
            }
            if let Some(error) = refusal {
                shared.refuse(&job);
                let _released = Self::release(shared);
                return Next::Refused(job, error);
            }
            shared.settle(job.place(), Stage::Admitted);
            Next::Admitted(job)
        }
        /// Until when the next request can wait, if there is one that may still begin.
        pub(super) fn queued(&self) -> Option<Deadline> {
            let shared = self.lock();
            let admits = shared.state.admits() && !shared.settling;
            shared.queue.front().filter(|_| admits).map(|job| job.end)
        }
        /// Whether callers have given up exchanges since this was last asked.
        /// Look for them after this, and [`Pipe::cancel`] shows every one.
        pub(super) fn take_reap(&self) -> bool {
            std::mem::take(&mut self.lock().reap)
        }
        /// Gives the request back if it can no longer go out.
        fn push(&self, job: Job) -> Option<Job> {
            let mut shared = self.lock();
            if !shared.state.admits() && !shared.settling {
                shared.refuse(&job);
                return Some(job);
            }
            shared.queue.push_back(job);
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
        /// The connection failed, and whoever has not begun is told `refusal`. If
        /// something else had closed it to them before, that stays the reason.
        /// With `settle` nobody is told yet: see [`Shared::settling`].
        pub(super) fn fail(&self, refusal: Error, settle: bool) {
            let mut shared = self.lock();
            let mut displaced = None;
            if shared.state.admits() {
                displaced = self.last_word().set(refusal);
                shared.settling = settle;
            }
            shared.drain(Retirement::Failure);
            drop(shared);
            drop(displaced);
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
                ConnState::Draining(_) | ConnState::Closed(_) => true,
            }
        }
        /// Retire the connection if nobody has leased it for `timeout`. The
        /// time runs from when the pump first saw it idle, which the wake of
        /// the last lease asks it to do at once.
        pub(super) fn expire(&self, now: Instant, timeout: Duration) -> Expiry {
            let mut shared = self.lock();
            if shared.leases != 0 {
                return Expiry::Leased;
            }
            let end = *shared
                .idle_end
                .get_or_insert_with(|| Deadline::after(now, timeout));
            if !end.passed(now) {
                return Expiry::At(end);
            }
            shared.drain(Retirement::IdleTimeout);
            Expiry::Expired
        }
        /// Something the first time only.
        pub(super) fn close(&self, fallback: Retirement, ending: Option<Ending>) -> Option<Closed> {
            let mut shared = self.lock();
            let reason = match shared.state {
                ConnState::Open => fallback,
                ConnState::SingleUse(reason) | ConnState::Draining(reason) => reason,
                ConnState::Closed(_) => return None,
            };
            let admitted = shared.state.admits();
            let settling = std::mem::take(&mut shared.settling);
            shared.leave_idle();
            shared.retire();
            shared.state = ConnState::Closed(reason);
            shared.trim();
            let failure = ending.as_ref().map(|ending| ending.failure);
            let code = shared.goaway.map(|goaway| goaway.code.value());
            let word = self.last_word();
            // What first closed the connection to new requests is what they are
            // told.
            let displaced = ending
                .filter(|ending| admitted || settling && ending.explained)
                .and_then(|ending| word.set(ending.refusal));
            let left = std::mem::take(&mut shared.queue);
            for job in &left {
                shared.refuse(job);
            }
            Some(Closed {
                reason,
                failure,
                code,
                left,
                refusal: word.get(),
                displaced,
            })
        }
    }
    pub(super) struct Closed {
        pub(super) reason: Retirement,
        failure: Option<HttpFailure>,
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
    pub(super) struct Bin(Lock<Vec<Box<dyn Send>>>);
    impl Bin {
        pub(super) fn keep(&self, spent: impl Send + 'static) {
            let mut bin = self.0.lock();
            bin.push(Box::new(spent));
        }
    }
    impl Drop for Bin {
        fn drop(&mut self) {
            let bin = self.0.get_mut();
            to_each(std::mem::take(bin), drop);
        }
    }
    impl ConnState {
        /// Whether a request that has a reservation may still go out.
        fn admits(self) -> bool {
            matches!(self, Self::Open | Self::SingleUse(_))
        }
        fn drain(&mut self, reason: Retirement) {
            match *self {
                Self::Open => *self = Self::Draining(reason),
                Self::SingleUse(first) => *self = Self::Draining(first),
                Self::Draining(_) | Self::Closed(_) => {}
            }
        }
    }

    #[test]
    fn entry_drop_preserves_explicit_retirement() {
        let mut state = ConnState::Open;
        state.drain(Retirement::EvictedForHost);
        state.drain(Retirement::PoolClosed);
        assert_eq!(state, ConnState::Draining(Retirement::EvictedForHost));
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
        stage: Lock<Stage>,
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
            let _waker = Contained::new(pipe.data.lock().reader.take());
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
            connection: u64,
            limit: usize,
            single: Option<Retirement>,
            abandoned: Option<Retirement>,
        ) -> (Self, Reservation, Line) {
            let last_word = Arc::default();
            let bin = Arc::<Bin>::default();
            bin.keep(Arc::clone(&last_word));
            let cap = Arc::new(Capacity {
                connection,
                last_word: Arc::downgrade(&last_word),
                ..Capacity::default()
            });
            cap.update(limit, None, None);
            cap.lock().abandoned = abandoned;
            let entry = Entry { cap };
            let line = Line {
                cap: entry.capacity(),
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
            count: &Arc<AtomicU64>,
        ) -> u64 {
            let mut shared = self.cap.lock();
            let opened = number(count);
            shared.site = Some(Site {
                idle_room,
                permit: false,
                waiting,
                cap: Arc::downgrade(&self.cap),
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
            if shared.idle_end.is_some_and(|end| end.passed(now)) {
                shared.drain(Retirement::IdleTimeout);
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
            let pipe = Arc::<Pipe>::default();
            pipe.progress.on(self.cap.connection);
            Reservation {
                hold: Hold(Arc::new(Place {
                    cap: self.capacity(),
                    pipe,
                    stage: Lock::new(Stage::Waiting),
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
        cap: Arc<Capacity>,
        _last_word: Arc<LastWord>,
        bin: Arc<Bin>,
    }
    impl Line {
        /// Admit no more, then answer what is still queued.
        pub(super) fn close(&mut self, fallback: Retirement, ending: Option<Ending>) {
            let Some(closed) = self.cap.close(fallback, ending) else {
                return;
            };
            straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionRetired {
                connection: self.cap.connection,
                reason: closed.reason,
                failure: closed.failure,
                code: closed.code,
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
            // The task can disappear during runtime shutdown or an unwinding reader.
            let gone = Error::new(ErrorKind::Local(LocalKind::Task));
            let ending = Ending {
                failure: gone.diagnostic(),
                refusal: Error::with_source(ErrorKind::ConnectionClosed, gone),
                explained: false,
            };
            self.close(Retirement::Failure, Some(ending));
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
        pub request_headers: HeaderMap,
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
        pub async fn start(
            self,
            req: Request,
            host: OriginHost,
            end: Deadline,
        ) -> Result<(Head, Reader)> {
            let Self { hold, last_word } = self;
            let place = Arc::clone(&hold.0);
            let job = Job {
                delivery: Delivery {
                    reply: Reply(Arc::clone(&place.pipe)),
                    lease: Lease(place),
                },
                req,
                host,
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
    /// The caller is answered before the request, with any reader in it, drops.
    pub(super) struct Job {
        pub(super) delivery: Delivery,
        pub(super) req: Request,
        pub(super) host: OriginHost,
        pub(super) end: Deadline,
    }
    impl Job {
        fn place(&self) -> &Arc<Place> {
            &self.delivery.lease.0
        }
        pub(super) fn pipe(&self) -> &Arc<Pipe> {
            &self.delivery.reply.0
        }
        pub(super) fn reject(self, error: Error) -> Request {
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
        head: Option<Head>,
        bytes: VecDeque<u8>,
        /// Without a head before it, an error here is the answer to the request.
        done: Option<Result<()>>,
        /// The task of the caller, while that waits for the head or for more of the body.
        reader: Option<Waker>,
    }
    /// What is known of one exchange. The pump writes it down before it tells
    /// the caller of a failure, or lets code of others run that can fail. So the
    /// caller finds it here also if it gave up first, and no error has to be
    /// believed about what it says of a request.
    #[derive(Default)]
    pub(crate) struct Progress {
        /// One lock: facts from two moments could together say something that
        /// never was so.
        record: Lock<Record>,
    }
    #[derive(Clone, Copy, Default)]
    struct Record {
        /// The number of the connection that it was given a place on. Zero for none.
        connection: u64,
        /// A bodyless request has no upload even before its head is dispatched.
        upload_complete: bool,
        /// Set as soon as it is certain. That nothing was sent is recorded
        /// wherever a request is refused or withdrawn from the queue, and when
        /// the connection ends for all that wait in the output until then.
        dispatch: Option<Dispatch>,
        begun: Option<Begun>,
        /// A response head came, an interim one included.
        answered: bool,
        /// Something of an answer came, perhaps not even a whole head.
        answering: bool,
        /// The peer gave its word that it did nothing with the request.
        refused: bool,
        /// The last `GOAWAY` on the connection when this was done with the wire.
        goaway: Option<PeerGoAway>,
        /// When the pool lost the connection, if it had by then.
        retired: Option<u64>,
    }
    #[derive(Clone, Copy)]
    struct Begun {
        stream: Option<StreamId>,
        reused: bool,
    }
    impl Record {
        /// Without a certain answer some of it may have been sent.
        fn dispatch(&self) -> Dispatch {
            self.dispatch.unwrap_or(Dispatch::MaybeSent)
        }
        /// Nobody acted on the request of this one exchange.
        fn unprocessed(&self) -> bool {
            !self.answered && (self.refused || self.dispatch() == Dispatch::NotSent)
        }
    }
    /// What there is to know of an exchange that has failed, for whoever would make
    /// its request again.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Loss {
        /// Nothing came that belongs to an answer.
        pub silent: bool,
        /// Nobody acted on it, whatever became of the redirects before it.
        pub unprocessed: bool,
        /// When the pool lost the connection, if it has.
        pub retired: Option<u64>,
    }
    impl Progress {
        fn lock(&self) -> std::sync::MutexGuard<'_, Record> {
            // Nothing under the lock can panic halfway.
            self.record.lock()
        }
        fn on(&self, connection: u64) {
            self.lock().connection = connection;
        }
        pub(crate) fn connection(&self) -> u64 {
            self.lock().connection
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
        pub(super) fn begun(&self, stream: Option<StreamId>, reused: bool) {
            self.lock().begun = Some(Begun { stream, reused });
        }
        pub(super) fn answered(&self) {
            self.lock().answered = true;
        }
        #[cfg(test)]
        pub(super) fn is_answered(&self) -> bool {
            self.lock().answered
        }
        /// The exchange is done with the wire. What comes there later is not about it.
        fn over(&self, goaway: Option<PeerGoAway>, retired: Option<u64>) {
            let mut record = self.lock();
            record.goaway = goaway;
            record.retired = retired;
        }
        pub(super) fn answering(&self) {
            self.lock().answering = true;
        }
        pub(crate) fn loss(&self) -> Loss {
            let record = *self.lock();
            Loss {
                silent: !record.answered && !record.answering,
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
        /// What an error of the call says that failed at the exchange `last`,
        /// or before it had a connection, behind the redirects that `earlier`
        /// ones gave.
        pub(crate) fn evidence(
            last: Option<&Self>,
            earlier: &[Arc<Self>],
        ) -> (Option<StreamId>, Evidence) {
            let record = last.map_or_else(
                || Record {
                    dispatch: Some(Dispatch::NotSent),
                    ..Record::default()
                },
                |progress| *progress.lock(),
            );
            let own = record.dispatch();
            let redirected = !earlier.is_empty();
            // An exchange that was answered was not without effect, whatever
            // was seen of its last bytes.
            let furthest = earlier
                .iter()
                .map(|progress| progress.dispatch().max(Dispatch::MaybeSent))
                .fold(own, Dispatch::max);
            let evidence = Evidence {
                connection: record.connection,
                dispatch: furthest,
                unprocessed: !redirected && record.unprocessed(),
                reused: record.begun.map(|begun| begun.reused),
                redirected,
                goaway: record.goaway,
            };
            (record.begun.and_then(|begun| begun.stream), evidence)
        }
    }

    #[derive(Default)]
    pub(super) struct Pipe {
        pub(crate) progress: Arc<Progress>,
        // Updated under data's lock. The pump only reads this as a snapshot.
        pub(super) buffered: AtomicUsize,
        pub(super) released: AtomicUsize,
        /// Partial data never passes for a whole body: only [`Delivery::finish`] says that all
        /// is there, and a pump that panics drops the [`Reply`], which says that it is not. No
        /// code of the caller's runs under this lock, and its waker is some.
        data: Lock<Buffer>,
        pub(super) cancel: AtomicBool,
    }
    impl Pipe {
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
                let same = |last: &Waker| last.will_wake(cx.waker());
                if data.reader.as_ref().is_some_and(same) {
                    break (None, [waker, None]);
                }
                if waker.is_some() {
                    break (None, [std::mem::replace(&mut data.reader, waker), None]);
                }
                drop(data);
                waker = Some(cx.waker().clone());
            };
            left.into_iter().for_each(discard);
            found.map_or(Poll::Pending, Poll::Ready)
        }
        fn poll_head(&self, cx: &Context<'_>) -> Poll<Result<Head>> {
            self.poll_for(cx, |data| match (data.head.take(), &data.done) {
                (Some(head), _) => Some(Ok(head)),
                (None, Some(Err(error))) => Some(Err(error.clone())),
                (None, Some(Ok(()))) => Some(Err(Error::invariant())),
                (None, None) => None,
            })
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
                    p.released.fetch_add(n, SeqCst);
                    p.buffered.store(b.bytes.len(), SeqCst);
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
                pipe.buffered.store(data.bytes.len(), SeqCst);
            });
        }
    }
}

/// How much of one request the transport took, and the record that hears of it.
///
/// Byte positions relative to the shared output queue. Bytes preceding
/// this request (including HTTP/2 control frames) never count for it.
struct WriteSpan {
    ahead: usize,
    end: Option<usize>,
    started: bool,
    progress: Arc<Progress>,
}

impl WriteSpan {
    fn advance(&mut self, n: usize) {
        self.started |= n > self.ahead;
        self.ahead = self.ahead.saturating_sub(n);
        if let Some(end) = &mut self.end {
            *end = end.saturating_sub(n);
            if *end == 0 {
                self.end = None;
                self.progress.complete();
            }
        }
    }
    /// Whether the next bytes to go out can tell more of the request.
    fn open(&self) -> bool {
        !self.started || self.end.is_some()
    }
}

/// What an upload with `Expect: 100-continue` has come to. Both engines go by
/// this, since HTTP/2 has no notion of its own of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expectation {
    /// The upload is held back until this passes or the peer says to go on.
    Waiting(Deadline),
    /// That time is over, and nothing of the body is on its way yet.
    Overdue,
    /// There was none, the peer said to go on, or the upload has begun.
    Released,
}

struct Exchange<Upload> {
    span: WriteSpan,
    job: Job,
    upload: Option<(Upload, Reader)>,
    left: Option<u64>,
    // Distance through the shared queue to the last pending byte of an
    // upload, including its head while the reader or window holds up DATA.
    tail: usize,
    success: bool,
    chunk: Vec<u8>,
    pos: usize,
    /// The reader has given its end, and is not asked again.
    read: bool,
    expect: Expectation,
    head_end: Deadline,
    idle_end: Deadline,
    answered: bool,
    stopped: bool,
    /// The upload was not over when the connection stopped taking bytes, which
    /// is why it never will be.
    cut: bool,
}
impl<Upload: Copy> Exchange<Upload> {
    fn new(
        mut job: Job,
        upload: Option<Upload>,
        now: Instant,
        cfg: &Config,
        head: std::ops::Range<usize>,
    ) -> Self {
        let span = WriteSpan {
            ahead: head.start,
            end: upload.is_none().then_some(head.end),
            started: false,
            progress: Arc::clone(&job.pipe().progress),
        };
        // With no upload the body is already complete, even while the head
        // waits to be written. Otherwise only the write that reaches the
        // end of this request can mark it complete alongside Dispatch::Sent.
        // The shared queue can empty between chunks or after a refusal.
        if upload.is_none() {
            job.pipe().progress.no_body();
        }
        let left = job.req.body.length;
        let upload = upload.map(|id| {
            (
                id,
                std::mem::replace(&mut job.req.body, Body::empty()).open(),
            )
        });
        let expect = if upload.is_some() && job.req.expect_continue {
            Expectation::Waiting(Deadline::after(now, cfg.continue_timeout))
        } else {
            Expectation::Released
        };
        let head_end = Deadline::after(now, job.req.head_timeout.unwrap_or(cfg.head_timeout));
        Self {
            job,
            span,
            left,
            tail: if upload.is_some() { head.end } else { 0 },
            success: false,
            upload,
            chunk: Vec::new(),
            pos: 0,
            read: false,
            expect,
            head_end,
            idle_end: Deadline::after(now, cfg.idle_timeout),
            answered: false,
            stopped: false,
            cut: false,
        }
    }

    /// Some of the upload has not gone out: it is not all read, or its last
    /// bytes still wait in the output queue.
    fn uploading(&self) -> bool {
        self.upload.is_some() || self.tail > 0
    }

    // A blocked window is Pending, and so is a request that is about to fail:
    // it does not get any further then, or even complete. Past the head
    // timeout its answer can still lie ready, and past that of a ping the sign
    // of life. The reader is the caller's and can take a while, so what it
    // gives is held to the same.
    fn poll_upload<E: Engine<Upload = Upload>>(
        &mut self,
        cx: &mut Context<'_>,
        wire: &mut E,
        time: &dyn Fn() -> Instant,
    ) -> Poll<Result<usize>> {
        let Some((upload, reader)) = &mut self.upload else {
            return Poll::Pending;
        };
        if matches!(self.expect, Expectation::Waiting(_))
            || wire.output().len() >= OUTPUT_HIGH_WATER
        {
            return Poll::Pending;
        }
        let end = if self.answered {
            self.job.end
        } else {
            self.job.end.min(self.head_end)
        };
        let too_late = |wire: &E| {
            let now = time();
            end.passed(now) || wire.overdue(now)
        };
        if too_late(wire) {
            return Poll::Pending;
        }
        if self.pos == self.chunk.len() && !self.read {
            self.chunk.resize(UPLOAD_BLOCK, 0);
            self.pos = 0;
            // The reader is one caller's, and all others would go down with this task. After an
            // error it is not asked again.
            let chunk = &mut self.chunk;
            let poll = AssertUnwindSafe(|| Pin::new(reader).poll_read(cx, chunk));
            // panic: is dropped here, and its request fails.
            let read = catch_unwind(poll).unwrap_or_else(|panic| {
                discard(panic);
                Poll::Ready(Err(io::Error::other(crate::body::Panicked)))
            });
            match read {
                Poll::Ready(Ok(n)) => {
                    self.chunk.truncate(n);
                    self.read = n == 0;
                }
                Poll::Pending => {
                    self.chunk.clear();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::request_body(e))),
            }
            if too_late(wire) {
                return Poll::Pending;
            }
        }
        // The end goes with the last byte of a known length: a reader gives
        // that byte only once it has seen its own end. A response to a request
        // that is complete on the wire must not find its upload still open,
        // which would cost the connection.
        let rest = &self.chunk[self.pos..];
        let len = rest.len();
        let last = len == 0 || self.left == Some(len as u64);
        let n = wire.send(*upload, rest, last)?;
        if n == 0 && len != 0 {
            return Poll::Pending;
        }
        self.expect = Expectation::Released;
        self.pos += n;
        if let Some(left) = &mut self.left {
            *left -= n as u64;
        }
        self.tail = wire.output().len();
        if last && n == len {
            self.upload = None;
            self.span.end = Some(self.tail);
        }
        Poll::Ready(Ok(n))
    }

    fn written(&mut self, n: usize, idle_end: Deadline) {
        self.span.advance(n);
        // Other streams may have bytes before that last one. Only this upload
        // moves it back, so their traffic cannot hide a stall for long.
        if self.tail > 0 {
            self.idle_end = idle_end;
            self.tail = self.tail.saturating_sub(n);
        }
    }

    fn head(
        &mut self,
        protocol: Protocol,
        status: straumr_http_core::Status,
        headers: HeaderMap,
        head_waits: bool,
    ) -> Result<Head> {
        // At most one head per exchange.
        if status.is_informational() || self.answered {
            return Err(Error::invariant());
        }
        self.answered = true;
        self.success = status.class() == straumr_http_core::StatusClass::Success;
        // The peer has decided without the body, and is not sent one that it did
        // not ask for, however late the reader is with it.
        let unasked = self.expect != Expectation::Released;
        // A request that is answered before its head is out stays unsent, body
        // and all.
        if head_waits || self.uploading() && (unasked || !self.success) {
            self.upload = None;
            self.stopped = true;
            self.cut &= !unasked;
            self.expect = Expectation::Released;
        }
        Ok(Head {
            status,
            headers,
            protocol,
            request_headers: std::mem::take(&mut self.job.req.headers),
            // The session knows it.
            handshake: None,
        })
    }
    /// How long the exchange may go on without progress.
    fn patience(&self) -> (Deadline, ErrorKind) {
        let mut t = (Deadline::NEVER, ErrorKind::HeadTimeout);
        if !self.answered {
            t.0 = self.head_end;
        }
        // The reader counts what it took before it shows that nothing is
        // left. What it took since the last tick starts the time again there.
        let pipe = self.job.pipe();
        if (self.answered || self.uploading())
            && self.idle_end < t.0
            && pipe.buffered.load(SeqCst) == 0
            && pipe.released.load(SeqCst) == 0
        {
            t = (self.idle_end, ErrorKind::IdleTimeout);
        }
        t
    }
}

/// The output queue of a shared connection has no room for another head. The
/// requests that wait for some have no time of their own but the total, and the
/// peer decides how long the queue stands. It can keep up the pings all the
/// while, or send anything else that puts them off.
#[derive(Clone, Copy)]
struct Backlog {
    /// The transport has to take something by then.
    byte: Deadline,
    /// There has to be room by then, however steadily it takes a little.
    room: Deadline,
}

/// What came of [`Session::judge`].
struct Verdict {
    /// The next deadline it looks at.
    next: Deadline,
    /// An exchange was failed, or there is something new to write.
    acted: bool,
}

// An adapter owns protocol state and reports only exchange-level events.
// DATA borrows the engine buffer until the pipe has taken its copy.
enum ExchangeEvent<'a> {
    Interim(straumr_http_core::Status),
    Head {
        status: straumr_http_core::Status,
        headers: HeaderMap,
        end: bool,
    },
    Data {
        bytes: &'a [u8],
        end: bool,
    },
    End,
    Failed {
        error: Error,
        /// The peer gave its word that it did nothing with the request.
        refused: bool,
    },
}

enum Step<'a, K> {
    NeedInput,
    Control,
    Retire(Retirement),
    Exchange(K, ExchangeEvent<'a>),
}

trait Engine: Send + 'static {
    type Key: Copy + Ord + Send;
    type Upload: Copy + Send;
    const PROTOCOL: Protocol;
    /// Why a reset of one exchange retires the connection, if it does.
    const RESET: Option<Retirement>;
    fn limit(&self) -> usize;
    // On an exclusive wire every read or write advances the same exchange.
    // Its unread pipe also bounds how far the pump may read ahead.
    fn exclusive(&self) -> Option<(Self::Key, usize)> {
        None
    }
    fn stream(_key: Self::Key) -> Option<StreamId> {
        None
    }
    fn begin(
        &mut self,
        request: &Request,
        authority: &crate::OriginHost,
    ) -> Result<(Self::Key, Option<Self::Upload>)>;
    // `last`: the upload ends with these bytes, once all of them are taken.
    fn send(&mut self, upload: Self::Upload, bytes: &[u8], last: bool) -> Result<usize>;
    fn reset(&mut self, key: Self::Key);
    /// Whether `begin` can ever succeed again.
    fn can_begin(&self) -> bool {
        true
    }
    /// Whether the request that waits can begin. Asked only if there is one.
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }
    /// Some of the head of the one request on the wire has not gone out, and can
    /// still be taken back.
    fn head_waits(&self) -> bool {
        false
    }
    fn stop_upload(&mut self) {}
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize>;
    /// The last `GOAWAY` of the peer, if the engine still has it.
    fn goaway(&self) -> Option<PeerGoAway> {
        None
    }
    /// An exchange that some input belongs to which is still too short to produce an
    /// event. Asked once `poll` needs input.
    fn receiving(&self) -> Option<Self::Key> {
        None
    }
    /// `seen` hears of every response head, before anything is done with it that
    /// can fail or take its time.
    fn poll<'a>(
        &'a mut self,
        idle: bool,
        now: Instant,
        seen: &mut dyn FnMut(Self::Key),
    ) -> Result<Step<'a, Self::Key>>;
    // `excess`: the last read holds bytes `feed` has not taken yet.
    fn response_end(&mut self, _excess: bool) -> Result<Option<Retirement>> {
        Ok(None)
    }
    /// As [`Session::judge`].
    fn tick(&mut self, _asked: Instant, _now: Instant) -> Result<Deadline> {
        Ok(Deadline::NEVER)
    }
    /// The peer owes a sign of life, and is about to be given up without it.
    fn overdue(&self, _now: Instant) -> bool {
        false
    }
    fn output(&self) -> &[u8];
    fn before_write(&mut self) -> Result<()> {
        Ok(())
    }
    fn consume(&mut self, n: usize, now: Instant);
    /// A write of the output failed, and may have taken some of it all the same.
    fn write_failed(&mut self) {}
    /// The connection ends over `error`, which this side has found. Whether there
    /// is something in the output to tell the peer. All else that has not begun to
    /// go out is gone from there: those requests are told that they were not sent.
    fn farewell(&mut self, _error: &Error) -> bool {
        false
    }
    /// Nothing more is written, and what others may wait for is let go of. Whether
    /// some of that has to stay until the transport is gone, which can still have
    /// bytes in a buffer that belong to it.
    fn let_go(&mut self) -> bool {
        false
    }
}

pub(crate) fn request_path(url: &Url) -> &str {
    &url[url::Position::BeforePath..url::Position::AfterQuery]
}

fn header_error(error: straumr_http_core::HeaderMapError) -> Error {
    use straumr_http_core::HeaderMapError;
    let full = ErrorKind::Limit(LimitKind::HeaderMap);
    match error {
        // The engines have checked the characters, so it can only be too long.
        HeaderMapError::Name(e) => Error::with_source(full, e),
        HeaderMapError::Value(e) => Error::with_source(ErrorKind::Protocol, e),
        HeaderMapError::Capacity => Error::new(full),
        error => Error::with_source(full, error),
    }
}

struct Session<E: Engine> {
    wire: Box<E>,
    active: BTreeMap<E::Key, Exchange<E::Upload>>,
    cfg: Arc<Settings>,
    cap: Arc<Capacity>,
    turn: Option<E::Key>,
    /// A request has begun here before.
    served: bool,
    /// Requests whose exchange is over while their first or last bytes still wait in
    /// the output queue.
    departed: Vec<WriteSpan>,
    /// The transport has been given the output queue and has not said what it took.
    /// That stays so after a write that failed: a layered transport can accept
    /// plaintext and then fail flushing the record within the same call.
    offered: bool,
    /// Since requests cannot go out. It ends in [`Self::written`].
    backlog: Option<Backlog>,
    /// Why the connection takes no more bytes. An answer can have arrived
    /// before that: a server may refuse an upload and close. So what lies ready
    /// is still read, and nothing is written any more.
    dead: Option<Error>,
    /// The transport itself has failed, in either direction, so there is no more to
    /// be had from it. Unlike `dead` this stays.
    broken: bool,
    /// Whose TLS the errors are that come directly from the transport.
    tls_peer: Option<TlsPeer>,
    /// That of the origin, which every response here came over.
    handshake: Option<straumr_tls::tls::HandshakeInfo>,
    bin: Arc<Bin>,
}

impl<E: Engine> Session<E> {
    fn new(wire: E, cfg: Arc<Settings>, cap: Arc<Capacity>) -> Self {
        Self {
            wire: Box::new(wire),
            active: BTreeMap::new(),
            cfg,
            cap,
            turn: None,
            served: false,
            departed: Vec::new(),
            offered: false,
            backlog: None,
            dead: None,
            broken: false,
            tls_peer: None,
            handshake: None,
            bin: Arc::default(),
        }
    }
    /// What a request is told that can no longer begin here because of `error`.
    ///
    /// The peer checks our side of a TLS 1.3 handshake after we are done with it,
    /// and may refuse the certificate then. On a connection that nothing has begun
    /// on, a failure of TLS is one of the handshake still.
    fn refusal(&self, error: &Error) -> Error {
        if !self.served && error.tls().is_some() && error.kind() != ErrorKind::Truncated {
            return error.clone();
        }
        Error::with_source(ErrorKind::ConnectionClosed, error.clone())
    }
    fn update_capacity(&self) {
        self.refresh(None);
    }
    fn refresh(&self, retire: Option<Retirement>) {
        let wire = &self.wire;
        self.cap.update(wire.limit(), wire.goaway(), retire);
    }
    /// Until when the next request can wait, if it cannot begin yet. The proxy that it waits
    /// for can run code of others, so nothing is locked.
    fn poll_waits(&mut self, cx: &mut Context<'_>) -> Option<Deadline> {
        let end = self.cap.queued()?;
        self.wire.poll_ready(cx).is_pending().then_some(end)
    }
    /// Take one request from the queue. `ready`: it could begin. Returns whether anything was
    /// done.
    fn begin_next(&mut self, now: Instant, ready: bool) -> bool {
        // A request that waits here can still be sent elsewhere.
        let full = self.wire.output().len() >= OUTPUT_HIGH_WATER;
        // A request with the wire to itself has times that cover this.
        if full && self.backlog.is_none() && self.wire.exclusive().is_none() {
            self.backlog = Some(Backlog {
                byte: Deadline::after(now, self.cfg.idle_timeout),
                room: Deadline::after(now, self.cfg.head_timeout),
            });
        }
        let room = ready && !full && !self.wire.overdue(now);
        match self.cap.next(now, room) {
            Next::Idle => return false,
            // `tick` does it, before the queue is looked at again.
            Next::Reap => {}
            Next::Refused(job, error) => drop(job.reject(error)),
            Next::Admitted(job) => self.admit(job, now),
        }
        true
    }
    #[cfg(test)]
    fn take(&mut self, now: Instant) -> bool {
        self.begin_next(now, true)
    }
    fn admit(&mut self, job: Job, now: Instant) {
        let ahead = self.wire.output().len();
        let begun = self.wire.begin(&job.req, &job.host);
        // Also after a success, which can be the last one.
        if !self.wire.can_begin() {
            self.cap.drain(Retirement::StreamsExhausted);
        }
        let (key, upload) = match begun {
            Ok(k) => k,
            Err(e) => {
                self.update_capacity();
                drop(job.reject(e));
                return;
            }
        };
        let reused = std::mem::replace(&mut self.served, true);
        job.pipe().progress.begun(E::stream(key), reused);
        let head = ahead..self.wire.output().len();
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg, head));
    }
    /// The response is over, with its head if that is all there was.
    fn complete(&mut self, key: E::Key, head: Option<Head>, excess: bool) -> Result<()> {
        match self.wire.response_end(excess) {
            Ok(reason) => {
                if let Some(reason) = reason {
                    self.cap.drain(reason);
                }
                self.end(key, head, Ok(()));
                Ok(())
            }
            Err(e) => {
                // After a failed write that is the failure to tell.
                let e = self.dead.clone().unwrap_or(e);
                self.cap.fail(self.refusal(&e), false);
                self.end(key, head, Err(e.clone()));
                Err(e)
            }
        }
    }
    /// Retires the connection if it cannot be used again, before the caller
    /// learns of the end.
    fn end(&mut self, key: E::Key, head: Option<Head>, result: Result<()>) {
        if let Some(x) = self.active.remove(&key) {
            let result = if result.is_ok() && x.success && !x.job.pipe().progress.upload_complete()
            {
                Err(Error::cut_short(self.dead.as_ref().filter(|_| x.cut)))
            } else {
                result
            };
            if result.is_err() || x.stopped || x.upload.is_some() {
                self.wire.reset(key);
                if let Some(reason) = E::RESET {
                    self.cap.drain(reason);
                }
            }
            // What is in the queue still goes out, also the HEADERS of a stream that
            // was reset here: that only appends to it.
            if self.wire.output().is_empty() {
                self.unsent(&x.span);
            } else if x.span.open() {
                self.departed.push(x.span);
            }
            // This wakes callers, which can run any code, so the span is in its place.
            self.update_capacity();
            x.job.delivery.finish(head, result);
        }
    }
    /// No more of this request goes out.
    fn unsent(&self, span: &WriteSpan) {
        if !span.started && !self.offered {
            span.progress.finish(Dispatch::NotSent);
        }
    }
    /// The output queue is not written any more, or only what has begun to go out.
    fn settle(&mut self) {
        for span in std::mem::take(&mut self.departed) {
            self.unsent(&span);
        }
        for x in self.active.values() {
            self.unsent(&x.span);
        }
    }
    fn received(&mut self, mut bytes: &[u8], now: Instant) -> Result<()> {
        self.io_progress(now);
        loop {
            let n = self.wire.feed(bytes, self.active.is_empty(), now)?;
            self.drain(now, n < bytes.len())?;
            if n > 0
                && let Some(key) = self.wire.receiving()
                && let Some(x) = self.active.get_mut(&key)
            {
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
                x.job.pipe().progress.answering();
            }
            if n == bytes.len() {
                return Ok(());
            }
            if n == 0 {
                return Err(Error::invariant());
            }
            bytes = &bytes[n..];
        }
    }

    fn drain(&mut self, now: Instant, excess: bool) -> Result<()> {
        loop {
            let active = &self.active;
            let mut seen = |key: E::Key| {
                if let Some(x) = active.get(&key) {
                    x.job.pipe().progress.answered();
                }
            };
            let (key, event) = match self.wire.poll(active.is_empty(), now, &mut seen)? {
                Step::NeedInput => break,
                Step::Retire(reason) => {
                    self.refresh(Some(reason));
                    continue;
                }
                Step::Control => {
                    self.update_capacity();
                    continue;
                }
                Step::Exchange(key, event) => (key, event),
            };
            let Some(x) = self.active.get_mut(&key) else {
                continue;
            };
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            let head = match event {
                ExchangeEvent::Interim(status) => {
                    if status == 100 {
                        x.expect = Expectation::Released;
                    }
                    continue;
                }
                ExchangeEvent::Head {
                    status,
                    headers,
                    end,
                } => {
                    let waits = self.wire.head_waits();
                    let mut head = x.head(E::PROTOCOL, status, headers, waits)?;
                    head.handshake = self.handshake;
                    if x.stopped {
                        self.wire.stop_upload();
                    }
                    if !end {
                        x.job.delivery.head(head);
                        continue;
                    }
                    // A caller may drop such a response on its head alone and
                    // send again, so this head is also an end.
                    Some(head)
                }
                ExchangeEvent::Data { bytes, end } => {
                    x.job.delivery.data(bytes);
                    if !end {
                        continue;
                    }
                    None
                }
                ExchangeEvent::End => None,
                ExchangeEvent::Failed { error, refused } => {
                    if refused {
                        x.job.pipe().progress.refused();
                    }
                    self.end(key, None, Err(error));
                    continue;
                }
            };
            self.complete(key, head, excess)?;
        }
        self.update_capacity();
        Ok(())
    }
    /// What comes before any I/O, with the limits that hold whatever the peer
    /// does. None once the session is done; otherwise the next deadline. When
    /// that and the one of [`Self::judge`] are never, nothing wakes the pump
    /// but its wakers: every input read in either that changes from outside
    /// (cancel, release, capacity, jobs) wakes it, and every time-driven one
    /// is a deadline.
    fn tick(&mut self, now: Instant) -> Result<Option<Deadline>> {
        let mut next = Deadline::NEVER;
        let mut failed = Vec::new();
        if self.cap.take_reap() {
            let given_up = |(&key, x): (&E::Key, &Exchange<E::Upload>)| {
                x.job.pipe().cancel.load(SeqCst).then_some(key)
            };
            let given_up: Vec<E::Key> = self.active.iter().filter_map(given_up).collect();
            for key in given_up {
                // Nobody is left to hear it.
                self.end(key, None, Err(Error::new(ErrorKind::Transport)));
            }
        }
        for (&key, x) in &mut self.active {
            let pipe = x.job.pipe();
            let n = pipe.released.swap(0, SeqCst);
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            }
            if x.job.end.passed(now) {
                failed.push(key);
                continue;
            }
            next = next.min(x.job.end);
            if let Expectation::Waiting(wait) = x.expect {
                if wait.passed(now) {
                    x.expect = Expectation::Overdue;
                } else {
                    next = next.min(wait);
                }
            }
        }
        for key in failed {
            self.end(key, None, Err(Error::new(ErrorKind::TotalTimeout)));
        }
        if self.active.is_empty() {
            if self.cap.drained() {
                return Ok(None);
            }
            if let Some(pool) = self.cfg.idle_pool {
                match self.cap.expire(now, pool.timeout.get()) {
                    // Its job is on the way, or its drop wakes the pump.
                    Expiry::Leased => {}
                    Expiry::At(end) => next = next.min(end),
                    Expiry::Expired => return Ok(None),
                }
            }
        }
        // Last, since what is done above can free a place.
        Ok(Some(next.min(self.cap.lapse(now))))
    }

    /// The limits on a peer that makes no progress: the head timeout, the idle
    /// timeout, those of a [`Backlog`] and the pings. A pump that was held up
    /// may find them over while what the peer did lies in the socket. So this
    /// comes after the work that was ready, and judges as of `asked`, from
    /// before the socket was asked. What begins here begins `now`.
    fn judge(&mut self, asked: Instant, now: Instant) -> Result<Verdict> {
        let queued = self.wire.output().len();
        // No ping can go out on a dead connection, and none be answered.
        let mut next = match self.dead {
            Some(_) => Deadline::NEVER,
            None => self.wire.tick(asked, now)?,
        };
        let mut failed = Vec::new();
        for (&key, x) in &self.active {
            let (end, kind) = x.patience();
            if end.passed(asked) {
                failed.push((key, kind));
            } else {
                next = next.min(end);
            }
        }
        let mut acted = !failed.is_empty();
        // Whoever waits for room is refused and can be sent elsewhere, and
        // nobody is put behind them. What is under way has its own times: a
        // response can still come in while the peer reads nothing.
        if self.dead.is_none()
            && let Some(backlog) = &mut self.backlog
        {
            let end = backlog.byte.min(backlog.room);
            if end.passed(asked) {
                let kind = if backlog.byte <= backlog.room {
                    ErrorKind::IdleTimeout
                } else {
                    ErrorKind::HeadTimeout
                };
                // Once is enough: the connection takes no more requests.
                *backlog = Backlog {
                    byte: Deadline::NEVER,
                    room: Deadline::NEVER,
                };
                self.cap.fail(self.refusal(&Error::new(kind)), false);
                acted = true;
            } else {
                next = next.min(end);
            }
        }
        for (key, kind) in failed {
            self.end(key, None, Err(Error::new(kind)));
        }
        Ok(Verdict {
            next,
            acted: acted || self.wire.output().len() != queued,
        })
    }

    fn uploads(&mut self, cx: &mut Context<'_>, time: &dyn Fn() -> Instant) -> bool {
        let mut changed = false;
        let mut failed = Vec::new();
        // Start after the last writer. A continuously ready first stream
        // must not monopolize the connection window or output budget.
        use std::ops::Bound::{Excluded, Unbounded};
        let start = self.turn;
        let mut visit = |(&key, x): (&E::Key, &mut Exchange<E::Upload>)| {
            if x.job.pipe().cancel.load(SeqCst) {
                changed = true;
                return;
            }
            match x.poll_upload(cx, &mut *self.wire, time) {
                Poll::Ready(Ok(n)) => {
                    changed = true;
                    if n > 0 {
                        self.turn = Some(key);
                        x.idle_end = Deadline::after(time(), self.cfg.idle_timeout);
                    }
                }
                Poll::Ready(Err(e)) => failed.push((key, e)),
                Poll::Pending => {}
            }
        };
        if let Some(turn) = start {
            self.active
                .range_mut((Excluded(turn), Unbounded))
                .for_each(&mut visit);
            self.active.range_mut(..=turn).for_each(visit);
        } else {
            self.active.iter_mut().for_each(visit);
        }
        for (key, error) in failed {
            self.end(key, None, Err(error));
            changed = true;
        }
        changed
    }

    /// Offers the output queue to the transport.
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut Box<dyn Duplex>,
        time: &dyn Fn() -> Instant,
    ) -> Poll<Offer> {
        self.offered = true;
        match Pin::new(io).poll_write(cx, self.wire.output()) {
            Poll::Pending => {
                self.offered = false;
                Poll::Pending
            }
            Poll::Ready(Ok(0)) => {
                self.offered = false;
                self.die(io::ErrorKind::WriteZero.into());
                Poll::Ready(Offer::Failed)
            }
            Poll::Ready(Ok(n)) => {
                self.written(n, time());
                self.offered = false;
                Poll::Ready(Offer::Taken)
            }
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                discard(e);
                self.offered = false;
                Poll::Ready(Offer::Interrupted)
            }
            Poll::Ready(Err(e)) => {
                self.wire.write_failed();
                self.die(e);
                Poll::Ready(Offer::Failed)
            }
        }
    }

    /// The transport took `n` bytes of the output queue.
    fn written(&mut self, n: usize, now: Instant) {
        let idle_end = Deadline::after(now, self.cfg.idle_timeout);
        for x in self.active.values_mut() {
            x.written(n, idle_end);
        }
        self.departed.retain_mut(|span| {
            span.advance(n);
            span.open()
        });
        self.wire.consume(n, now);
        if self.wire.output().len() < OUTPUT_HIGH_WATER {
            self.backlog = None;
        } else if let Some(backlog) = &mut self.backlog {
            backlog.byte = idle_end;
        }
        self.io_progress(now);
    }

    /// The hook of a forward proxy, before the head goes out.
    fn before_write(&mut self) -> Result<()> {
        self.wire.before_write().map_err(|e| {
            let started = self
                .wire
                .exclusive()
                .and_then(|(key, _)| self.active.get(&key))
                .is_some_and(|x| x.span.started);
            if started {
                Error::with_source(ErrorKind::Transport, e)
            } else {
                e
            }
        })
    }

    /// The request that has the wire to itself is answered, out of time or given
    /// up, and no more of it may go out. Several requests share the output queue of
    /// HTTP/2, where what is in it cannot be taken back.
    fn withdrawn(&self, now: Instant) -> bool {
        self.wire.exclusive().is_some_and(|(key, _)| {
            self.active
                .get(&key)
                .is_none_or(|x| x.job.end.passed(now) || x.job.pipe().cancel.load(SeqCst))
        })
    }

    fn die(&mut self, error: io::Error) {
        self.broken = true;
        for x in self.active.values_mut() {
            x.cut = x.uploading() && !x.stopped;
        }
        let error = Error::broken(self.tls_peer, false, error);
        self.bin.keep(error.clone());
        self.cap.fail(self.refusal(&error), !self.served);
        self.dead = Some(error);
    }

    /// The peer sends no more: an idle close, the end of a body that goes on
    /// until then, or something is missing.
    fn ended(&mut self, now: Instant) -> Result<()> {
        let fed = self.received(&[], now);
        if fed.is_ok() {
            self.cap.drain(Retirement::PeerClosed);
        }
        match (self.dead.take(), fed) {
            (Some(dead), _) => Err(dead),
            (None, Ok(())) if self.active.is_empty() => Ok(()),
            (None, Ok(())) => Err(Error::new(ErrorKind::Truncated)),
            (None, Err(e)) => Err(e),
        }
    }

    /// The next read can contain both the head and the body. Only the
    /// reader can reduce the buffered count while the pump is reading.
    fn read_room(&self) -> usize {
        let Some((key, limit)) = self.wire.exclusive() else {
            return READ_BLOCK;
        };
        let Some(x) = self.active.get(&key) else {
            return READ_BLOCK;
        };
        let buffered = x.job.pipe().buffered.load(SeqCst);
        let room = limit.saturating_sub(buffered);
        // Small application reads must not turn into equally small socket
        // reads. Wait for half the pipe or a full block, whichever is less.
        // Only a nonempty pipe can be held back, so its reader can progress.
        if room < (limit / 2).min(READ_BLOCK) {
            return 0;
        }
        room.min(READ_BLOCK)
    }

    fn io_progress(&mut self, now: Instant) {
        if let Some((key, _)) = self.wire.exclusive()
            && let Some(x) = self.active.get_mut(&key)
        {
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
        }
    }
}
/// What became of output that the transport was offered.
enum Offer {
    Taken,
    /// It took nothing, and can be asked again at once.
    Interrupted,
    /// It takes no more bytes from now on.
    Failed,
}
/// Also if the task goes away in the middle. The exchanges under way go after this,
/// and with them their callers are told.
impl<E: Engine> Drop for Session<E> {
    fn drop(&mut self) {
        self.settle();
    }
}

/// `slot` comes first, to be dropped last: it counts the socket, also of a
/// connection that cannot be used.
pub(super) fn spawn(
    slot: Slot,
    transport: Transport,
    cfg: Arc<Settings>,
    home: &Home,
    clock: Arc<dyn Clock>,
) -> Result<(Entry, Reservation)> {
    let single = if matches!(transport.route, TransportRoute::Forward(_)) {
        Some(Retirement::ForwardProxy)
    } else if cfg.idle_pool.is_none() {
        Some(Retirement::ReuseDisabled)
    } else {
        None
    };
    let laid = Laid {
        io: transport.io,
        tls_peer: transport.tls_peer,
        handshake: transport.origin_handshake,
    };
    let forward = match transport.route {
        TransportRoute::Origin(Protocol::Http2) => {
            let mut wire = http2::H2Engine::new(&cfg, clock.now());
            wire.connection = slot.id();
            return launch(slot, wire, laid, cfg, home, clock, single);
        }
        TransportRoute::Origin(Protocol::Http1) => None,
        TransportRoute::Forward(proxy) => Some(proxy),
    };
    let wire = http1::H1Engine::new(&cfg, forward);
    launch(slot, wire, laid, cfg, home, clock, single)
}

/// The stream of a new connection and what its connector said of it.
struct Laid {
    io: Box<dyn Duplex>,
    tls_peer: Option<TlsPeer>,
    handshake: Option<straumr_tls::tls::HandshakeInfo>,
}

fn launch<E: Engine>(
    slot: Slot,
    wire: E,
    laid: Laid,
    cfg: Arc<Settings>,
    home: &Home,
    clock: Arc<dyn Clock>,
    single: Option<Retirement>,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, line) = Entry::open(slot.id(), wire.limit(), single, E::RESET);
    slot.serve(entry.capacity());
    let mut session = Session::new(wire, cfg, entry.capacity());
    session.tls_peer = laid.tls_peer;
    session.handshake = laid.handshake;
    #[cfg(feature = "blocking")]
    let id = slot.id();
    let work = Pump::new(line, session, laid.io, slot);
    home.spawn(
        #[cfg(feature = "blocking")]
        id,
        pump(work, clock),
    )?;
    Ok((entry, reservation))
}

/// Dropped as one when the task goes away: the line closes the connection to
/// new requests before the session gives up the exchanges under way. The socket
/// goes before the session, whose [`ForwardExchange`] lets another connection try
/// the same password: nothing of the head may go out after that. Nor may anything of
/// a request that the session then says was not sent. The slot goes back once the
/// socket is gone. What others made comes after that.
struct Pump<E: Engine> {
    line: Line,
    /// It can be an application's, and be dropped after a panic of its own.
    io: Contained<Box<dyn Duplex>>,
    session: Session<E>,
    slot: Slot,
    bin: Arc<Bin>,
}
impl<E: Engine> Pump<E> {
    fn new(line: Line, mut session: Session<E>, io: Box<dyn Duplex>, slot: Slot) -> Self {
        let bin = line.bin();
        session.bin = Arc::clone(&bin);
        Self {
            line,
            io: Contained::new(io),
            session,
            slot,
            bin,
        }
    }
}

/// `clock` is that of every request it is given, whose ends it judges.
async fn pump<E: Engine>(mut work: Pump<E>, clock: Arc<dyn Clock>) {
    let Pump {
        line,
        io,
        session: s,
        slot,
        bin,
    } = &mut work;
    let io = &mut **io;
    let mut alarm = Cutoff::after(Arc::clone(&clock), Duration::MAX).alarm();
    let mut buf = vec![0; READ_BLOCK];
    let mut flush = false;
    let mut retried_read = false;
    // Reads that said nothing since a write failed and nothing was read.
    let mut cut_reads = 0;
    // Steps since the peer was judged. They count across polls, or a transport that puts
    // reads off, and so ends polls early, could put off every limit too.
    let mut unjudged = 0;
    // The error is one that this side has found in what the peer did.
    let mut fault = false;
    let result: Result<()> = std::future::poll_fn(|cx| {
        s.cap.wake.register(cx.waker());
        // Limit work per wake even when both ends are continuously ready.
        for _ in 0..PUMP_STEPS_PER_POLL {
            // The verdict on the peer is as of here: what it did by now is
            // there for the read. The transport and the caller's readers can
            // each hold this step up, so whatever comes behind one of them
            // reads the time again. Or a request could go out that is too
            // late, or progress count from before it was made.
            let begun = clock.now();
            // Another step can lead to something, though this one need not have.
            let mut again = false;
            // The read was interrupted or put off. Nothing is known then: not that the wire is
            // clear for the next request, nor that the peer is silent. So it is asked again,
            // and only a verdict that is due comes all the same, or a transport that never
            // says anything would put off every limit. A request that waits for a clear wire
            // waits on, for as long as its caller does.
            let mut unheard = false;
            // The transport has put the read off, and has this task polled again.
            let mut put_off = false;
            let mut nothing = false;
            unjudged += 1;
            let due = unjudged >= PUMP_STEPS_PER_POLL;
            let Some(next) = s.tick(begun)? else {
                return Poll::Ready(Ok(()));
            };
            let room = s.read_room();
            let read = (room > 0)
                .then(|| ask(cx, |cx| Pin::new(&mut *io).poll_read(cx, &mut buf[..room])));
            let now = clock.now();
            match read {
                Some(Asked::Ready(Ok(0))) => return Poll::Ready(s.ended(now)),
                Some(Asked::Ready(Ok(n))) => {
                    // What lies behind it can be put off like the first of it.
                    (retried_read, cut_reads) = (false, 0);
                    if let Err(error) = s.received(&buf[..n], now) {
                        // What failed first is what the exchanges are told, and
                        // the other can be from a hook of a forward proxy.
                        bin.keep(error.clone());
                        fault = true;
                        return Poll::Ready(Err(s.dead.take().unwrap_or(error)));
                    }
                    again = true;
                }
                // The transport of a connector may say so.
                Some(Asked::Ready(Err(e))) if e.kind() == io::ErrorKind::Interrupted => {
                    discard(e);
                    (again, unheard) = (true, true);
                }
                Some(Asked::PutOff) => (put_off, unheard) = (true, true),
                Some(Asked::Ready(Err(e))) => {
                    s.broken = true;
                    let error = Error::broken(s.tls_peer, true, e);
                    bin.keep(error.clone());
                    // A failed write came of the end that the alert explains.
                    let first = s
                        .dead
                        .take()
                        .filter(|dead| !error.is_peer_alert() || dead.tls().is_some());
                    return Poll::Ready(Err(first.unwrap_or(error)));
                }
                Some(Asked::Nothing) => {
                    // A write error can arrive before the reactor reports
                    // the peer's reply.
                    // Once until something is read, so that this ends.
                    if s.dead.is_some() && !retried_read {
                        retried_read = true;
                        #[cfg(feature = "tokio")]
                        if std::pin::pin!(tokio::task::yield_now())
                            .poll(cx)
                            .is_pending()
                        {
                            return Poll::Pending;
                        }
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if let Some(dead) = s.dead.take() {
                        return Poll::Ready(Err(dead));
                    }
                    nothing = true;
                }
                // The caller has to read first, which wakes the pump.
                None => {}
            }
            // The search for why a write failed has to end by itself. It ends too if the
            // answer comes so slowly that TLS puts off this many reads for one record.
            if unheard && s.dead.is_some() {
                cut_reads += 1;
                if cut_reads >= PUMP_STEPS_PER_POLL
                    && let Some(dead) = s.dead.take()
                {
                    return Poll::Ready(Err(dead));
                }
                if put_off {
                    return Poll::Pending;
                }
            }
            // A caller can send again as soon as it has its answer, and more
            // than that answer may have arrived: a read takes no more than
            // there is room for. On a wire that is used in turns those bytes
            // would pass for the answer to the next request. So that begins
            // only when a read has found nothing.
            let clear = s.wire.exclusive().is_none() || nothing;
            // An upload that was refused dropped its reader, which is one of
            // the caller's too.
            let mut waits = Deadline::NEVER;
            if clear {
                let until = s.poll_waits(cx);
                again |= s.begin_next(clock.now(), until.is_none());
                // Its caller need not be there to see that it is too late.
                waits = until.unwrap_or(waits);
            }
            if s.dead.is_none() {
                // The answer can lie there that makes a body needless whose time to wait for
                // a 100 is up. When the verdict is due it goes on all the same, or a transport that
                // never says anything would hold back every upload.
                if !unheard || due {
                    again |= s.uploads(cx, &|| clock.now());
                }
                if !s.wire.output().is_empty() {
                    s.before_write()?;
                    // The caller's reader and the hook can take their time.
                    if s.withdrawn(clock.now()) {
                        continue;
                    }
                    match s.write(cx, io, &|| clock.now()) {
                        Poll::Ready(Offer::Failed) => continue,
                        Poll::Ready(Offer::Taken) => {
                            flush = true;
                            again = true;
                        }
                        Poll::Ready(Offer::Interrupted) => again = true,
                        Poll::Pending => {}
                    }
                }
                if flush && s.wire.output().is_empty() {
                    match Pin::new(&mut *io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            flush = false;
                            // The answer to it can be ready to read.
                            again = true;
                        }
                        Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                            discard(e);
                            again = true;
                        }
                        Poll::Ready(Err(e)) => {
                            s.die(e);
                            continue;
                        }
                        Poll::Pending => {}
                    }
                }
            }
            // Nothing moved, and the transport wants others to have their turn first.
            if put_off && !again && !due {
                return Poll::Pending;
            }
            // Not before everything that was ready is done, but once in so many
            // steps: others on the connection may always have more.
            if !again || due {
                unjudged = 0;
                let verdict = s.judge(begun, clock.now()).inspect_err(|_| fault = true)?;
                if again || verdict.acted {
                    continue;
                }
                // Never arms no timer: the wakers registered above are all
                // that can change anything.
                alarm.set(next.min(verdict.next).min(waits));
                std::task::ready!(alarm.poll(cx));
            }
        }
        // Whatever was ready last has left no waker behind.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
    // It can be from a hook of a forward proxy.
    bin.keep(result.clone());
    // The last frames can have ended in a failure.
    s.update_capacity();
    let (reason, ending) = match &result {
        Ok(()) => (Retirement::PumpEnded, None),
        Err(error) => {
            let ending = Ending {
                failure: error.diagnostic(),
                refusal: s.refusal(error),
                explained: error.is_peer_alert(),
            };
            (Retirement::Failure, Some(ending))
        }
    };
    line.close(reason, ending);
    // `farewell` still writes, but nothing of a request that had not begun.
    s.settle();
    for x in std::mem::take(&mut s.active).into_values() {
        // One reader that panics as it goes must not cost the next its answer.
        x.job.delivery.finish(None, result.clone());
        bin.keep((x.upload, x.job.req));
    }
    // Everybody has an answer, so what follows holds up nobody but who waits for the
    // slot. A transport that has failed is just dropped.
    if s.broken {
        return;
    }
    if fault
        && let Err(error) = &result
        && s.wire.farewell(error)
    {
        farewell(&mut *s.wire, io, &mut buf, &clock).await;
    } else {
        // A client takes no streams, so a `GOAWAY` without an error would say no
        // more than the end does.
        let hurry = s.wire.let_go();
        goodbye(io, slot, &s.cap, hurry, &clock).await;
    }
}

/// For whoever looks at no more than the kind of an error. What a connector has put into it can
/// panic when it is dropped.
fn plain<T>(result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    result.map_err(|error| {
        let kind = error.kind();
        discard(error);
        kind.into()
    })
}

fn interrupted<T>(result: &Poll<io::Result<T>>) -> bool {
    matches!(result, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted)
}

/// Closes the transport, which over TLS tells the peer that this end was meant. A
/// transport that is dropped says nothing. What the engine still has to write stays
/// where it is: there is nobody left whom it is for. What the transport had taken
/// before can still go out.
///
/// There is one attempt in any case, which is all it takes unless the peer does not
/// read. It goes on after that only if nobody is held up: not in a `hurry`, nor when
/// a caller waits for the `slot`.
async fn goodbye(
    io: &mut Box<dyn Duplex>,
    slot: &Slot,
    cap: &Capacity,
    hurry: bool,
    clock: &Arc<dyn Clock>,
) {
    let mut alarm = Cutoff::after(Arc::clone(clock), FAREWELL_TIME).alarm();
    let mut tried = false;
    std::future::poll_fn(|cx| {
        // Before the look at the queue: who comes to wait there wakes this.
        cap.wake.register(cx.waker());
        if std::mem::replace(&mut tried, true) && (slot.wanted() || alarm.cutoff().expired()) {
            return Poll::Ready(());
        }
        // It can fail only by not closing, which its drop does as well. An interruption is no
        // attempt.
        let mut closed = plain(Pin::new(&mut *io).poll_close(cx));
        for _ in 1..PUMP_STEPS_PER_POLL {
            if !interrupted(&closed) {
                break;
            }
            closed = plain(Pin::new(&mut *io).poll_close(cx));
        }
        if hurry || slot.wanted() || straumr_time::poll_again(closed, cx).is_ready() {
            return Poll::Ready(());
        }
        alarm.poll(cx)
    })
    .await;
}

/// Writes what the engine has left to say and closes. What the peer still sends is
/// read until it ends too: a system that gets anything for a closed socket answers
/// with a reset, and the peer may lose what it has not read yet. The peer can also
/// be one that reads only once it has written.
async fn farewell<E: Engine>(
    wire: &mut E,
    io: &mut Box<dyn Duplex>,
    buf: &mut [u8],
    clock: &Arc<dyn Clock>,
) {
    let mut alarm = Cutoff::after(Arc::clone(clock), FAREWELL_TIME).alarm();
    let (mut writing, mut flushed, mut reading) = (true, false, true);
    let mut left = FAREWELL_BYTES;
    std::future::poll_fn(|cx| {
        for _ in 0..PUMP_STEPS_PER_POLL {
            let mut progress = false;
            if writing {
                let mut io = Pin::new(&mut *io);
                let output = wire.output();
                let step = if !output.is_empty() {
                    match plain(io.as_mut().poll_write(cx, output)) {
                        Poll::Ready(Ok(0)) => return Poll::Ready(()),
                        Poll::Ready(Ok(n)) => {
                            // No request counts these bytes: all were answered.
                            wire.consume(n, clock.now());
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                    }
                } else if !flushed {
                    let step = plain(io.as_mut().poll_flush(cx));
                    flushed = step.is_ready() && !interrupted(&step);
                    step
                } else {
                    let step = plain(io.as_mut().poll_close(cx));
                    writing = step.is_pending() || interrupted(&step);
                    step
                };
                match step {
                    Poll::Ready(Ok(())) => progress = true,
                    step if interrupted(&step) => progress = true,
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
            }
            if reading {
                match plain(Pin::new(&mut *io).poll_read(cx, buf)) {
                    read if interrupted(&read) => progress = true,
                    Poll::Ready(Ok(n)) => {
                        reading = n > 0;
                        left = left.saturating_sub(n);
                        if left == 0 {
                            return Poll::Ready(());
                        }
                        progress = true;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
            }
            if !writing && !reading {
                return Poll::Ready(());
            }
            if !progress {
                return alarm.poll(cx);
            }
        }
        // Whatever was ready last has left no waker behind.
        cx.waker().wake_by_ref();
        alarm.poll(cx)
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::{
        pipe::{Pipe, Place, Stage},
        *,
    };
    use crate::{
        error::Evidence,
        testing::{Bomb, Worst},
    };
    use straumr_tls::tls::{AlertDescription, Error as TlsError};

    #[test]
    fn retirement_blocks_reservations_and_preserves_the_first_reason() {
        for reason in [Retirement::ForwardProxy, Retirement::ReuseDisabled] {
            let (entry, reservation, _line) = Entry::open(1, 3, Some(reason), None);
            let cap = entry.capacity();
            assert!(entry.reserve().is_none());
            // Looking at an empty queue does not use up the one request.
            assert!(matches!(cap.next(Instant::now(), true), Next::Idle));
            assert!(!cap.drained() && !cap.leaving() && entry.busy());
            drop(reservation);
            assert!(cap.drained() && cap.leaving() && !entry.busy());
            assert!(entry.reserve().is_none());
            cap.drain(Retirement::Http1NonPersistent);
            let closed = cap.close(Retirement::Failure, None).unwrap();
            assert_eq!(closed.reason, reason);
            assert!(cap.close(Retirement::Failure, None).is_none());
        }
        let (entry, reservation, _line) = Entry::open(1, 2, None, None);
        let cap = entry.capacity();
        assert!(entry.reserve().is_some());
        cap.drain(Retirement::GoAway);
        assert!(entry.reserve().is_none());
        assert!(cap.drained() && !cap.leaving(), "a request is on its way");
        drop(reservation);
        assert!(cap.leaving());
        let closed = cap.close(Retirement::PeerClosed, None).unwrap();
        assert_eq!(closed.reason, Retirement::GoAway);
    }

    #[derive(Default)]
    struct Woken(AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }

    type Sending = Pin<Box<dyn Future<Output = Result<(Head, Reader)>> + Send>>;

    /// A connection without a socket, with room for one exchange.
    struct Wired<E: Engine> {
        entry: Entry,
        work: Pump<E>,
        slots: Arc<Slots>,
        now: Instant,
    }
    fn wired<E: Engine>(engine: impl FnOnce(&Settings, Instant) -> E) -> (Wired<E>, Reservation) {
        let now = Instant::now();
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 1;
        let cfg = Settings::new(cfg).unwrap();
        let wire = engine(&cfg, now);
        let (entry, first, line) = Entry::open(1, wire.limit(), None, E::RESET);
        let session = Session::new(wire, Arc::new(cfg), entry.capacity());
        let slots = Slots::new(1);
        let slot = slots.claim().unwrap();
        slot.serve(entry.capacity());
        let io = Box::new(futures_lite::io::Cursor::new(Vec::new()));
        let work = Pump::new(line, session, io, slot);
        let wired = Wired {
            entry,
            work,
            slots,
            now,
        };
        (wired, first)
    }
    fn h1(cfg: &Settings, _: Instant) -> http1::H1Engine {
        http1::H1Engine::new(cfg, None)
    }
    fn h2(cfg: &Settings, now: Instant) -> http2::H2Engine {
        http2::H2Engine::new(cfg, now)
    }
    fn poll(sending: &mut Sending) -> Poll<Result<(Head, Reader)>> {
        sending
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
    }
    /// The caller's side of one exchange.
    struct Call {
        pipe: Arc<Pipe>,
        sending: Sending,
        place: Arc<Place>,
    }
    impl Call {
        fn answer(&mut self) -> Result<(Head, Reader)> {
            let Poll::Ready(answer) = poll(&mut self.sending) else {
                panic!("no answer")
            };
            self.sending = Box::pin(std::future::pending());
            answer
        }
        fn refusal(&mut self) -> ErrorKind {
            self.answer().err().expect("an error").kind()
        }
    }
    fn body_bomb() -> Body {
        struct Bomb;
        impl AsyncRead for Bomb {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        impl Drop for Bomb {
            fn drop(&mut self) {
                std::panic::panic_any(Again);
            }
        }
        /// What it was thrown with does the same.
        struct Again;
        impl Drop for Again {
            fn drop(&mut self) {
                panic!("a payload that panics when it is dropped");
            }
        }
        Body::stream(Bomb, None)
    }
    fn read(mut reader: Reader) -> (Vec<u8>, io::Result<usize>) {
        use futures_lite::AsyncReadExt;
        let mut out = Vec::new();
        let end = futures_lite::future::block_on(reader.read_to_end(&mut out));
        (out, end)
    }
    fn queued(r: Reservation, end: Deadline, body: Body) -> Call {
        queued_as(r, end, body, false)
    }
    fn queued_as(r: Reservation, end: Deadline, body: Body, expect: bool) -> Call {
        let url = "http://example.test/";
        let mut request = Request::new(Method::POST, url).unwrap().body(body);
        request.expect_continue = expect;
        let host = OriginHost::from_url(Url::parse(url).unwrap()).unwrap();
        let (pipe, place) = (r.pipe(), r.place());
        let mut sending: Sending = Box::pin(r.start(request, host, end));
        assert!(poll(&mut sending).is_pending());
        Call {
            pipe,
            sending,
            place,
        }
    }
    impl<E: Engine> Wired<E> {
        fn queue(&self, r: Reservation, end: Deadline, body: Body) -> Call {
            queued(r, end, body)
        }
        /// One step of the pump, without the reading.
        fn step(&mut self) {
            let s = &mut self.work.session;
            assert!(s.take(self.now));
            let now = self.now;
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| now);
            let n = s.wire.output().len();
            for x in s.active.values_mut() {
                x.written(n, Deadline::after(self.now, s.cfg.idle_timeout));
            }
            s.wire.consume(n, self.now);
        }
        fn sent(&mut self, r: Reservation, body: Body) -> Call {
            let call = self.queue(r, Deadline::NEVER, body);
            self.step();
            call
        }
        fn received(&mut self, bytes: &[u8]) -> Result<()> {
            self.work.session.received(bytes, self.now)
        }
        /// Runs `act`, in which the pump ends the exchange, and requires that it had
        /// let go of its place, and told the caller nothing, by the time the
        /// lease went. Returns whether the connection was retired by then.
        fn released_first(&mut self, call: &mut Call, act: impl FnOnce(&mut Self)) -> bool {
            struct Seen {
                told: bool,
                stage: Stage,
                retired: bool,
            }
            struct Witness {
                call: std::sync::Mutex<Call>,
                cap: Arc<Capacity>,
                seen: std::sync::OnceLock<Seen>,
            }
            impl std::task::Wake for Witness {
                fn wake(self: Arc<Self>) {
                    let mut call = self.call.lock().unwrap();
                    let seen = Seen {
                        told: call.pipe.finished() || poll(&mut call.sending).is_ready(),
                        stage: call.place.stage(),
                        retired: self.cap.drained(),
                    };
                    assert!(self.seen.set(seen).is_ok(), "released twice");
                }
            }
            let away = Call {
                pipe: Arc::clone(&call.pipe),
                sending: Box::pin(std::future::pending()),
                place: Arc::clone(&call.place),
            };
            let witness = Arc::new(Witness {
                call: std::sync::Mutex::new(std::mem::replace(call, away)),
                cap: self.entry.capacity(),
                seen: std::sync::OnceLock::new(),
            });
            witness.cap.wake.register(&Arc::clone(&witness).into());
            act(self);
            std::mem::swap(call, &mut witness.call.lock().unwrap());
            let seen = witness.seen.get().expect("the lease is still held");
            assert!(!seen.told, "told before the release");
            assert_eq!(seen.stage, Stage::Read, "only the caller holds the place");
            assert!(call.pipe.finished());
            seen.retired
        }
    }

    #[test]
    fn idle_room_follows_reuse_retirement_and_the_last_reader() {
        use std::sync::atomic::AtomicUsize;

        let room = Arc::new(AtomicUsize::new(1));
        let (mut w, first) = wired(h1);
        w.entry
            .join(Arc::clone(&room), Arc::default(), &Arc::default());
        drop(first);
        assert_eq!(room.load(SeqCst), 0);
        let next = w.entry.reserve().unwrap();
        assert_eq!(room.load(SeqCst), 1);
        let mut call = w.sent(next, Body::empty());
        w.received(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        let (_, reader) = call.answer().unwrap();
        let (other, held, _line) = Entry::open(1, 1, None, None);
        other.join(Arc::clone(&room), Arc::default(), &Arc::default());
        drop(held);
        assert!(other.idle());
        let woken = Arc::new(Woken::default());
        w.entry.capacity().wake.register(&Arc::clone(&woken).into());
        drop(reader);
        assert!(w.entry.leaving() && woken.0.load(SeqCst));
        assert_eq!(room.load(SeqCst), 0);
        drop(other);
        assert_eq!(room.load(SeqCst), 1);
    }

    #[test]
    fn the_connection_is_free_before_its_reader_sees_the_end() {
        let (mut w, mut reservation) = wired(h1);
        for _ in 0..2 {
            let mut call = w.sent(reservation, Body::empty());
            w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .unwrap();
            let (_, reader) = call.answer().unwrap();
            assert!(!w.released_first(&mut call, |w| w.received(b"a").unwrap()));
            assert!(w.entry.reserve().is_none(), "the response is still held");
            let (body, end) = read(reader);
            assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
            reservation = w.entry.reserve().unwrap();
        }
    }

    /// The caller may drop such a response unread and send again at once, as
    /// the client itself does when it follows a redirect.
    #[test]
    fn the_connection_is_free_before_a_head_without_content_is_told() {
        fn check<E: Engine>(engine: impl FnOnce(&Settings, Instant) -> E, responses: &[&[u8]]) {
            let (mut w, mut reservation) = wired(engine);
            for response in responses {
                let mut call = w.sent(reservation, Body::empty());
                assert!(!w.released_first(&mut call, |w| w.received(response).unwrap()));
                let (_, reader) = call.answer().unwrap();
                assert!(w.entry.reserve().is_none(), "the response is still held");
                drop(reader);
                reservation = w.entry.reserve().unwrap();
            }
        }
        check(
            h1,
            &[
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 204 No Content\r\n\r\n",
                b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
            ],
        );
        // SETTINGS, then HEADERS with END_STREAM and `:status: 204`.
        check(
            h2,
            &[
                &[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89],
                &[0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
            ],
        );
    }

    /// Even a 204 can leave the peer's half of the stream open. Releasing
    /// it on the status alone would let the reader see EOF before END_STREAM.
    #[test]
    fn an_h2_head_without_content_can_still_leave_the_stream_open() {
        let (mut w, first) = wired(h2);
        let mut call = w.sent(first, Body::empty());
        // SETTINGS, then HEADERS with END_HEADERS and `:status: 204`.
        w.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        w.received(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x89]).unwrap();
        let (_, reader) = call.answer().unwrap();
        assert_eq!(call.place.stage(), Stage::Admitted);
        assert!(!call.pipe.finished());
        // Empty DATA with END_STREAM.
        w.received(&[0, 0, 0, 0, 1, 0, 0, 0, 1]).unwrap();
        assert_eq!(call.place.stage(), Stage::Read);
        assert_eq!(read(reader).1.unwrap(), 0);
        assert!(w.entry.reserve().is_some());
    }

    /// The response can arrive before the pump looks at the upload again.
    #[test]
    fn a_body_of_known_length_ends_with_its_last_byte() {
        let long = vec![b'x'; UPLOAD_BLOCK];
        let (mut w, mut reservation) = wired(h1);
        for body in [
            Body::bytes(b"abc"),
            Body::bytes(long),
            Body::stream(futures_lite::io::Cursor::new(b"a"), Some(1)),
        ] {
            let mut call = w.sent(reservation, body);
            assert!(call.pipe.progress.upload_complete());
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::Sent);
            assert!(!w.released_first(&mut call, |w| {
                w.received(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            }));
            let (_, reader) = call.answer().unwrap();
            assert_eq!(read(reader).1.unwrap(), 0);
            reservation = w.entry.reserve().unwrap();
        }
        // Without a length only the reader's end is the end.
        let body = Body::stream(futures_lite::io::Cursor::new(b"a"), None);
        let call = w.sent(reservation, body);
        assert!(!call.pipe.progress.upload_complete());
    }

    /// The reader is done before the transport is. Until then the upload can
    /// still be refused, and still be idle for too long.
    #[test]
    fn an_upload_goes_on_until_its_last_byte_is_written() {
        let stuck = || {
            let (mut w, first) = wired(h1);
            let call = w.queue(
                first,
                Deadline::NEVER,
                Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
            );
            let s = &mut w.work.session;
            assert!(s.take(w.now));
            let head = s.wire.output().len();
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
                w.now
            });
            let x = s.active.get_mut(&()).unwrap();
            assert!(x.upload.is_none());
            x.written(head, Deadline::after(w.now, s.cfg.idle_timeout));
            x.head_end = Deadline::NEVER;
            s.wire.consume(head, w.now);
            assert_eq!(s.wire.output().len(), UPLOAD_BLOCK);
            (w, call)
        };
        let (mut w, mut call) = stuck();
        let late = w.now + w.work.session.cfg.idle_timeout;
        assert!(w.work.session.judge(late, late).unwrap().acted);
        assert_eq!(call.refusal(), ErrorKind::IdleTimeout);

        let (mut w, mut call) = stuck();
        assert!(w.released_first(&mut call, |w| {
            w.received(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }));
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
        assert!(w.work.session.wire.output().is_empty());
        assert!(!call.pipe.progress.upload_complete());
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    /// Neither for its own request nor for the one beside it.
    #[test]
    fn a_panic_with_the_data_of_a_stream_costs_nobody_the_connection() {
        let (mut w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        let mut calls = [first, second].map(|r| w.sent(r, Body::empty()));
        w.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        for stream in [1, 3] {
            w.received(&[0, 0, 1, 1, 4, 0, 0, 0, stream, 0x88]).unwrap();
        }
        calls[0].pipe.poison();
        for stream in [1, 3] {
            w.received(&[0, 0, 1, 0, 1, 0, 0, 0, stream, b'a']).unwrap();
        }
        for call in &mut calls {
            let (_, reader) = call.answer().unwrap();
            let (body, end) = read(reader);
            assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
        }
        assert!(w.entry.reserve().is_some());
    }

    /// Whether it waits for its head or for its body. Nobody else has the waker, so it is
    /// dropped by whoever wakes it.
    #[test]
    fn a_task_whose_waker_panics_costs_nobody_the_connection() {
        let (mut w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        let mut calls = [first, second].map(|r| w.sent(r, Body::empty()));
        w.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        let (waker, worst) = Worst::new();
        let polled = calls[0]
            .sending
            .as_mut()
            .poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        discard(waker);
        for stream in [1, 3] {
            w.received(&[0, 0, 1, 1, 4, 0, 0, 0, stream, 0x88]).unwrap();
        }
        assert_eq!(worst.counts(), (1, 1));
        let mut readers = calls.each_mut().map(|call| call.answer().unwrap().1);
        let (waker, worst) = Worst::new();
        let mut cx = Context::from_waker(&waker);
        assert!(
            Pin::new(&mut readers[0])
                .poll_read(&mut cx, &mut [0])
                .is_pending()
        );
        discard(waker);
        for stream in [1, 3] {
            w.received(&[0, 0, 1, 0, 1, 0, 0, 0, stream, b'a']).unwrap();
        }
        assert_eq!(worst.counts(), (1, 1));
        for reader in readers {
            let (body, end) = read(reader);
            assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
        }
        assert!(w.entry.reserve().is_some());
    }

    /// The pump has the exchange still, and nothing of the caller's task.
    #[test]
    fn a_call_that_is_given_up_leaves_no_waker() {
        for answered in [false, true] {
            let (mut w, first) = wired(h2);
            let mut call = w.sent(first, Body::empty());
            let mut reader = None;
            let (waker, worst) = Worst::new();
            let mut cx = Context::from_waker(&waker);
            if answered {
                w.received(&SETTINGS).unwrap();
                w.received(&H2_HEAD).unwrap();
                let reader = reader.insert(call.answer().unwrap().1);
                assert!(Pin::new(reader).poll_read(&mut cx, &mut [0]).is_pending());
            } else {
                assert!(call.sending.as_mut().poll(&mut cx).is_pending());
            }
            discard(waker);
            assert_eq!(worst.counts(), (0, 0));
            drop((reader, call));
            assert_eq!(worst.counts(), (0, 1));
            assert_eq!(w.work.session.active.len(), 1);
        }
    }

    /// It fails as with an error, whatever it panicked with. Nothing goes out of what it had
    /// written by then.
    #[test]
    fn a_reader_that_panics_fails_its_own_request() {
        struct Panics(Arc<std::sync::atomic::AtomicUsize>);
        impl AsyncRead for Panics {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                self.0.fetch_add(1, SeqCst);
                out.fill(b'~');
                std::panic::panic_any(Bomb::new());
            }
        }
        let asked = Arc::default();
        let panics = || Body::stream(Panics(Arc::clone(&asked)), None);
        let (w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        let mut broken = queued(first, Deadline::NEVER, panics());
        let mut other = queued(second, Deadline::NEVER, Body::bytes(b"abc"));
        let mut p = pump_of(w);
        p.push(&SETTINGS);
        p.run();
        assert!(!p.done);
        let error = broken.answer().err().unwrap();
        assert_eq!(error.kind(), ErrorKind::RequestBody);
        let cause = std::error::Error::source(&error).unwrap();
        assert_eq!(cause.to_string(), crate::body::Panicked.to_string());
        let output = p.output();
        assert!(!output.contains(&b'~') && output.windows(3).any(|w| w == b"abc"));
        // RST_STREAM on the first one.
        assert!(output.windows(9).any(|f| f == [0, 0, 4, 3, 0, 0, 0, 0, 1]));
        p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89]);
        p.run();
        assert_eq!(other.answer().unwrap().0.status.as_u16(), 204);
        assert_eq!(evidence(&other).dispatch, Dispatch::Sent);
        assert_eq!(asked.load(SeqCst), 1);

        let (mut p, mut call) = pumped(h1, Duration::MAX, panics());
        p.run();
        assert!(p.done);
        assert_eq!(call.refusal(), ErrorKind::RequestBody);
        assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
        assert_eq!((p.output().len(), asked.load(SeqCst)), (0, 2));
    }

    #[test]
    fn h2_partial_data_keeps_only_its_own_exchange_alive() {
        let (mut w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        let mut one = w.sent(first, Body::empty());
        let mut two = w.sent(second, Body::empty());
        w.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        for stream in [1, 3] {
            w.received(&[0, 0, 1, 1, 4, 0, 0, 0, stream, 0x88]).unwrap();
        }
        let _first = one.answer().unwrap();
        let _second = two.answer().unwrap();
        let s = &mut w.work.session;
        let step = s.cfg.idle_timeout / 2;
        let mut now = w.now;
        s.received(&[0, 0, 4, 0, 1, 0], now).unwrap();
        for bytes in [&[0, 0, 1, b'a'][..], b"b", b"c"] {
            now += step;
            s.received(bytes, now).unwrap();
            s.judge(now, now).unwrap();
        }
        assert_eq!(
            s.active.keys().map(|id| id.value()).collect::<Vec<_>>(),
            [1]
        );
        s.received(b"d", now + step).unwrap();
        assert!(s.active.is_empty());
    }

    #[test]
    fn h2_head_writes_are_progress_even_before_the_upload_window_opens() {
        let (mut w, first) = wired(h2);
        // SETTINGS_INITIAL_WINDOW_SIZE = 0. Only HEADERS can go out.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0])
            .unwrap();
        let mut call = w.queue(first, Deadline::NEVER, Body::bytes(b"abc"));
        let s = &mut w.work.session;
        s.written(s.wire.output().len(), w.now);
        assert!(s.take(w.now));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(!s.uploads(&mut cx, &|| w.now));
        let idle = s.cfg.idle_timeout;
        let mut now = w.now;
        for n in [1, s.wire.output().len() - 1] {
            now += idle;
            s.written(n, now);
            let x = s.active.values().next().unwrap();
            assert_eq!(x.patience().0, Deadline::after(now, idle));
            assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
        }
        // The next write, of a PING acknowledgement, buys no more time.
        now += idle;
        s.received(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8], now)
            .unwrap();
        s.written(s.wire.output().len(), now);
        assert!(s.judge(now, now).unwrap().acted);
        assert_eq!(call.refusal(), ErrorKind::IdleTimeout);
    }

    #[test]
    fn an_h2_upload_ends_with_its_last_byte_past_a_small_window() {
        let (mut w, first) = wired(h2);
        // SETTINGS_INITIAL_WINDOW_SIZE = 3, before the stream is opened.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
            .unwrap();
        let call = w.queue(first, Deadline::NEVER, Body::bytes(b"abcdefg"));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.wire.consume(s.wire.output().len(), w.now);
        assert!(s.uploads(&mut cx, &|| w.now));
        assert_eq!(s.wire.output(), b"\0\0\x03\0\0\0\0\0\x01abc");
        assert!(!s.uploads(&mut cx, &|| w.now), "the window is used up");
        s.wire.consume(s.wire.output().len(), w.now);
        w.received(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9])
            .unwrap();
        let s = &mut w.work.session;
        assert!(s.uploads(&mut cx, &|| w.now));
        assert_eq!(s.wire.output(), b"\0\0\x04\0\x01\0\0\0\x01defg");
        // One byte short of the end is not the end.
        let progress = Arc::clone(&call.pipe.progress);
        let x = s.active.values_mut().next().unwrap();
        x.head_end = Deadline::NEVER;
        x.span.ahead = 0;
        let idle = s.cfg.idle_timeout;
        assert_eq!(x.patience().0, Deadline::after(w.now, idle));
        let later = Deadline::after(w.now, idle * 2);
        x.written(12, later);
        assert_eq!(x.patience().0, later, "the write is progress");
        assert!(!progress.upload_complete());
        assert!(x.span.end.is_some());
        x.written(1, Deadline::NEVER);
        assert!(progress.upload_complete());
        assert_eq!(progress.dispatch(), Dispatch::Sent);
    }

    #[test]
    fn a_refused_h2_upload_is_not_complete_when_its_queue_empties() {
        let (mut w, first) = wired(h2);
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
            .unwrap();
        let call = w.queue(first, Deadline::NEVER, Body::bytes(b"abcdefg"));
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        // `:status: 413`, and a body to come.
        let refusal = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03413";
        w.received(refusal).unwrap();
        let s = &mut w.work.session;
        let n = s.wire.output().len();
        let x = s.active.values_mut().next().unwrap();
        assert!(x.stopped && x.tail > 0);
        x.written(n, Deadline::NEVER);
        assert!(!x.uploading());
        assert!(!call.pipe.progress.upload_complete());
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    #[test]
    fn a_failed_connection_is_retired_before_its_exchange_is_released() {
        // Refused before it was admitted: the connection itself is fine, and
        // the caller cannot harm it either by giving up just then.
        let (w, first) = wired(h1);
        let mut call = w.queue(first, w.now.into(), Body::empty());
        let Next::Refused(job, error) = w.entry.capacity().next(w.now, true) else {
            panic!("an expired request")
        };
        assert_eq!(call.place.stage(), Stage::Free);
        assert!(poll(&mut call.sending).is_pending(), "told too early");
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        assert!(w.entry.idle());
        drop(job.reject(error));
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert!(w.entry.idle());

        // The pump is out of time for it.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        assert!(w.released_first(&mut call, |w| {
            let late = w.now + w.work.session.cfg.head_timeout;
            assert!(w.work.session.judge(late, late).unwrap().acted);
        }));
        assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
        assert!(w.entry.reserve().is_none());

        // The response says that it is the last one.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        assert!(w.released_first(&mut call, |w| {
            w.received(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        }));
        drop(call.answer().unwrap());
        assert!(w.entry.reserve().is_none());

        // The pump is gone.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        let (spare, _) = wired(h1);
        assert!(w.released_first(&mut call, |w| {
            drop(std::mem::replace(&mut w.work, spare.work));
        }));
        assert_eq!(call.refusal(), ErrorKind::Local(LocalKind::Task));
        assert_eq!(
            w.entry
                .capacity()
                .close(Retirement::GoAway, None)
                .map(|c| c.reason),
            None
        );
    }

    /// Bytes behind the end condemn the connection, also when the core had no
    /// room for them. The response keeps its head and does not end well.
    #[test]
    fn excess_behind_the_end_is_never_a_clean_end() {
        let room = {
            let (mut w, _first) = wired(h1);
            let much = vec![b'a'; 1 << 22];
            w.work.session.wire.feed(&much, false, w.now).unwrap()
        };
        assert!(room < 1 << 22);
        let head = |n: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {n:07}\r\n\r\n");
        for n in [0, 1, room - head(0).len()] {
            let (mut w, first) = wired(h1);
            let mut call = w.sent(first, Body::empty());
            let mut answer = None;
            if n > 0 {
                w.received(head(n).as_bytes()).unwrap();
                answer = Some(call.answer().unwrap());
            }
            let mut input = if n > 0 {
                Vec::new()
            } else {
                head(n).into_bytes()
            };
            input.resize(input.len() + n + 1, b'a');
            assert!(w.released_first(&mut call, |w| {
                assert_eq!(w.received(&input).unwrap_err().kind(), ErrorKind::Protocol);
            }));
            let (head, reader) = answer.unwrap_or_else(|| call.answer().unwrap());
            assert_eq!(head.status.as_u16(), 200);
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::Sent);
            let (body, end) = read(reader);
            assert_eq!(body.len(), n);
            assert_eq!(
                Error::from_body(end.unwrap_err()).kind(),
                ErrorKind::Protocol
            );
            assert!(w.entry.reserve().is_none());
            let retired = w
                .entry
                .capacity()
                .close(Retirement::PoolClosed, None)
                .map(|c| c.reason);
            assert_eq!(retired, Some(Retirement::Failure));
        }
    }

    /// The channel would keep these requests, and their callers waiting, for
    /// as long as the pool has the entry.
    #[test]
    fn a_lost_pump_answers_every_queued_request() {
        let (w, first) = wired(h1);
        w.entry.capacity().set_max(3);
        let others = [(); 2].map(|()| w.entry.reserve().unwrap());
        let mut waiting = vec![w.queue(first, Deadline::NEVER, body_bomb())];
        for r in others {
            waiting.push(w.queue(r, Deadline::NEVER, Body::empty()));
        }
        let Wired { entry, work, .. } = w;
        // The first of the readers panics, which stays with it.
        drop(work);
        for mut call in waiting {
            assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        }
        assert_eq!(
            entry
                .capacity()
                .close(Retirement::GoAway, None)
                .map(|c| c.reason),
            None
        );
        assert_eq!(entry.counts(), (0, 0));
        // Reserved in time and sent too late: nobody would ever answer it.
        let (w, first) = wired(h1);
        let Wired {
            entry: _entry,
            work,
            now,
            ..
        } = w;
        drop(work);
        let request = Request::get("http://example.test/").unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        let pipe = first.pipe();
        let mut late: Sending = Box::pin(first.start(request, host, Deadline::at(now)));
        let Poll::Ready(Err(error)) = poll(&mut late) else {
            panic!("an answer")
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
        assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
    }

    /// The reader can take its time as it drops, or send again from there.
    #[test]
    fn a_withdrawn_request_drops_after_its_place_is_free() {
        struct Notes(Arc<Woken>, Arc<AtomicBool>);
        impl AsyncRead for Notes {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        impl Drop for Notes {
            fn drop(&mut self) {
                // The pump is woken once the place is free.
                self.1.store(self.0.0.load(SeqCst), SeqCst);
            }
        }
        let (w, first) = wired(h1);
        let (woken, free) = (Arc::<Woken>::default(), Arc::<AtomicBool>::default());
        let body = Body::stream(Notes(Arc::clone(&woken), Arc::clone(&free)), None);
        let call = w.queue(first, Deadline::NEVER, body);
        w.work.session.cap.wake.register(&Arc::clone(&woken).into());
        drop(call);
        assert!(free.load(SeqCst));
        assert!(w.entry.idle());
    }

    #[test]
    fn a_request_given_up_before_it_is_admitted_leaves_no_trace() {
        let (mut w, mut reservation) = wired(h1);
        for unsent in [true, false] {
            let pipe = reservation.pipe();
            if unsent {
                drop(reservation);
            } else {
                drop(w.queue(reservation, Deadline::NEVER, Body::empty()));
            }
            assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
            assert!(w.entry.idle());
            assert!(!w.work.session.take(w.now), "the queue is empty");
            reservation = w.entry.reserve().unwrap();
        }
        let _call = w.sent(reservation, Body::empty());
        assert_eq!(w.work.session.active.len(), 1);
    }

    /// Nothing here waits for the pump: the caller can send again at once.
    #[test]
    fn an_abandoned_h1_exchange_retires_its_connection_there_and_then() {
        for answered in [false, true] {
            let (mut w, first) = wired(h1);
            let mut call = w.sent(first, Body::empty());
            let mut reader = None;
            if answered {
                w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                    .unwrap();
                reader = Some(call.answer().unwrap());
            }
            assert!(w.entry.busy());
            let pipe = Arc::clone(&call.pipe);
            drop((reader, call));
            assert!(w.entry.leaving());
            assert_eq!(pipe.progress.dispatch(), Dispatch::Sent);
            assert_eq!(w.work.session.tick(w.now).unwrap(), None);
            let reason = w
                .entry
                .capacity()
                .close(Retirement::PoolClosed, None)
                .map(|c| c.reason);
            assert_eq!(reason, Some(Retirement::Http1Reset));
        }
        // Told in time that this was all, the caller costs nobody anything.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
            .unwrap();
        drop(call.answer().unwrap());
        assert!(w.entry.idle());
    }

    /// The place is free at once. Whoever gets it goes out only after the old
    /// stream has ended, for a peer that allows no more than one.
    #[test]
    fn an_abandoned_h2_stream_ends_before_the_next_begins() {
        let (mut w, first) = wired(h2);
        // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
            .unwrap();
        drop(w.sent(first, Body::empty()));
        assert!(w.entry.idle());
        let second = w.entry.reserve().unwrap();
        assert!(w.entry.reserve().is_none());
        let call = w.queue(second, Deadline::NEVER, Body::empty());
        let quiet = w.work.session.wire.output().len();
        // The pump is past its tick when all of this happens.
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        assert_eq!(call.place.stage(), Stage::Waiting);
        s.tick(w.now).unwrap();
        assert!(s.active.is_empty());
        assert!(s.take(w.now));
        assert_eq!(call.place.stage(), Stage::Admitted);
        let x = s.active.values().next().unwrap();
        let out = &s.wire.output()[quiet..];
        assert_eq!(&out[..13], b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\x08");
        assert_eq!((out[13 + 3], &out[13 + 5..13 + 9]), (1, &[0, 0, 0, 3][..]));
        assert_eq!(x.span.ahead, quiet + 13);
        assert!(w.entry.reserve().is_none(), "one place, given out once");
    }

    /// The reader of the exchange that is given up panics as it drops. The
    /// request that has its place goes out all the same.
    #[test]
    fn a_panic_ending_an_abandoned_exchange_loses_no_queued_request() {
        let (mut w, first) = wired(h2);
        drop(w.sent(first, body_bomb()));
        let second = w.entry.reserve().unwrap();
        let call = w.queue(second, Deadline::NEVER, Body::empty());
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.tick(w.now).unwrap();
        assert!(s.active.is_empty());
        assert!(s.take(w.now));
        assert_eq!(call.place.stage(), Stage::Admitted);
    }

    /// The connection still has an exchange, and a peer that does not read.
    #[test]
    fn a_request_that_cannot_go_out_is_refused_behind_a_full_queue() {
        let (mut w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let _busy = w.queue(
            first,
            Deadline::NEVER,
            Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
        );
        let second = w.entry.reserve().unwrap();
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        assert!(s.wire.output().len() >= OUTPUT_HIGH_WATER);
        let mut call = w.queue(second, Deadline::NEVER, Body::empty());
        let s = &mut w.work.session;
        assert!(!s.take(w.now), "there is no room for it yet");
        s.cap.drain(Retirement::GoAway);
        assert!(s.take(w.now));
        assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
        assert_eq!(s.active.len(), 1);
    }

    /// The peer reads nothing, or a byte now and then, and sends enough to put
    /// off the pings. The request that waits has no total to end it.
    #[test]
    fn a_request_does_not_wait_forever_behind_a_full_queue() {
        for (drips, kind) in [
            (false, ErrorKind::IdleTimeout),
            (true, ErrorKind::HeadTimeout),
        ] {
            let (mut w, first) = wired(h2);
            w.entry.capacity().set_max(2);
            let second = w.entry.reserve().unwrap();
            let _busy = w.queue(
                first,
                Deadline::NEVER,
                Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
            );
            let start = w.now;
            let s = &mut w.work.session;
            s.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0], start).unwrap();
            assert!(s.take(start));
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
                start
            });
            let mut call = w.queue(second, Deadline::NEVER, Body::empty());
            let s = &mut w.work.session;
            assert!(!s.take(start), "there is no room for it yet");
            let step = s.cfg.idle_timeout / 2;
            let limit = if drips {
                s.cfg.head_timeout
            } else {
                s.cfg.idle_timeout
            };
            let mut now = start;
            while now < start + limit {
                assert!(!s.judge(now, now).unwrap().acted);
                assert!(!s.take(now));
                now += step;
                s.received(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0], now)
                    .unwrap();
                if drips {
                    s.written(1, now);
                }
            }
            assert!(s.wire.output().len() >= OUTPUT_HIGH_WATER);
            assert!(s.judge(now, now).unwrap().acted);
            assert!(s.take(now));
            let error = call.answer().err().expect("an error");
            assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
            let cause = std::error::Error::source(&error).unwrap();
            assert_eq!(cause.downcast_ref::<Error>().unwrap().kind(), kind);
            assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
            assert!(w.entry.reserve().is_none(), "nobody else is put there");
        }
    }

    /// A response comes in while the peer reads nothing. It is not cut off, and
    /// once there is room again no old time is held against the connection.
    #[test]
    fn a_full_queue_leaves_what_is_under_way_alone() {
        let (mut w, first) = wired(h2);
        let mut call = w.queue(
            first,
            Deadline::NEVER,
            Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
        );
        let start = w.now;
        let s = &mut w.work.session;
        assert!(s.take(start));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            start
        });
        s.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0], start).unwrap();
        s.received(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88], start)
            .unwrap();
        let _response = call.answer().unwrap();
        assert!(!s.take(start));
        let late = start + s.cfg.idle_timeout;
        s.received(&[0, 0, 1, 0, 0, 0, 0, 0, 1, b'a'], late)
            .unwrap();
        assert!(s.judge(late, late).unwrap().acted);
        assert!(s.cap.drained());
        assert_eq!(s.active.len(), 1);

        let (mut w, first) = wired(h2);
        let _call = w.queue(
            first,
            Deadline::NEVER,
            Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
        );
        let start = w.now;
        let s = &mut w.work.session;
        assert!(s.take(start));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            start
        });
        assert!(!s.take(start));
        let late = start + s.cfg.idle_timeout;
        s.written(s.wire.output().len(), late);
        s.judge(late, late).unwrap();
        assert!(!s.cap.drained());
    }

    /// Whoever hears that the response was bad can send again at once, and is not to
    /// get this connection.
    #[test]
    fn a_connection_with_too_many_bad_responses_is_retired_before_the_caller_hears() {
        let (mut w, first) = wired(h2);
        w.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        let mut next = Some(first);
        for n in 0..=200u16 {
            let place = next.take().expect("the connection takes one more");
            let mut call = w.sent(place, Body::empty());
            let [high, low] = (2 * n + 1).to_be_bytes();
            // A `:status` of two digits.
            let bad = [0, 0, 4, 1, 5, 0, 0, high, low, 8, 2, b'2', b'0'];
            let retired = w.released_first(&mut call, |w| w.received(&bad).unwrap());
            assert_eq!(retired, n == 200, "{n}");
            assert_eq!(call.refusal(), ErrorKind::Protocol);
            drop(call);
            next = w.entry.reserve();
        }
        assert!(next.is_none() && w.entry.leaving());
    }

    #[test]
    fn a_connection_that_can_open_no_more_streams_is_retired() {
        // The request that finds out is not told before the pool can know.
        let (mut w, first) = wired(h2);
        w.work.session.wire.use_up();
        let mut call = w.queue(first, Deadline::NEVER, Body::empty());
        assert!(w.released_first(&mut call, |w| assert!(w.work.session.take(w.now))));
        assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
        assert!(w.entry.leaving());
        let reason = w
            .entry
            .capacity()
            .close(Retirement::PoolClosed, None)
            .map(|c| c.reason);
        assert_eq!(reason, Some(Retirement::StreamsExhausted));

        // The last request that can go out does, and is the last.
        let (mut w, first) = wired(|_, _| Last(false));
        let call = w.sent(first, Body::empty());
        assert_eq!(call.place.stage(), Stage::Admitted);
        assert!(w.entry.reserve().is_none() && w.entry.busy());
        drop(call);
        assert!(w.entry.leaving());
    }

    /// Takes one request and can never take another.
    struct Last(bool);
    impl Engine for Last {
        type Key = ();
        type Upload = ();
        const PROTOCOL: Protocol = Protocol::Http2;
        const RESET: Option<Retirement> = None;
        fn limit(&self) -> usize {
            2
        }
        fn begin(&mut self, _: &Request, _: &crate::OriginHost) -> Result<((), Option<()>)> {
            self.0 = true;
            Ok(((), None))
        }
        fn can_begin(&self) -> bool {
            !self.0
        }
        fn send(&mut self, (): (), _: &[u8], _: bool) -> Result<usize> {
            Ok(0)
        }
        fn reset(&mut self, (): ()) {}
        fn feed(&mut self, bytes: &[u8], _: bool, _: Instant) -> Result<usize> {
            Ok(bytes.len())
        }
        fn poll<'a>(
            &'a mut self,
            _: bool,
            _: Instant,
            _: &mut dyn FnMut(()),
        ) -> Result<Step<'a, ()>> {
            Ok(Step::NeedInput)
        }
        fn output(&self) -> &[u8] {
            &[]
        }
        fn consume(&mut self, _: usize, _: Instant) {}
    }

    #[test]
    fn idle_expiry_never_retires_a_reserved_connection() {
        let cfg = Arc::new(Settings::new(Config::default()).unwrap());
        let timeout = cfg.idle_pool.unwrap().timeout.get();
        let start = Instant::now();
        let step = Duration::from_secs(1);
        let wire = http1::H1Engine::new(&cfg, None);
        let (entry, first, _line) = Entry::open(1, wire.limit(), None, None);
        let mut s = Session::new(wire, cfg, entry.capacity());
        // Nothing to expire while the first caller holds the connection. Its
        // reservation is dropped unused, and only then does the time run.
        let until = |at: Instant| Some(Deadline::at(at));
        let never = Some(Deadline::NEVER);
        assert_eq!(s.tick(start + timeout * 2).unwrap(), never);
        // The pump now sleeps without a timer. Only the last lease's drop can
        // wake it to start one.
        let woken = Arc::new(Woken::default());
        s.cap.wake.register(&Arc::clone(&woken).into());
        drop(first);
        assert!(woken.0.load(SeqCst));
        let idle = start + timeout * 2;
        assert_eq!(s.tick(idle).unwrap(), until(idle + timeout));

        // Reserved and dropped between two looks: a new idle period.
        drop(entry.reserve_at(idle + step, Claim::Any).unwrap());
        let idle = idle + step;
        assert_eq!(s.tick(idle).unwrap(), until(idle + timeout));
        assert_eq!(s.tick(idle + step).unwrap(), until(idle + timeout));

        // The time is up just as a caller has the connection, and still when
        // its request is queued. The request is served.
        let late = idle + timeout;
        let just = late - Duration::from_nanos(1);
        let reservation = entry.reserve_at(just, Claim::Any).unwrap();
        assert_eq!(s.tick(late).unwrap(), never);
        let mut send = std::pin::pin!(reservation.start(
            Request::get("http://example.test/").unwrap(),
            OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
            Deadline::at(late + timeout),
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(s.tick(late).unwrap(), never);
        assert!(s.take(late));
        assert_eq!(s.active.len(), 1);

        // The response is complete and unread. Its body still counts against
        // the capacity, but the wire is idle and expires without its reader.
        s.wire.consume(s.wire.output().len(), late);
        s.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", late)
            .unwrap();
        assert!(s.active.is_empty());
        let Poll::Ready(Ok((_, body))) = send.as_mut().poll(&mut cx) else {
            panic!("no response head")
        };
        assert!(!entry.idle());
        assert!(entry.reserve().is_none());
        assert_eq!(s.tick(late).unwrap(), until(late + timeout));
        assert_eq!(s.tick(late + timeout).unwrap(), None);
        drop(body);
        assert!(entry.reserve().is_none());
    }

    /// A socket and a clock moved by hand, for a whole pump on this thread.
    #[derive(Clone)]
    struct Script(Arc<std::sync::Mutex<Scripted>>);
    struct Scripted {
        now: Instant,
        /// Each is one read, or more if it is larger than that.
        input: std::collections::VecDeque<Vec<u8>>,
        output: Vec<u8>,
        /// How long the next read holds the pump up, in seconds.
        stall: u64,
        /// The same for the next write.
        stall_write: u64,
        writes: bool,
        /// How many bytes the writes take in all.
        room: usize,
        flushes: bool,
        /// How often it was asked to close, and how many of those are too early.
        closes: usize,
        early: usize,
        /// What happens while it is asked the first time.
        at_close: Option<Box<dyn FnOnce() + Send>>,
        /// Becomes input with the next flush.
        behind_flush: Option<Vec<u8>>,
        /// The next write or flush fails for good, and these are input by then.
        breaks: Option<Vec<Vec<u8>>>,
        /// What it fails with, if not with a broken pipe.
        breaks_with: Option<TlsError>,
        broke: bool,
        /// What a read gives behind the input, and after the failure above if there
        /// is to be one.
        ends: Option<TlsError>,
        /// How many of the next reads, writes, flushes and closes are interrupted, and how
        /// many were.
        interrupts: [usize; 4],
        interrupted: [usize; 4],
        /// Those errors panic when they are dropped.
        bombs: bool,
        /// How many of the next reads are put off, once none is interrupted any more.
        puts_off: usize,
        /// After this many reads one is put off, and from then on flushes wait.
        put_off_after: Option<usize>,
        /// The end of the last sleep that was asked for.
        sleeps: Option<Instant>,
    }
    impl Scripted {
        fn interrupt(&mut self, way: usize) -> io::Result<()> {
            if self.interrupts[way] == 0 {
                return Ok(());
            }
            self.interrupts[way] -= 1;
            self.interrupted[way] += 1;
            assert!(self.interrupted[way] < 100_000, "one poll never ends");
            Err(if self.bombs {
                io::Error::new(io::ErrorKind::Interrupted, Bomb::new())
            } else {
                io::ErrorKind::Interrupted.into()
            })
        }
        fn broken(&mut self) -> io::Result<()> {
            assert!(!self.broke, "written to after a failure");
            let Some(parts) = self.breaks.take() else {
                return Ok(());
            };
            self.input.extend(parts);
            self.broke = true;
            Err(match self.breaks_with.take() {
                Some(error) => io::Error::new(io::ErrorKind::InvalidData, error),
                None => io::ErrorKind::BrokenPipe.into(),
            })
        }
    }
    impl Clock for Script {
        fn now(&self) -> Instant {
            self.0.lock().unwrap().now
        }
        /// Wakes nobody: the test runs the pump when the time has moved.
        fn sleep_until(&self, at: Instant) -> Sleep {
            let script = self.clone();
            script.0.lock().unwrap().sleeps = Some(at);
            Box::pin(std::future::poll_fn(move |_| {
                if script.now() < at {
                    return Poll::Pending;
                }
                Poll::Ready(())
            }))
        }
    }
    impl AsyncRead for Script {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.0.lock().unwrap();
            let stall = Duration::from_secs(std::mem::take(&mut s.stall));
            s.now += stall;
            s.interrupt(0)?;
            if let Some(left) = s.put_off_after.take() {
                match left.checked_sub(1) {
                    None => (s.puts_off, s.flushes) = (s.puts_off + 1, false),
                    left => s.put_off_after = left,
                }
            }
            if s.puts_off > 0 {
                s.puts_off -= 1;
                return straumr_time::come_again(cx);
            }
            let Some(mut part) = s.input.pop_front() else {
                let broken = s.breaks.is_none();
                return match s.ends.take_if(|_| broken) {
                    Some(error) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                    }
                    None => Poll::Pending,
                };
            };
            let n = part.len().min(out.len());
            out[..n].copy_from_slice(&part[..n]);
            part.drain(..n);
            if !part.is_empty() {
                s.input.push_front(part);
            }
            Poll::Ready(Ok(n))
        }
    }
    impl AsyncWrite for Script {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.0.lock().unwrap();
            let stall = Duration::from_secs(std::mem::take(&mut s.stall_write));
            s.now += stall;
            if !s.writes || s.room == 0 {
                return Poll::Pending;
            }
            s.interrupt(1)?;
            s.broken()?;
            let n = bytes.len().min(s.room);
            s.room -= n;
            s.output.extend_from_slice(&bytes[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut s = self.0.lock().unwrap();
            if !s.flushes {
                return Poll::Pending;
            }
            s.interrupt(2)?;
            s.broken()?;
            let behind = s.behind_flush.take();
            s.input.extend(behind);
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut s = self.0.lock().unwrap();
            assert!(!s.broke, "closed after a failure");
            s.interrupt(3)?;
            s.closes += 1;
            if let Some(act) = s.at_close.take() {
                drop(s);
                act();
                s = self.0.lock().unwrap();
            }
            if s.closes <= s.early {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
    }
    struct Pumped {
        entry: Entry,
        pump: Pin<Box<dyn Future<Output = ()> + Send>>,
        script: Script,
        slots: Arc<Slots>,
        done: bool,
        /// Whether anything has woken the pump since its last turn began.
        woken: Arc<Woken>,
    }
    impl Pumped {
        /// One poll. Returns whether the pump asked for another by itself.
        fn turn(&mut self) -> bool {
            if self.done {
                return false;
            }
            self.woken = Arc::default();
            let waker = Arc::clone(&self.woken).into();
            let pump = self.pump.as_mut();
            self.done = pump.poll(&mut Context::from_waker(&waker)).is_ready();
            !self.done && self.woken.0.load(SeqCst)
        }
        fn run(&mut self) {
            while self.turn() {}
        }
        fn push(&self, part: &[u8]) {
            self.script.0.lock().unwrap().input.push_back(part.to_vec());
        }
        fn pass(&self, seconds: u64) {
            self.script.0.lock().unwrap().now += Duration::from_secs(seconds);
        }
        fn output(&self) -> Vec<u8> {
            self.script.0.lock().unwrap().output.clone()
        }
        fn closes(&self) -> usize {
            self.script.0.lock().unwrap().closes
        }
        fn interrupt(&self, interrupts: [usize; 4]) {
            self.script.0.lock().unwrap().interrupts = interrupts;
        }
        fn put_off(&self, reads: usize) {
            self.script.0.lock().unwrap().puts_off = reads;
        }
        /// How many calls were interrupted since the last time.
        fn interrupted(&self) -> [usize; 4] {
            std::mem::take(&mut self.script.0.lock().unwrap().interrupted)
        }
    }
    /// A pump that has not run yet, with one request in its queue. The times
    /// are those of the default configuration, in seconds.
    fn pumped<E: Engine>(
        engine: impl FnOnce(&Settings, Instant) -> E,
        total: Duration,
        body: Body,
    ) -> (Pumped, Call) {
        let (w, first) = wired(engine);
        let call = w.queue(first, Deadline::after(w.now, total), body);
        (pump_of(w), call)
    }
    fn pump_of<E: Engine>(w: Wired<E>) -> Pumped {
        let Wired {
            entry,
            mut work,
            slots,
            now,
        } = w;
        let script = Script(Arc::new(std::sync::Mutex::new(Scripted {
            now,
            input: std::collections::VecDeque::new(),
            output: Vec::new(),
            stall: 0,
            stall_write: 0,
            writes: true,
            room: usize::MAX,
            flushes: true,
            closes: 0,
            early: 0,
            at_close: None,
            behind_flush: None,
            breaks: None,
            breaks_with: None,
            broke: false,
            ends: None,
            interrupts: [0; 4],
            interrupted: [0; 4],
            bombs: false,
            puts_off: 0,
            put_off_after: None,
            sleeps: None,
        })));
        work.io = Contained::new(Box::new(script.clone()));
        work.session.tls_peer = Some(TlsPeer::Origin);
        let pump = Box::pin(pump(work, Arc::new(script.clone())));
        Pumped {
            entry,
            pump,
            script,
            slots,
            done: false,
            woken: Arc::default(),
        }
    }
    const HEAD: u64 = 120;
    const IDLE: u64 = 30;
    const PING: u64 = 10;
    const SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
    const H2_HEAD: [u8; 10] = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
    fn take(reader: &mut Reader, n: usize) -> Result<Vec<u8>> {
        use futures_lite::AsyncReadExt;
        let mut out = vec![0; n];
        futures_lite::future::block_on(reader.read_exact(&mut out))
            .map_err(Error::from_body)
            .map(|()| out)
    }

    /// The pump was held up for as long as the peer may take, by a blocked
    /// runtime for example. What the peer did in time counts.
    #[test]
    fn what_lies_ready_comes_before_the_verdict_on_the_peer() {
        for ready in [true, false] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.run();
            p.pass(HEAD);
            if ready {
                p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na");
            }
            p.run();
            if !ready {
                assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
                continue;
            }
            let (_, mut reader) = call.answer().unwrap();
            assert_eq!(take(&mut reader, 1).unwrap(), b"a");
            p.run();
            p.pass(IDLE);
            p.push(b"b");
            p.run();
            assert_eq!(take(&mut reader, 1).unwrap(), b"b");
            p.run();
            p.pass(IDLE);
            p.run();
            let error = take(&mut reader, 1).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::IdleTimeout);
        }
    }

    /// The time does not run while the caller has bytes to read. It takes the
    /// last of them while the pump is between its tick and its verdict.
    #[test]
    fn a_read_during_a_step_starts_the_idle_time_again() {
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
            .unwrap();
        let (_, mut reader) = call.answer().unwrap();
        let idle = Duration::from_secs(IDLE);
        let late = w.now + idle * 2;
        let s = &mut w.work.session;
        s.tick(late).unwrap();
        assert!(!s.judge(late, late).unwrap().acted, "not read yet");
        assert_eq!(take(&mut reader, 1).unwrap(), b"a");
        assert!(!s.judge(late, late).unwrap().acted, "read just now");
        s.tick(late).unwrap();
        let verdict = s.judge(late, late).unwrap();
        assert_eq!(verdict.next, Deadline::after(late, idle));
        assert!(!verdict.acted);
        let late = late + idle;
        assert!(s.judge(late, late).unwrap().acted);
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }

    /// The total is no verdict on the peer.
    #[test]
    fn a_total_that_has_passed_is_the_reason_whatever_lies_ready() {
        for ready in [true, false] {
            let total = Duration::from_secs(HEAD * 2);
            let (mut p, mut call) = pumped(h1, total, Body::empty());
            p.run();
            p.pass(HEAD * 2);
            if ready {
                p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
            }
            p.run();
            assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        }
    }

    /// The largest DATA frame every peer may send does not fit in one read.
    #[test]
    fn a_frame_that_takes_two_reads_is_ready_too() {
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.push(&H2_HEAD);
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        let mut frame = vec![0, 0x40, 0, 0, 0, 0, 0, 0, 1];
        frame.resize(9 + 16_384, b'x');
        assert!(frame.len() > READ_BLOCK);
        p.pass(IDLE);
        p.push(&frame);
        p.run();
        assert_eq!(take(&mut reader, 16_384).unwrap(), frame[9..]);
        p.run();
        p.pass(IDLE);
        p.run();
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }

    #[test]
    fn a_window_that_lies_ready_lets_the_upload_go_on() {
        for ready in [true, false] {
            let body = Body::bytes(b"abcdefg");
            let (mut p, mut call) = pumped(h2, Duration::MAX, body);
            // SETTINGS_INITIAL_WINDOW_SIZE = 3.
            p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
            p.run();
            assert!(p.output().ends_with(b"abc"));
            p.pass(IDLE);
            if ready {
                p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
            }
            p.run();
            assert_eq!(p.output().windows(4).any(|w| w == b"defg"), ready);
            if ready {
                assert!(!call.pipe.finished());
            } else {
                assert_eq!(call.refusal(), ErrorKind::IdleTimeout);
            }
        }
    }

    /// The request may not become complete, and be acted on, after its caller
    /// is told that it took too long.
    #[test]
    fn a_request_without_an_answer_in_time_sends_no_more_of_its_body() {
        let body = Body::bytes(b"abcdefg");
        let (mut p, mut call) = pumped(h2, Duration::MAX, body);
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        p.pass(HEAD);
        p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
        p.run();
        assert!(!p.output().windows(4).any(|w| w == b"defg"));
        assert!(call.answer().is_err());
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    #[test]
    fn an_answer_to_a_ping_that_lies_ready_counts() {
        for ready in [true, false] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            p.pass(IDLE);
            p.run();
            let output = p.output();
            let mut ping = output[output.len() - 17..].to_vec();
            assert_eq!(ping[..5], [0, 0, 8, 6, 0]);
            ping[4] = 1;
            p.pass(PING);
            if ready {
                p.push(&ping[..5]);
                p.push(&ping[5..]);
            }
            p.run();
            if ready {
                assert!(!call.pipe.finished());
            } else {
                assert_eq!(call.refusal(), ErrorKind::PingTimeout);
            }
        }
    }

    /// The pump is held up in the very read that frees the window.
    #[test]
    fn an_upload_does_not_go_on_past_the_total() {
        let body = Body::bytes(b"abcdefg");
        let (mut p, mut call) = pumped(h2, Duration::from_secs(5), body);
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        assert!(p.output().ends_with(b"abc"));
        p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
        p.script.0.lock().unwrap().stall = 6;
        p.run();
        assert!(!p.output().windows(4).any(|w| w == b"defg"));
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    /// The total runs out while the caller's own reader is asked.
    #[test]
    fn what_a_reader_gives_after_the_total_is_not_sent() {
        struct Slow(Arc<std::sync::OnceLock<Script>>, bool);
        impl AsyncRead for Slow {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if std::mem::replace(&mut self.1, true) {
                    return Poll::Ready(Ok(0));
                }
                self.0.get().unwrap().0.lock().unwrap().now += Duration::from_secs(6);
                out[0] = b'~';
                Poll::Ready(Ok(1))
            }
        }
        let script = Arc::default();
        let body = Body::stream(Slow(Arc::clone(&script), false), Some(1));
        let (mut p, mut call) = pumped(h1, Duration::from_secs(5), body);
        assert!(script.set(p.script.clone()).is_ok());
        p.run();
        assert_eq!(p.output(), b"", "nor is the head before it");
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
    }

    /// The time for the answer runs from when the ping is made, and again from
    /// when it is written, also if the step that does it was held up.
    #[test]
    fn a_new_ping_has_all_of_its_time() {
        for written in [false, true] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            p.pass(IDLE);
            {
                let mut script = p.script.0.lock().unwrap();
                script.writes = written;
                if written {
                    script.stall_write = PING + 1;
                } else {
                    script.stall = PING + 1;
                }
            }
            p.run();
            p.pass(PING - 1);
            p.run();
            assert!(!call.pipe.finished());
            p.pass(1);
            p.run();
            assert_eq!(call.refusal(), ErrorKind::PingTimeout);
        }
    }

    /// Nobody knows yet whether the peer is still there. The request waits for
    /// that, and stays unsent if it is not. The time can also run out during
    /// the step that finds the request.
    #[test]
    fn no_request_goes_out_behind_an_overdue_ping() {
        for (ready, stall) in [(true, 0), (false, 0), (true, 2), (false, 2)] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            // `:status: 204`, and the end of the stream.
            p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
            p.run();
            drop(call.answer().unwrap());
            p.pass(IDLE);
            p.run();
            let output = p.output();
            let mut ping = output[output.len() - 17..].to_vec();
            assert_eq!(ping[..5], [0, 0, 8, 6, 0]);
            ping[4] = 1;
            p.pass(PING - stall / 2);
            p.script.0.lock().unwrap().stall = stall;
            let second = p.entry.reserve().unwrap();
            let mut call = queued(second, Deadline::NEVER, Body::empty());
            if ready {
                p.push(&ping);
            }
            p.run();
            let requests = frames(&p.output()).into_iter().filter(|f| f.0 == 1);
            assert_eq!(requests.count(), 1 + usize::from(ready));
            if ready {
                assert_eq!(call.place.stage(), Stage::Admitted);
            } else {
                assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
                assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
            }
        }
    }

    /// The flush was still owed when the pump was held up.
    #[test]
    fn what_a_flush_makes_ready_comes_before_the_verdict() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().flushes = false;
        p.run();
        p.pass(HEAD);
        {
            let mut script = p.script.0.lock().unwrap();
            script.flushes = true;
            script.behind_flush = Some(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
        }
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
    }

    /// Others on the connection cannot keep a stream that stands still.
    #[test]
    fn the_verdict_comes_even_if_there_is_always_more_to_read() {
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.push(&H2_HEAD);
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        p.pass(IDLE);
        for _ in 0..=PUMP_STEPS_PER_POLL {
            p.push(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        }
        p.turn();
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }

    /// The last read was ready, so the socket will not wake the pump.
    #[test]
    fn a_pump_that_stops_with_work_left_comes_back_by_itself() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        let n = PUMP_STEPS_PER_POLL + 1;
        p.push(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes());
        for _ in 0..n {
            p.push(b"x");
        }
        assert!(p.turn());
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        assert_eq!(take(&mut reader, n).unwrap(), vec![b'x'; n]);
    }

    /// An interrupted read has not found the wire clear, so what lies behind it is not taken
    /// for the answer to a request that goes out now.
    #[test]
    fn no_request_goes_out_on_the_word_of_an_interrupted_read() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.run();
        drop(call.answer().unwrap());
        let sent = p.output();
        let second = p.entry.reserve().unwrap();
        let mut call = queued(second, Deadline::NEVER, Body::empty());
        p.interrupt([usize::MAX, 0, 0, 0]);
        for _ in 0..3 {
            assert!(p.turn());
            assert_eq!(p.interrupted()[0], PUMP_STEPS_PER_POLL);
        }
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        p.interrupt([3, 0, 0, 0]);
        p.run();
        assert_eq!(p.output(), sent);
        assert!(call.answer().is_err());
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
    }

    /// The same if the transport says `Pending` for it, as TLS and our sockets do. That can go
    /// on for ever, and one read that finds nothing is enough afterwards.
    #[test]
    fn no_request_goes_out_on_the_word_of_a_read_that_was_put_off() {
        for surplus in [true, false] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.run();
            p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
            p.run();
            drop(call.answer().unwrap());
            let sent = p.output();
            let second = p.entry.reserve().unwrap();
            let mut call = queued(second, Deadline::NEVER, Body::empty());
            p.put_off(usize::MAX);
            for _ in 0..PUMP_STEPS_PER_POLL * 3 {
                assert!(p.turn());
                assert_eq!(p.output(), sent);
            }
            if surplus {
                p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
            p.put_off(3);
            p.run();
            if surplus {
                assert_eq!(p.output(), sent);
                assert!(call.answer().is_err());
                assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
            } else {
                assert!(p.output().len() > sent.len());
            }
        }
    }

    /// A read that is put off is no silence. But the limits hold whatever else moves, or fails
    /// to, between two of them.
    #[test]
    fn reads_that_are_put_off_come_before_the_verdict_and_do_not_put_it_off() {
        let overdue = || {
            let (mut p, call) = pumped(h1, Duration::MAX, Body::empty());
            p.run();
            p.pass(HEAD);
            (p, call)
        };
        let (mut p, mut call) = overdue();
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.put_off(3);
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);

        let (mut p, mut call) = overdue();
        p.put_off(usize::MAX);
        for _ in 1..PUMP_STEPS_PER_POLL {
            assert!(p.turn());
            assert!(!call.pipe.finished());
        }
        p.turn();
        assert_eq!(call.refusal(), ErrorKind::HeadTimeout);

        // Each time one read finds nothing while the flush is interrupted, and the next is
        // put off while the flush waits.
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.interrupt([0, 0, usize::MAX, 0]);
        p.turn();
        p.interrupted();
        p.pass(HEAD);
        for left in (0..PUMP_STEPS_PER_POLL / 2).rev() {
            assert!(!call.pipe.finished());
            p.interrupt([0, 0, 1, 0]);
            {
                let mut script = p.script.0.lock().unwrap();
                (script.put_off_after, script.flushes) = (Some(1), true);
            }
            assert!(p.turn() || left == 0);
            assert_eq!(p.interrupted()[2], 1);
        }
        assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
    }

    /// The answer that explains a failed write can lie behind them, and the search ends.
    #[test]
    fn reads_that_are_put_off_after_a_failed_write_have_an_end() {
        for found in [true, false] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.script.0.lock().unwrap().breaks = Some(Vec::new());
            assert!(p.turn());
            p.put_off(if found { 5 } else { usize::MAX });
            p.push(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
            p.run();
            if found {
                assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
            } else {
                assert!(p.done);
                assert_eq!(call.refusal(), ErrorKind::Transport);
            }
        }
    }

    /// The peer has not been silent as far as anybody knows, but interruptions without end
    /// do not keep it from being judged.
    #[test]
    fn interrupted_reads_come_before_the_verdict_and_do_not_put_it_off() {
        for endless in [false, true] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.run();
            p.pass(HEAD);
            p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
            p.interrupt([if endless { usize::MAX } else { 3 }, 0, 0, 0]);
            p.turn();
            if endless {
                assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
            } else {
                assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
            }
        }
    }

    /// Nothing has failed, and nothing has gone out.
    #[test]
    fn interrupted_writes_and_flushes_are_made_again() {
        for given_up in [true, false] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.interrupt([0, usize::MAX, 0, 0]);
            for _ in 0..3 {
                assert!(p.turn());
                assert!((1..=PUMP_STEPS_PER_POLL).contains(&p.interrupted()[1]));
            }
            if given_up {
                p.pump = Box::pin(std::future::pending());
                assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
                continue;
            }
            p.interrupt([0, 3, 3, 5]);
            p.run();
            assert_eq!(p.interrupted()[1..3], [3, 3]);
            assert!(p.output().ends_with(b"\r\n\r\n"));
            p.push(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            p.run();
            assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
            assert_eq!((p.done, p.closes(), p.interrupted()[3]), (true, 1, 5));
        }
    }

    /// Attempts that took nothing are no sign of the peer, and give it no more time.
    /// What a connector says of an interruption is its own type, and goes unread.
    #[test]
    fn the_error_of_an_interruption_can_panic_as_it_is_dropped() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().bombs = true;
        p.interrupt([1; 4]);
        p.run();
        p.push(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\na");
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 200);
        assert!(p.done);
        assert_eq!(p.interrupted(), [1; 4]);
    }

    #[test]
    fn a_ping_that_is_interrupted_does_not_put_off_its_limit() {
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.interrupt([0, usize::MAX, 0, 0]);
        p.pass(IDLE);
        p.turn();
        assert!(p.interrupted()[1] > 0);
        p.pass(PING);
        p.turn();
        assert_eq!(call.refusal(), ErrorKind::PingTimeout);
    }

    /// The alert or the answer that explains a failed write can lie behind them. The search
    /// for it ends all the same, whatever limits there are.
    #[test]
    fn interrupted_reads_after_a_failed_write_are_no_silence_and_have_an_end() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        assert!(p.turn());
        p.interrupt([PUMP_STEPS_PER_POLL / 2, 0, 0, 0]);
        p.push(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);

        // HTTP/2 writes at once. The first read is before the write that fails, and the
        // others count over both polls.
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        let early = PUMP_STEPS_PER_POLL / 2;
        p.interrupt([early, 0, 0, 0]);
        assert!(p.turn());
        assert!(p.script.0.lock().unwrap().broke);
        assert_eq!(p.interrupted()[0], early);
        p.interrupt([usize::MAX, 0, 0, 0]);
        p.run();
        assert!(p.done);
        assert_eq!(p.interrupted()[0], PUMP_STEPS_PER_POLL - (early - 1));
        assert_eq!(call.refusal(), ErrorKind::Transport);
    }

    fn evidence(call: &Call) -> Evidence {
        Progress::evidence(Some(&call.pipe.progress), &[]).1
    }

    /// A server that refuses an upload may answer and close. The write that
    /// finds out comes after the read that found nothing yet.
    #[test]
    fn an_answer_that_came_before_the_connection_broke_is_read() {
        let refusal: &[&[u8]] = &[
            b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nn",
            b"o",
        ];
        let ending: &[&[u8]] = &[b"HTTP/1.1 413 Content Too Large\r\n\r\nno", b""];
        let torn: &[&[u8]] = &[refusal[0], b""];
        for (parts, whole) in [
            (refusal, true),
            (ending, true),
            (&refusal[..1], false),
            (torn, false),
        ] {
            let body = Body::bytes(vec![b'x'; UPLOAD_BLOCK * 4]);
            let (mut p, mut call) = pumped(h1, Duration::MAX, body);
            p.script.0.lock().unwrap().breaks =
                Some(parts.iter().map(|part| part.to_vec()).collect());
            p.run();
            let (head, mut reader) = call.answer().unwrap();
            assert_eq!(head.status.as_u16(), 413);
            if whole {
                assert_eq!(take(&mut reader, 2).unwrap(), b"no");
                assert_eq!(read(reader).1.unwrap(), 0);
            } else {
                assert_eq!(take(&mut reader, 1).unwrap(), b"n");
                let error = take(&mut reader, 1).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::Transport);
                let cause = std::error::Error::source(&error).unwrap();
                let cause = cause.downcast_ref::<io::Error>().unwrap();
                assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
            }
            assert!(p.output().is_empty(), "nothing is written after a failure");
            assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
            assert!(p.entry.reserve().is_none());
        }
    }

    #[test]
    fn a_failed_write_gives_the_reactor_a_turn_to_report_the_answer() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        assert!(p.turn());
        assert!(p.script.0.lock().unwrap().broke);
        p.push(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nn");
        // The rest of it gets a turn too.
        assert!(p.turn());
        p.push(b"o");
        p.run();
        let (head, mut reader) = call.answer().unwrap();
        assert_eq!(head.status.as_u16(), 413);
        assert_eq!(take(&mut reader, 2).unwrap(), b"no");
        assert_eq!(read(reader).1.unwrap(), 0);

        // An answer that does not go on ends after one turn without anything.
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        assert!(p.turn());
        p.push(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nn");
        assert!(p.turn());
        assert!(!p.turn());
        assert!(p.done);
        let (_, mut reader) = call.answer().unwrap();
        assert_eq!(take(&mut reader, 1).unwrap(), b"n");
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Transport);
    }

    #[test]
    fn small_http1_body_reads_refill_in_blocks() {
        for limit in [2000, READ_BLOCK * 3] {
            let small = |cfg: &Settings, now| {
                let mut cfg = Config::clone(cfg);
                cfg.limits.h1_read_ahead = limit;
                h1(&Settings::new(cfg).unwrap(), now)
            };
            let (mut p, mut call) = pumped(small, Duration::MAX, Body::empty());
            p.run();
            let n = 2 * limit;
            p.push(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes());
            p.push(&vec![b'x'; n]);
            p.run();
            let (_, mut reader) = call.answer().unwrap();
            let refill = (limit / 2).min(READ_BLOCK);
            for taken in 1..=refill {
                assert_eq!(take(&mut reader, 1).unwrap(), b"x");
                p.run();
                let expected = if taken == refill {
                    limit
                } else {
                    limit - taken
                };
                assert_eq!(call.pipe.buffered.load(SeqCst), expected);
            }
        }
    }

    #[test]
    fn http1_read_ahead_never_exceeds_the_room_in_the_pipe() {
        for body in [
            "Content-Length: 6\r\n\r\nabcdef",
            "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n4\r\ncdef\r\n0\r\n\r\n",
        ] {
            let small = |cfg: &Settings, now| {
                let mut cfg = Config::clone(cfg);
                cfg.limits.h1_read_ahead = 3;
                h1(&Settings::new(cfg).unwrap(), now)
            };
            let (mut p, mut call) = pumped(small, Duration::MAX, Body::empty());
            p.run();
            p.push(format!("HTTP/1.1 200 OK\r\n{body}").as_bytes());
            p.run();
            let (_, mut reader) = call.answer().unwrap();
            for byte in b"abc" {
                assert_eq!(call.pipe.buffered.load(SeqCst), 3);
                assert_eq!(take(&mut reader, 1).unwrap(), [*byte]);
                p.run();
            }
            assert_eq!(take(&mut reader, 3).unwrap(), b"def");
            p.run();
            assert_eq!(read(reader).1.unwrap(), 0);
            assert!(p.entry.idle());
        }
    }

    /// The caller sends again the moment it is told of the end, before the pump
    /// has looked at what else the peer sent. The read stopped at the end of the
    /// answer because there was no room for more.
    #[test]
    fn what_lies_behind_an_answer_is_never_that_to_the_next_request() {
        const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        struct Again(std::sync::Mutex<(Option<Reservation>, Option<Call>)>);
        impl std::task::Wake for Again {
            fn wake(self: Arc<Self>) {
                let mut next = self.0.lock().unwrap();
                if let Some(place) = next.0.take() {
                    next.1 = Some(queued(place, Deadline::NEVER, Body::empty()));
                }
            }
        }
        for excess in [false, true] {
            let exact = |cfg: &Settings, now| {
                let mut cfg = Config::clone(cfg);
                cfg.limits.h1_read_ahead = ANSWER.len();
                h1(&Settings::new(cfg).unwrap(), now)
            };
            let (mut p, mut call) = pumped(exact, Duration::MAX, Body::empty());
            p.run();
            let sent = p.output().len();
            p.entry.capacity().set_max(2);
            let place = p.entry.reserve().unwrap();
            let again = Arc::new(Again(std::sync::Mutex::new((Some(place), None))));
            let waker = Arc::clone(&again).into();
            let mut cx = Context::from_waker(&waker);
            assert!(call.sending.as_mut().poll(&mut cx).is_pending());
            p.push(&ANSWER.repeat(1 + usize::from(excess)));
            p.run();
            assert_eq!(call.answer().unwrap().0.status.as_u16(), 200);
            let mut next = again.0.lock().unwrap().1.take().expect("sent again");
            if excess {
                assert_eq!(next.refusal(), ErrorKind::ConnectionClosed);
                assert!(evidence(&next).unprocessed);
                assert_eq!(p.output().len(), sent);
            } else {
                assert_eq!(next.place.stage(), Stage::Admitted);
                assert_eq!(p.output().len(), sent * 2);
            }
        }
    }

    /// With more of an answer than there is room for, the rest waits for the
    /// caller, and each read of it wakes the pump.
    #[test]
    fn an_answer_on_a_broken_connection_waits_for_its_reader() {
        let n = crate::limits::H1_READ_AHEAD * 2;
        let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
        answer.resize(answer.len() + n, b'a');
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        {
            let mut script = p.script.0.lock().unwrap();
            // The request is out, and only the flush fails.
            script.flushes = false;
        }
        p.run();
        {
            let mut script = p.script.0.lock().unwrap();
            script.flushes = true;
            script.breaks = Some(vec![answer]);
        }
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        for _ in 0..n / 1024 {
            assert_eq!(take(&mut reader, 1024).unwrap(), [b'a'; 1024]);
            assert!(p.done || p.woken.0.load(SeqCst));
            p.run();
        }
        let (rest, end) = read(reader);
        assert_eq!((rest.len(), end.unwrap()), (n % 1024, n % 1024));
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
    }

    /// Every stream gets what arrived for it.
    #[test]
    fn each_stream_of_a_broken_connection_ends_for_itself() {
        let (mut p, mut first) = pumped(h2, Duration::MAX, Body::bytes(b"abcdefg"));
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        p.entry.capacity().set_max(3);
        let others = [(); 2].map(|()| p.entry.reserve().unwrap());
        let [mut second, mut late] =
            others.map(|place| queued(place, Deadline::NEVER, Body::empty()));
        // `:status: 200` for the first and no more, `:status: 204` for the
        // second, whose own HEADERS were in the write that failed.
        p.script.0.lock().unwrap().breaks = Some(vec![
            [&H2_HEAD[..], &[0, 0, 0, 0, 1, 0, 0, 0, 1]].concat(),
            vec![0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
        ]);
        p.run();
        let (_, reader) = first.answer().unwrap();
        let error = Error::from_body(read(reader).1.unwrap_err());
        assert_eq!(error.kind(), ErrorKind::UploadCutShort);
        let cause = std::error::Error::source(&error).unwrap();
        let cause = cause.downcast_ref::<Error>().unwrap();
        assert_eq!(cause.kind(), ErrorKind::Transport);
        assert_eq!(second.answer().unwrap().0.status.as_u16(), 204);
        assert_eq!(late.refusal(), ErrorKind::ConnectionClosed);
        assert!(evidence(&late).unprocessed);
        assert!(!evidence(&second).unprocessed);
        assert_eq!(evidence(&second).reused, Some(true));
        assert_eq!(evidence(&first).reused, Some(false));
    }

    /// The caller has the answer and goes on, to the target of a redirect for
    /// one. The request was sent all the same.
    #[test]
    fn a_request_is_sent_with_its_last_byte_also_when_its_exchange_is_over() {
        let (mut w, first) = wired(h2);
        w.received(&SETTINGS).unwrap();
        let mut call = w.queue(first, Deadline::NEVER, Body::bytes(b"abc"));
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        let n = s.wire.output().len();
        s.written(n - 1, w.now);
        // `:status: 303`, and the end of the stream.
        w.received(b"\0\0\x05\x01\x05\0\0\0\x01\x08\x03303")
            .unwrap();
        drop(call.answer().unwrap());
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
        w.work.session.written(1, w.now);
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
        assert!(w.work.session.departed.is_empty());
        let earlier = [Arc::clone(&call.pipe.progress)];
        let (stream, behind) = Progress::evidence(None, &earlier);
        assert_eq!((stream, behind.dispatch), (None, Dispatch::Sent));
        assert!(behind.redirected && !behind.unprocessed);
    }

    /// Gives up the request as its caller does who drops it.
    fn give_up(call: &mut Call) {
        call.sending = Box::pin(std::future::pending());
    }
    fn endless() -> Body {
        Body::stream(Gated(Arc::default(), b""), None)
    }

    /// Its HEADERS wait in the queue, and what is still to become of them is not known
    /// before the transport has taken them or the connection is over.
    #[test]
    fn a_request_given_up_before_it_began_learns_what_became_of_it() {
        /// The same is so of a request that waits behind it, which is still under way.
        fn wide(cfg: &Settings, now: Instant) -> http2::H2Engine {
            let mut cfg = Config::clone(cfg);
            cfg.limits.h2_streams = 2;
            h2(&Settings::new(cfg).unwrap(), now)
        }
        fn write(p: &Pumped) {
            p.script.0.lock().unwrap().writes = true;
        }
        fn fail_a_write(p: &Pumped) {
            write(p);
            p.script.0.lock().unwrap().breaks = Some(Vec::new());
        }
        fn drop_the_task(p: &mut Pumped) {
            p.pump = Box::pin(std::future::pending());
        }
        type End = fn(&mut Pumped, &mut Call);
        let ends: [(&str, Dispatch, End); 8] = [
            ("a failed read", Dispatch::NotSent, |p, _| {
                p.script.0.lock().unwrap().ends = Some(TlsError::BadRecordMac);
            }),
            ("the peer closes", Dispatch::NotSent, |p, _| p.push(b"")),
            // The core has cleared the output by the time that it says so.
            ("a fault of the peer", Dispatch::NotSent, |p, _| {
                p.push(&BAD);
                p.run();
                write(p);
            }),
            // Here `farewell` clears it.
            ("no answer to a ping", Dispatch::NotSent, |p, _| {
                for wait in [IDLE, PING] {
                    p.pass(wait);
                    p.run();
                }
                write(p);
            }),
            ("no failure at all", Dispatch::NotSent, |p, other| {
                give_up(other);
                p.entry.capacity().drain(Retirement::PoolClosed);
            }),
            ("the task is dropped", Dispatch::NotSent, |p, _| {
                drop_the_task(p);
            }),
            ("a failed write", Dispatch::MaybeSent, |p, _| {
                fail_a_write(p);
            }),
            // The pump still looks whether the peer has said something.
            ("both", Dispatch::MaybeSent, |p, _| {
                fail_a_write(p);
                assert!(p.turn());
                assert!(p.script.0.lock().unwrap().broke && !p.done);
                drop_the_task(p);
            }),
        ];
        for (how, dispatch, end) in ends {
            for (body, timeout) in [
                (Body::bytes(b"abc"), false),
                (endless(), false),
                (endless(), true),
            ] {
                let (mut p, mut call) = pumped(wide, Duration::from_secs(5), body);
                p.script.0.lock().unwrap().writes = false;
                p.push(&SETTINGS);
                p.run();
                assert_eq!(evidence(&call).reused, Some(false), "it has begun");
                if timeout {
                    p.pass(5);
                    p.run();
                    assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
                } else {
                    give_up(&mut call);
                }
                let place = p.entry.reserve().unwrap();
                let mut other = queued(place, Deadline::NEVER, Body::empty());
                p.run();
                assert_eq!(evidence(&other).reused, Some(true));
                for call in [&call, &other] {
                    assert_eq!(evidence(call).dispatch, Dispatch::MaybeSent, "{how}");
                    assert!(!evidence(call).unprocessed, "{how}");
                }

                end(&mut p, &mut other);
                p.run();
                for call in [&call, &other] {
                    assert_eq!(evidence(call).dispatch, dispatch, "{how}");
                    let unsent = dispatch == Dispatch::NotSent;
                    assert_eq!(evidence(call).unprocessed, unsent, "{how}");
                }
                let output = p.output();
                let told = matches!(how, "a fault of the peer" | "no answer to a ping");
                assert_eq!(output.is_empty(), !told, "{how}");
                if told {
                    let kinds = frames(&output).into_iter().map(|frame| frame.0);
                    let kinds: Vec<u8> = kinds.collect();
                    assert_eq!(kinds.last(), Some(&7), "{how}");
                    assert!(!kinds.contains(&1), "{how}");
                }
            }
        }
    }

    #[test]
    fn a_request_begins_with_the_first_byte_of_its_own() {
        for (body, whole) in [(Body::bytes(b"abc"), true), (endless(), false)] {
            let (mut w, call, ahead) = departed(body);
            let s = &mut w.work.session;
            s.written(ahead, w.now);
            assert_eq!(s.departed.len(), 1);
            s.written(1, w.now);
            // There is nothing more to learn of a request that is not whole.
            assert_eq!(s.departed.len(), usize::from(whole));
            s.written(s.wire.output().len(), w.now);
            assert!(s.departed.is_empty());
            let sent = if whole {
                Dispatch::Sent
            } else {
                Dispatch::MaybeSent
            };
            assert_eq!(evidence(&call).dispatch, sent);
            drop(w);
            assert_eq!(evidence(&call).dispatch, sent);
        }
        for (more, dispatch) in [(0, Dispatch::NotSent), (1, Dispatch::MaybeSent)] {
            let (mut w, call, ahead) = departed(endless());
            w.work.session.written(ahead + more, w.now);
            assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
            drop(w);
            assert_eq!(evidence(&call).dispatch, dispatch);
        }
        // A transport that takes nothing has none of it.
        let (mut w, call, _) = departed(endless());
        let mut io: Box<dyn Duplex> = Box::new(futures_lite::io::Cursor::new(&mut [][..]));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let now = w.now;
        let wrote = w.work.session.write(&mut cx, &mut io, &|| now);
        assert!(matches!(wrote, Poll::Ready(Offer::Failed)));
        drop(w);
        assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
    }
    /// A request that was given up with all of it in the queue, and how many bytes are
    /// before it.
    fn departed(body: Body) -> (Wired<http2::H2Engine>, Call, usize) {
        let (mut w, first) = wired(h2);
        let mut call = w.queue(first, Deadline::NEVER, body);
        let (s, now) = (&mut w.work.session, w.now);
        let ahead = s.wire.output().len();
        assert!(s.take(now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| now);
        give_up(&mut call);
        s.tick(now).unwrap();
        assert!(s.active.is_empty() && s.departed.len() == 1);
        (w, call, ahead)
    }

    /// Giving it up empties the queue of an HTTP/1 connection. That says nothing of
    /// what the write took that failed.
    #[test]
    fn a_failed_write_is_remembered_when_the_request_is_given_up() {
        for failed in [false, true] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::bytes(b"abc"));
            {
                let mut script = p.script.0.lock().unwrap();
                script.writes = failed;
                script.breaks = failed.then(Vec::new);
            }
            assert_eq!(p.turn(), failed);
            assert_eq!(p.script.0.lock().unwrap().broke, failed);
            assert_eq!(call.place.stage(), Stage::Admitted);
            give_up(&mut call);
            p.run();
            assert!(p.done);
            let dispatch = if failed {
                Dispatch::MaybeSent
            } else {
                Dispatch::NotSent
            };
            assert_eq!(evidence(&call).dispatch, dispatch);
            assert_eq!(evidence(&call).unprocessed, !failed);
        }
    }

    /// Whoever gave up on the answer still learns that the peer refused, or
    /// that there was a response, even if nothing of the request had gone out.
    #[test]
    fn what_is_known_of_a_request_does_not_wait_for_its_end() {
        // RST_STREAM with REFUSED_STREAM, and an interim head before it.
        let refusal = [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];
        let hints = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03103";
        for hinted in [false, true] {
            let (mut w, first) = wired(h2);
            w.received(&SETTINGS).unwrap();
            let call = w.sent(first, Body::empty());
            assert!(!evidence(&call).unprocessed);
            if hinted {
                w.received(hints).unwrap();
            }
            w.received(&refusal).unwrap();
            assert_eq!(evidence(&call).unprocessed, !hinted);
            assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
        }

        /// Looks at what the caller could see while it runs.
        struct Hook(Arc<std::sync::OnceLock<Arc<Pipe>>>);
        impl ForwardProxy for Hook {
            fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
                Ok(PreparedForward {
                    header: None,
                    exchange: self,
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_write(&mut self) -> Result<()> {
                Ok(())
            }
            fn response(
                self: Box<Self>,
                _: straumr_http_core::Status,
                _: &[&[u8]],
                _: Dispatch,
            ) -> Result<()> {
                let progress = &self.0.get().unwrap().progress;
                assert!(progress.is_answered(), "known before the hook runs");
                Err(
                    Error::with_source(ErrorKind::Proxy, io::Error::other("elsewhere"))
                        .at_stage(ConnectStage::Resolve),
                )
            }
        }
        // Answers to a request that has not gone out: a final one, an interim one
        // over the limit of their number or of their bytes, and a switch that
        // nobody asked for.
        for (status, interim) in [(200, 9), (103, 0), (103, 9), (101, 9)] {
            let pipe = Arc::default();
            let hook = Box::new(Hook(Arc::clone(&pipe)));
            let (mut w, first) = wired(|_, _| {
                let mut cfg = Config::default();
                cfg.limits.interim = interim;
                cfg.limits.h1_response_head_bytes = 16;
                http1::H1Engine::new(&Settings::new(cfg).unwrap(), Some(hook))
            });
            let mut call = w.queue(first, Deadline::NEVER, Body::empty());
            assert!(pipe.set(Arc::clone(&call.pipe)).is_ok());
            assert!(w.work.session.take(w.now));
            let error = w
                .received(format!("HTTP/1.1 {status} X\r\n\r\n").as_bytes())
                .unwrap_err();
            assert_eq!(error.connect_stage(), None);
            call.pipe.progress.finish(Dispatch::NotSent);
            assert!(!evidence(&call).unprocessed);
            drop(w);
            assert!(call.answer().is_err());
        }
    }

    /// What it asked for is settled, so the peer must not get it any more.
    #[test]
    fn a_request_that_was_answered_early_does_not_go_out() {
        for body in [&b""[..], b"abc"] {
            for (status, rest) in [(408, ""), (408, "n"), (200, "y")] {
                let (mut p, mut call) = pumped(h1, Duration::MAX, Body::bytes(body));
                p.script.0.lock().unwrap().writes = false;
                p.run();
                p.script.0.lock().unwrap().writes = true;
                let n = rest.len();
                p.push(format!("HTTP/1.1 {status} X\r\nContent-Length: {n}\r\n\r\n").as_bytes());
                p.run();
                let (head, mut reader) = call.answer().unwrap();
                assert_eq!(head.status.as_u16(), status);
                assert!(p.output().is_empty(), "{status} {rest}");
                assert_eq!(p.done, rest.is_empty(), "the rest is waited for");
                if !rest.is_empty() {
                    p.push(rest.as_bytes());
                    p.run();
                    assert_eq!(take(&mut reader, n).unwrap(), rest.as_bytes());
                }
                assert!(p.done && p.output().is_empty());
                assert!(!evidence(&call).unprocessed);
                assert!(p.entry.reserve().is_none());
            }
        }
    }

    #[test]
    fn a_stream_limit_lowered_after_the_reservation_is_a_full_pool() {
        let (mut w, first) = wired(h2);
        w.received(&SETTINGS).unwrap();
        let _busy = w.sent(first, Body::empty());
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
            .unwrap();
        let mut call = w.queue(second, Deadline::NEVER, Body::empty());
        assert!(w.work.session.take(w.now));
        assert_eq!(call.refusal(), ErrorKind::PoolFull(PoolLimit::Streams));
        assert!(evidence(&call).unprocessed);
        assert_eq!(evidence(&call).reused, None);
    }

    #[test]
    fn multiplexed_uploads_track_each_request_past_the_preface() {
        let now = Instant::now();
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 40;
        let cfg = Settings::new(cfg).unwrap();
        let wire = http2::H2Engine::new(&cfg, now);
        let prefix = wire.output().len();
        let (entry, first, _line) = Entry::open(1, wire.limit(), None, None);
        let mut pump = Session::new(wire, Arc::new(cfg), entry.capacity());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut readers = Vec::new();
        let reservations = std::iter::once(first).chain((1..40).map(|_| entry.reserve().unwrap()));
        for r in reservations {
            let request = Request::new(Method::POST, "http://example.test/")
                .unwrap()
                .body(Body::bytes(b"x"));
            let mut receive = Box::pin(r.start(
                request,
                OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
                Deadline::after(now, Duration::from_secs(1)),
            ));
            assert!(receive.as_mut().poll(&mut cx).is_pending());
            readers.push(receive);
            assert!(pump.take(now));
        }
        assert_eq!(pump.active.len(), 40);
        assert!(entry.reserve().is_none());
        assert!(pump.uploads(&mut cx, &|| now));
        assert!(!pump.uploads(&mut cx, &|| now));
        assert!(pump.active.values().all(|x| x.upload.is_none()));
        for x in pump.active.values_mut() {
            x.written(prefix, Deadline::NEVER);
            assert!(!x.span.started);
            // Writing even the preface moves every queued upload closer
            // to the socket, so it resets each one's idle timer.
            assert_eq!(x.idle_end, Deadline::NEVER);
            assert!(!x.job.pipe().progress.upload_complete());
            x.written(1, Deadline::NEVER);
        }
        assert_eq!(pump.active.values().filter(|x| x.span.started).count(), 1);
        let first_end = pump.active.values().next().unwrap().span.end.unwrap();
        for x in pump.active.values_mut() {
            x.written(first_end, Deadline::NEVER);
        }
        assert_eq!(
            pump.active
                .values()
                .filter(|x| x.job.pipe().progress.dispatch() == Dispatch::Sent)
                .count(),
            1
        );
        for x in pump.active.values_mut() {
            x.written(
                pump.wire.output().len() - prefix - 1 - first_end,
                Deadline::NEVER,
            );
            assert_eq!(x.job.pipe().progress.dispatch(), Dispatch::Sent);
        }
    }

    const REFUSED: TlsError = TlsError::AlertReceived(AlertDescription::CertificateRequired);

    fn source(error: &Error) -> Option<&Error> {
        std::error::Error::source(error)?.downcast_ref()
    }
    #[track_caller]
    fn refused_by_the_peer(error: &Error) {
        assert_eq!(error.kind(), ErrorKind::OriginTls, "{error:?}");
        assert_eq!(error.tls(), Some((TlsPeer::Origin, &REFUSED)));
    }

    /// Submitted once the connection is gone.
    fn told_late(reservation: Reservation) -> Error {
        let url = Url::parse("http://example.test/").unwrap();
        let request = Request::get(url.as_str()).unwrap();
        let host = OriginHost::from_url(url).unwrap();
        let late = reservation.start(request, host, Deadline::NEVER);
        futures_lite::future::block_on(late).err().unwrap()
    }

    /// A server checks our certificate after our side of a TLS 1.3 handshake is
    /// done, so its refusal can lie there before the first request does.
    #[test]
    fn an_alert_on_a_fresh_connection_is_told_to_its_request() {
        for submitted in [true, false] {
            let (w, first) = wired(h1);
            let (mut call, late) = if submitted {
                (Some(queued(first, Deadline::NEVER, Body::empty())), None)
            } else {
                (None, Some(first))
            };
            let mut p = pump_of(w);
            p.script.0.lock().unwrap().ends = Some(REFUSED);
            p.run();
            assert!(p.done);
            // The pool may have let go of it as well.
            drop(p);
            if let Some(call) = &mut call {
                refused_by_the_peer(&call.answer().err().unwrap());
                assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
                assert!(evidence(call).unprocessed);
            }
            if let Some(late) = late {
                refused_by_the_peer(&told_late(late));
            }
        }
    }

    /// It has nothing to do with a request that never began on it.
    #[test]
    fn a_pooled_connection_that_fails_is_closed_to_the_next_request() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.run();
        drop(call.answer().unwrap());
        let next = p.entry.reserve().unwrap();
        p.script.0.lock().unwrap().ends = Some(REFUSED);
        let mut next = queued(next, Deadline::NEVER, Body::empty());
        p.run();
        let error = next.answer().err().unwrap();
        assert_eq!(
            (error.kind(), error.tls()),
            (ErrorKind::ConnectionClosed, None)
        );
        refused_by_the_peer(source(&error).unwrap());
    }

    /// The HTTP/2 preface goes out before any request. If that fails, the peer
    /// may have said why, behind other frames. Nothing else it does is worth more
    /// than the failure.
    #[test]
    fn a_failed_preface_waits_for_what_the_peer_said() {
        const PING: [u8; 17] = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let mac = TlsError::BadRecordMac;
        for (input, ours, end) in [
            (&[][..], None, Some(REFUSED)),
            (&[&SETTINGS[..]], None, Some(REFUSED)),
            (&[], None, None),
            (&[&SETTINGS], None, None),
            // An end, a peer that breaks the rules, and another failure.
            (&[&[]], None, None),
            (&[&PING], None, None),
            (&[], None, Some(mac.clone())),
            // TLS itself failed first, and the alert is no better than that.
            (&[&[]], Some(mac.clone()), None),
            (&[], Some(mac.clone()), Some(REFUSED)),
        ] {
            for busy in [false, true] {
                let (w, first) = wired(h2);
                let mut p = pump_of(w);
                let mut parts = Vec::new();
                if busy {
                    // More than one poll of the pump looks at.
                    parts.push(SETTINGS.to_vec());
                    parts.resize(PUMP_STEPS_PER_POLL + 2, PING.to_vec());
                }
                parts.extend(input.iter().map(|part| part.to_vec()));
                {
                    let mut script = p.script.0.lock().unwrap();
                    script.breaks = Some(parts);
                    script.breaks_with = ours.clone();
                    script.ends = end.clone();
                }
                let error = if busy {
                    assert!(p.turn());
                    let mut call = queued(first, Deadline::NEVER, Body::empty());
                    assert!(p.entry.reserve().is_none());
                    p.run();
                    call.answer().err().unwrap()
                } else {
                    p.run();
                    told_late(first)
                };
                assert!(p.done);
                if let Some(ours) = &ours {
                    assert_eq!(error.kind(), ErrorKind::OriginTls);
                    assert_eq!(error.tls(), Some((TlsPeer::Origin, ours)));
                } else if end == Some(REFUSED) {
                    refused_by_the_peer(&error);
                } else {
                    assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
                    assert_eq!(source(&error).unwrap().kind(), ErrorKind::Transport);
                }
            }
        }
    }

    /// The first reason that they cannot begin is the reason of them all.
    #[test]
    fn a_failure_behind_a_goaway_is_nobodys_reason() {
        const GOAWAY: [u8; 17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let (w, first) = wired(h2);
        w.entry.capacity().set_max(3);
        let others = [(); 2].map(|()| w.entry.reserve().unwrap());
        let mut p = pump_of(w);
        let [second, late] = others;
        let calls = [first, second].map(|r| queued(r, Deadline::NEVER, Body::empty()));
        p.push(&[&SETTINGS[..], &GOAWAY].concat());
        {
            let mut script = p.script.0.lock().unwrap();
            script.breaks = Some(Vec::new());
            script.breaks_with = Some(TlsError::BadRecordMac);
        }
        p.run();
        assert!(p.done);
        let told = calls.map(|mut call| call.answer().err().unwrap());
        for error in told.into_iter().chain([told_late(late)]) {
            assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
            assert!(source(&error).is_none());
        }
    }

    /// Whatever ends an exchange, it learns of the last `GOAWAY` that counts, and one
    /// that is over learns of none that comes later.
    #[test]
    fn every_end_has_the_last_goaway_before_it() {
        let goaway = |last, code| [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, last, 0, 0, 0, code];
        let known = |call: &Call| evidence(call).goaway.map(|goaway| goaway.code.value());
        type Parts = Vec<Vec<u8>>;
        let one = |frames: &[&[u8]]| vec![frames.concat()];
        for (input, breaks, wait, kind, code) in [
            // The write fails first, and what lies ready is read after it.
            (
                vec![],
                Some(one(&[&SETTINGS, &goaway(1, 11)])),
                0,
                ErrorKind::Transport,
                11,
            ),
            (
                one(&[&SETTINGS, &goaway(1, 11)]),
                None,
                HEAD,
                ErrorKind::HeadTimeout,
                11,
            ),
            // The later of two in one read, though a fault comes right behind it.
            (
                one(&[
                    &SETTINGS,
                    &goaway(3, 0),
                    &goaway(1, 2),
                    &[0, 0, 1, 6, 0, 0, 0, 0, 0, 0],
                ]),
                None,
                0,
                ErrorKind::Protocol,
                2,
            ),
            // One that takes back what the first gave away does not count.
            (
                one(&[&SETTINGS, &goaway(1, 11), &goaway(3, 0)]),
                None,
                0,
                ErrorKind::Protocol,
                11,
            ),
            (
                one(&[&SETTINGS, &goaway(0, 11)]),
                None,
                0,
                ErrorKind::GoAway(straumr_http_core::h2::ErrorCode::ENHANCE_YOUR_CALM),
                11,
            ),
        ]
            as [(Parts, Option<Parts>, u64, ErrorKind, u32); 5]
        {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.script.0.lock().unwrap().breaks = breaks;
            p.run();
            for part in input {
                p.push(&part);
            }
            p.run();
            p.pass(wait);
            p.run();
            assert_eq!(call.refusal(), kind);
            assert_eq!(known(&call), Some(code), "{kind:?}");
        }

        // Two that wait, and one of them is given up between two of them.
        let (w, first) = wired(h2);
        w.entry.capacity().set_max(3);
        let [second, third] = [(); 2].map(|()| w.entry.reserve().unwrap());
        let [early, late] = [&second, &third].map(Reservation::progress);
        let mut p = pump_of(w);
        let mut call = queued(first, Deadline::NEVER, Body::empty());
        p.push(&SETTINGS);
        p.run();
        let code = |progress: &Progress| {
            let (_, evidence) = Progress::evidence(Some(progress), &[]);
            evidence.goaway.map(|goaway| goaway.code.value())
        };
        p.push(&goaway(3, 0));
        p.run();
        assert_eq!(code(&early), None, "not over yet");
        drop(second);
        p.push(&goaway(1, 11));
        p.run();
        assert_eq!(told_late(third).kind(), ErrorKind::ConnectionClosed);
        assert_eq!((code(&early), code(&late)), (Some(0), Some(11)));
        // The answer is whole, and its reader is let go of behind another one.
        p.push(&H2_HEAD);
        p.push(&[0, 0, 0, 0, 1, 0, 0, 0, 1]);
        p.run();
        let answer = call.answer().unwrap();
        p.push(&goaway(1, 2));
        p.run();
        drop(answer);
        assert_eq!(known(&call), Some(11));
        // A redirect that led to no connection has none of the one before.
        let earlier = [Arc::clone(&call.pipe.progress)];
        assert_eq!(Progress::evidence(None, &earlier).1.goaway, None);
    }

    /// The type, flags and payload of every frame in the output behind the preface.
    fn frames(output: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        let mut rest = output.strip_prefix(straumr_http_core::H2_PREFACE).unwrap();
        let mut frames = Vec::new();
        while let Some((&[a, b, c, kind, flags, ..], behind)) = rest.split_first_chunk::<9>() {
            let len = u32::from_be_bytes([0, a, b, c]) as usize;
            let (payload, next) = behind.split_at(len);
            frames.push((kind, flags, payload.to_vec()));
            rest = next;
        }
        assert!(rest.is_empty(), "a frame is cut off");
        frames
    }
    /// PING with a payload of one byte.
    const BAD: [u8; 10] = [0, 0, 1, 6, 0, 0, 0, 0, 0, 0];

    /// The callers know at once. The peer is told after them and gets a moment to
    /// read it. A request whose caller was told that it was not sent is not sent.
    #[test]
    fn a_connection_that_fails_tells_the_peer_why() {
        // The first turn writes nothing, or everything, before the fault comes.
        for written in [false, true] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::bytes(b"abc"));
            p.script.0.lock().unwrap().writes = written;
            p.push(&SETTINGS);
            p.run();
            p.push(&BAD);
            p.turn();
            assert_eq!(call.refusal(), ErrorKind::Protocol);
            let sent = if written {
                Dispatch::Sent
            } else {
                Dispatch::NotSent
            };
            assert_eq!(evidence(&call).dispatch, sent);
            assert!(p.entry.leaving() && !p.done);
            p.script.0.lock().unwrap().writes = true;
            p.run();
            let frames = frames(&p.output());
            assert_eq!(frames[0].0, 4, "SETTINGS come first");
            assert_eq!(frames.iter().any(|frame| frame.0 == 1), written);
            // FRAME_SIZE_ERROR.
            let last = (7, 0, vec![0, 0, 0, 0, 0, 0, 0, 6]);
            assert_eq!(frames.last(), Some(&last));
            // It reads on until the peer ends as well.
            p.push(&SETTINGS);
            p.run();
            assert!(!p.done && p.script.0.lock().unwrap().input.is_empty());
            p.push(b"");
            p.run();
            assert!(p.done);
        }
    }

    #[test]
    fn a_goodbye_has_an_end() {
        let failed = |writes| {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            p.script.0.lock().unwrap().writes = writes;
            p.push(&BAD);
            p.run();
            assert_eq!(call.refusal(), ErrorKind::Protocol);
            assert!(!p.done);
            p
        };
        // The peer reads nothing, or does not end.
        for writes in [false, true] {
            let mut p = failed(writes);
            p.script.0.lock().unwrap().now += FAREWELL_TIME;
            p.run();
            assert!(p.done);
        }
        // It sends on and on.
        let mut p = failed(true);
        for _ in 0..FAREWELL_BYTES / READ_BLOCK {
            assert!(!p.done);
            p.push(&[0; READ_BLOCK]);
            p.run();
        }
        assert!(p.done);
        // It is gone.
        let mut p = failed(false);
        {
            let mut script = p.script.0.lock().unwrap();
            script.writes = true;
            script.breaks = Some(Vec::new());
        }
        p.run();
        assert!(p.done);
    }

    #[test]
    fn a_ping_timeout_is_told_to_the_peer() {
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        for wait in [IDLE, PING] {
            p.pass(wait);
            p.run();
        }
        assert_eq!(call.refusal(), ErrorKind::PingTimeout);
        let (kind, _, payload) = frames(&p.output()).pop().unwrap();
        assert_eq!((kind, &payload[..8]), (7, &[0; 8][..]));
        assert_eq!(&payload[8..], b"ping timeout");
    }

    const NO_CONTENT: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
    /// One request was answered, and nobody uses the connection.
    fn pooled() -> Pumped {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        p.push(NO_CONTENT);
        p.run();
        drop(call.answer().unwrap());
        p.run();
        assert!(p.entry.idle() && !p.done);
        p
    }
    fn idle_time() -> u64 {
        Config::default().idle_pool.unwrap().timeout.get().as_secs()
    }

    /// Over TLS that is what tells the peer that nothing is missing. It asks for no
    /// answer to it, and is not said of a transport that has failed.
    #[test]
    fn every_end_closes_a_transport_that_still_works() {
        let ended = |mut p: Pumped, closes, how| {
            p.run();
            assert!(p.done, "{how}");
            assert_eq!(p.closes(), closes, "{how}");
            p.output()
        };
        let p = pooled();
        let sent = p.output();
        p.pass(idle_time());
        assert_eq!(ended(p, 1, "expired"), sent);
        for reason in [Retirement::EvictedForHost, Retirement::PoolClosed] {
            let p = pooled();
            p.entry.capacity().drain(reason);
            assert_eq!(ended(p, 1, "retired"), sent);
        }
        let p = pooled();
        p.push(b"");
        assert_eq!(ended(p, 1, "the peer was first"), sent);
        let p = pooled();
        p.push(b"x");
        assert_eq!(ended(p, 1, "HTTP/1.1 has nothing to say of a fault"), sent);
        let p = pooled();
        p.script.0.lock().unwrap().ends = Some(TlsError::BadRecordMac);
        assert_eq!(ended(p, 0, "a failed read"), sent);
        let (mut p, call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        drop(call);
        assert_eq!(ended(p, 1, "given up"), sent);
        // The answer is read all the same, and what comes behind it changes nothing.
        for behind in [&b""[..], b"x"] {
            let (p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.script.0.lock().unwrap().breaks = Some(vec![NO_CONTENT.to_vec(), behind.to_vec()]);
            assert!(ended(p, 0, "a failed write").is_empty());
            call.answer().unwrap();
        }

        // Nothing of it goes to a peer that has ended in the middle of a frame.
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.push(&H2_HEAD[..4]);
        p.push(b"");
        let output = ended(p, 1, "cut off");
        assert!(frames(&output).iter().all(|frame| frame.0 != 7));
        assert_eq!(call.refusal(), ErrorKind::Truncated);
        let (mut p, call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
        p.run();
        drop(call);
        p.entry.capacity().drain(Retirement::PoolClosed);
        let output = ended(p, 1, "HTTP/2 retired");
        assert!(frames(&output).iter().all(|frame| frame.0 != 7));
    }

    #[test]
    fn a_goodbye_goes_on_for_a_moment_if_nobody_is_held_up() {
        let leaving = |early| {
            let mut p = pooled();
            p.script.0.lock().unwrap().early = early;
            p.entry.capacity().drain(Retirement::PoolClosed);
            p.run();
            assert_eq!((p.closes(), p.done), (1, early == 0));
            p
        };
        leaving(0);
        // It takes a second attempt, before the time is up and too late.
        let last = FAREWELL_TIME - Duration::from_nanos(1);
        for (passed, closes) in [(last, 2), (FAREWELL_TIME, 1)] {
            let mut p = leaving(1);
            p.script.0.lock().unwrap().now += passed;
            p.run();
            assert_eq!((p.closes(), p.done), (closes, true));
        }
        // Somebody needs the slot, and the time stands still.
        let mut p = leaving(usize::MAX);
        let slot = p.slots.claim().unwrap();
        assert!(!p.woken.0.load(SeqCst));
        let mut wait = std::pin::pin!(slot.wait());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        assert!(p.woken.0.load(SeqCst));
        p.run();
        assert_eq!((p.closes(), p.done), (1, true));
        assert!(slot.granted());
        // Somebody comes for it during the one attempt.
        let mut p = pooled();
        let came = Arc::new(std::sync::Mutex::new(None));
        {
            let (slots, came) = (Arc::clone(&p.slots), Arc::clone(&came));
            let mut script = p.script.0.lock().unwrap();
            script.early = usize::MAX;
            script.at_close = Some(Box::new(move || *came.lock().unwrap() = slots.claim()));
        }
        p.entry.capacity().drain(Retirement::PoolClosed);
        p.run();
        assert_eq!((p.closes(), p.done), (1, true));
        assert!(came.lock().unwrap().take().unwrap().granted());
    }

    /// The proxy is asked once there is a request, which waits in the queue until then. All
    /// that can end that wait does so without its caller.
    #[test]
    fn a_request_waits_for_a_proxy_to_be_ready() {
        #[derive(Default)]
        struct Asked {
            count: std::sync::atomic::AtomicUsize,
            ready: AtomicBool,
            waker: std::sync::Mutex<Option<Waker>>,
        }
        struct Hook(Arc<Asked>);
        impl ForwardProxy for Hook {
            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
                self.0.count.fetch_add(1, SeqCst);
                *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
                if self.0.ready.load(SeqCst) {
                    return Poll::Ready(());
                }
                Poll::Pending
            }
            fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
                assert!(self.0.ready.load(SeqCst));
                Ok(PreparedForward {
                    header: None,
                    exchange: self,
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_write(&mut self) -> Result<()> {
                Ok(())
            }
            fn response(
                self: Box<Self>,
                _: straumr_http_core::Status,
                _: &[&[u8]],
                _: Dispatch,
            ) -> Result<()> {
                Ok(())
            }
        }
        #[derive(Clone, Copy, Debug)]
        enum Ends {
            Ready,
            Late,
            GivenUp,
            Closed,
        }
        for ends in [Ends::Ready, Ends::Late, Ends::GivenUp, Ends::Closed] {
            let asked = Arc::<Asked>::default();
            let hook = Box::new(Hook(Arc::clone(&asked)));
            let (w, first) = wired(|cfg, _| http1::H1Engine::new(cfg, Some(hook)));
            let end = w.now + Duration::from_secs(5);
            let mut p = pump_of(w);
            p.run();
            assert_eq!(asked.count.load(SeqCst), 0, "there is no request yet");
            let mut call = queued(first, end.into(), Body::empty());
            p.run();
            assert!(asked.count.load(SeqCst) > 0 && p.output().is_empty());
            assert!(!p.done && call.pipe.progress.dispatch() != Dispatch::Sent);
            assert_eq!(p.script.0.lock().unwrap().sleeps, Some(end));
            match ends {
                Ends::Ready => {
                    asked.ready.store(true, SeqCst);
                    asked.waker.lock().unwrap().take().unwrap().wake();
                    assert!(p.woken.0.load(SeqCst), "nobody hears of it");
                    p.run();
                    assert!(p.output().starts_with(b"POST http://example.test/ "));
                    continue;
                }
                Ends::Late => {
                    p.pass(5);
                    p.run();
                    assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
                    assert!(evidence(&call).unprocessed);
                }
                Ends::GivenUp => {
                    drop(call);
                    let before = asked.count.load(SeqCst);
                    p.run();
                    assert_eq!(asked.count.load(SeqCst), before);
                }
                Ends::Closed => {
                    p.entry.capacity().drain(Retirement::PeerClosed);
                    p.run();
                    assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
                    assert!(evidence(&call).unprocessed);
                    assert!(p.done);
                    assert_eq!(Arc::strong_count(&asked), 1, "it holds a turn");
                }
            }
            assert!(p.output().is_empty(), "{ends:?}");
        }
    }

    /// What it holds can be a password that another connection waits to try. That
    /// may not happen while something of the head can still go out.
    #[test]
    fn a_goodbye_does_not_keep_what_a_proxy_login_holds() {
        type Socket = Arc<std::sync::OnceLock<std::sync::Weak<std::sync::Mutex<Scripted>>>>;
        struct Hook {
            socket: Socket,
            /// Whether the pump still had the socket when this was dropped.
            dropped: Arc<std::sync::OnceLock<bool>>,
        }
        impl Drop for Hook {
            fn drop(&mut self) {
                // The test has one, and so does the clock while the pump runs.
                let socket = self.socket.get().unwrap().strong_count() > 1;
                self.dropped.set(socket).unwrap();
            }
        }
        impl ForwardProxy for Hook {
            fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
                Ok(PreparedForward {
                    header: None,
                    exchange: self,
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_write(&mut self) -> Result<()> {
                Ok(())
            }
            fn response(
                self: Box<Self>,
                _: straumr_http_core::Status,
                _: &[&[u8]],
                _: Dispatch,
            ) -> Result<()> {
                Ok(())
            }
        }
        // How much of the head is taken, if there is a request at all, and whether the
        // task is taken down.
        for (taken, cancelled) in [
            (None, false),
            (Some(0), false),
            (Some(3), false),
            (Some(usize::MAX), false),
            (Some(3), true),
        ] {
            let (socket, dropped) = (Socket::default(), Arc::default());
            let hook = Box::new(Hook {
                socket: Arc::clone(&socket),
                dropped: Arc::clone(&dropped),
            });
            let (w, first) = wired(|cfg, _| http1::H1Engine::new(cfg, Some(hook)));
            let mut p = pump_of(w);
            assert!(socket.set(Arc::downgrade(&p.script.0)).is_ok());
            {
                let mut script = p.script.0.lock().unwrap();
                script.room = taken.unwrap_or(0);
                script.early = usize::MAX;
            }
            let call = taken.map(|_| queued(first, Deadline::NEVER, Body::empty()));
            p.run();
            assert!(!p.done && dropped.get().is_none());
            let output = p.output();
            // From here on it would take the rest.
            p.script.0.lock().unwrap().room = usize::MAX;
            if cancelled {
                p.pump = Box::pin(std::future::pending());
                assert_eq!(dropped.get(), Some(&false));
                continue;
            }
            drop(call);
            p.entry.capacity().drain(Retirement::PoolClosed);
            p.run();
            assert_eq!(p.closes(), 1);
            let unsent = taken.unwrap_or(0) == 0;
            assert_eq!(p.done, !unsent, "{taken:?}");
            assert_eq!(dropped.get(), Some(&unsent), "{taken:?}");
            assert_eq!(p.output(), output, "{taken:?}");
        }
    }

    /// The runtime can go away with the pump, or something of the caller's panic
    /// in it.
    #[test]
    fn requests_are_told_that_the_task_is_gone() {
        let (w, first) = wired(h1);
        let mut call = queued(first, Deadline::NEVER, Body::empty());
        drop(pump_of(w).pump);
        let error = call.answer().err().unwrap();
        assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
        let task = ErrorKind::Local(LocalKind::Task);
        assert_eq!(source(&error).unwrap().kind(), task);

        // One that had begun, and one behind a failure that is known already.
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        drop(p.pump);
        assert_eq!(call.refusal(), task);
        let (w, first) = wired(h2);
        let mut p = pump_of(w);
        let mut parts = vec![SETTINGS.to_vec()];
        parts.resize(
            PUMP_STEPS_PER_POLL + 2,
            vec![0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8],
        );
        p.script.0.lock().unwrap().breaks = Some(parts);
        assert!(p.turn());
        drop(p.pump);
        let error = told_late(first);
        assert_eq!(source(&error).unwrap().kind(), ErrorKind::Transport);
    }

    /// Our write fails because the server is gone, and the alert says why it is.
    #[test]
    fn an_alert_explains_a_write_that_failed() {
        for (ours, end, explained) in [
            (None, REFUSED, true),
            (None, TlsError::BadRecordMac, false),
            (Some(TlsError::BadRecordMac), REFUSED, false),
        ] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            {
                let mut script = p.script.0.lock().unwrap();
                script.breaks = Some(Vec::new());
                script.breaks_with = ours.clone();
                script.ends = Some(end);
            }
            p.run();
            let error = call.answer().err().unwrap();
            if explained {
                refused_by_the_peer(&error);
            } else {
                let expected = ours.map_or(ErrorKind::Transport, |_| ErrorKind::OriginTls);
                assert_eq!(error.kind(), expected);
                assert_ne!(error.tls().map(|(_, tls)| tls), Some(&REFUSED));
            }
        }
    }

    /// Gives its bytes once it is told to.
    struct Gated(Arc<AtomicBool>, &'static [u8]);
    impl AsyncRead for Gated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if !self.0.load(SeqCst) {
                return Poll::Pending;
            }
            Poll::Ready(io::Read::read(&mut self.1, out))
        }
    }
    fn expecting<E: Engine>(
        engine: impl FnOnce(&Settings, Instant) -> E,
        body: Body,
    ) -> (Pumped, Call) {
        let (w, first) = wired(engine);
        let call = queued_as(first, Deadline::NEVER, body, true);
        (pump_of(w), call)
    }
    /// The time to wait for a 100 is up, and the refusal is there behind an interruption.
    #[test]
    fn an_interrupted_read_releases_no_body() {
        for endless in [false, true] {
            let (mut p, mut call) = expecting(h1, Body::bytes(b"~~~"));
            p.run();
            p.pass(1);
            p.push(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n");
            p.interrupt([if endless { usize::MAX } else { 1 }, 0, 0, 0]);
            p.turn();
            p.turn();
            assert_eq!(p.output().ends_with(b"~~~"), endless);
            if !endless {
                assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
            }
        }
    }

    #[test]
    fn a_read_that_is_put_off_releases_no_body() {
        for endless in [false, true] {
            let (mut p, mut call) = expecting(h1, Body::bytes(b"~~~"));
            p.run();
            p.pass(1);
            p.push(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n");
            p.put_off(if endless { usize::MAX } else { 3 });
            for _ in 0..PUMP_STEPS_PER_POLL * 2 {
                p.turn();
            }
            assert_eq!(p.output().ends_with(b"~~~"), endless);
            if !endless {
                assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
            }
        }
    }

    /// Nobody asked for the body, and the server has decided without it. That the
    /// reader is ready at last changes nothing about the answer.
    #[test]
    fn an_answer_instead_of_a_100_is_not_lost_to_a_late_reader() {
        const H2_BODY: [&[u8]; 3] = [
            &H2_HEAD,
            &[0, 0, 1, 0, 0, 0, 0, 0, 1, b'o'],
            &[0, 0, 1, 0, 1, 0, 0, 0, 1, b'k'],
        ];
        let h1_body: [&[u8]; 3] = [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"o", b"k"];
        let open = || Arc::new(AtomicBool::new(false));
        for overdue in [false, true] {
            let gates = [open(), open()];
            let body = |gate: &Arc<AtomicBool>| Body::stream(Gated(Arc::clone(gate), b"~~~"), None);
            let first = expecting(h1, body(&gates[0]));
            let second = expecting(h2, body(&gates[1]));
            for (((mut p, mut call), gate), parts) in [first, second]
                .into_iter()
                .zip(&gates)
                .zip([h1_body, H2_BODY])
            {
                if parts == H2_BODY {
                    p.push(&SETTINGS);
                }
                p.run();
                p.pass(u64::from(overdue));
                p.run();
                p.push(parts[0]);
                p.push(parts[1]);
                p.run();
                gate.store(true, SeqCst);
                p.run();
                p.push(parts[2]);
                p.run();
                let (head, reader) = call.answer().unwrap();
                assert_eq!(head.status.as_u16(), 200);
                let (body, end) = read(reader);
                assert_eq!(body, b"ok");
                let error = Error::from_body(end.unwrap_err());
                assert_eq!(error.kind(), ErrorKind::UploadCutShort);
                assert!(source(&error).is_none());
                assert!(!p.output().contains(&b'~'));
            }
        }
    }

    /// The time for a 100 is over and the body goes out. An early success after
    /// that does not stop it.
    #[test]
    fn an_upload_that_began_without_a_100_goes_on_beside_the_answer() {
        let gate = Arc::new(AtomicBool::new(false));
        let body = Body::stream(Gated(Arc::clone(&gate), b"~~~"), Some(3));
        let (mut p, mut call) = expecting(h2, body);
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1]);
        p.run();
        p.pass(1);
        gate.store(true, SeqCst);
        p.run();
        let sent = |p: &Pumped| p.output().iter().filter(|b| **b == b'~').count();
        assert_eq!(sent(&p), 1);
        p.push(&H2_HEAD);
        // A larger window, and the end of the answer.
        p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
        p.run();
        assert_eq!(sent(&p), 3);
        p.push(&[0, 0, 0, 0, 1, 0, 0, 0, 1]);
        p.run();
        assert!(read(call.answer().unwrap().1).1.is_ok());
    }

    /// Which failure an upload that is cut short has to show for it.
    #[test]
    fn an_upload_cut_short_by_a_dead_writer_says_so() {
        const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for (parts, caused) in [
            (vec![CONTINUE.to_vec(), ANSWER.to_vec()], true),
            // It was never asked for.
            (vec![ANSWER.to_vec()], false),
        ] {
            let (mut p, mut call) = expecting(h1, Body::bytes(b"~~~"));
            {
                // The head goes out and its flush fails.
                let mut script = p.script.0.lock().unwrap();
                script.flushes = false;
            }
            p.run();
            {
                let mut script = p.script.0.lock().unwrap();
                script.flushes = true;
                script.breaks = Some(parts);
                script.breaks_with = Some(TlsError::BadRecordMac);
            }
            p.run();
            let (_, reader) = call.answer().unwrap();
            let error = Error::from_body(read(reader).1.unwrap_err());
            assert_eq!(error.kind(), ErrorKind::UploadCutShort);
            let cause = source(&error).map(Error::kind);
            assert_eq!(cause, caused.then_some(ErrorKind::OriginTls));
            assert_eq!(error.tls().is_some(), caused);
        }
    }

    /// Whatever the readers do as they go, and whether the pump ends by itself or
    /// is taken down. What the exchanges are told is the first failure there was.
    #[test]
    fn readers_that_panic_cost_nobody_an_answer() {
        const PING: [u8; 17] = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let bombs = || {
            let form = Multipart::new()
                .part("a", None, "text/plain", body_bomb())
                .part("b", None, "text/plain", body_bomb());
            form.finish().unwrap().0
        };
        // The peer breaks the rules after our write failed, or does not.
        for frame in [&PING[..], &SETTINGS] {
            let (w, first) = wired(h2);
            w.entry.capacity().set_max(3);
            let others = [(); 2].map(|()| w.entry.reserve().unwrap());
            let mut calls = vec![queued(first, Deadline::NEVER, bombs())];
            calls.extend(others.map(|r| queued(r, Deadline::NEVER, bombs())));
            let mut p = pump_of(w);
            p.script.0.lock().unwrap().breaks = Some(vec![frame.to_vec()]);
            p.run();
            assert!(p.done);
            for call in &mut calls {
                let error = call.answer().err().unwrap();
                let begun = evidence(call).reused.is_some();
                let first = if begun {
                    &error
                } else {
                    source(&error).unwrap()
                };
                assert_eq!(first.kind(), ErrorKind::Transport, "{error:?}");
            }
        }
        // Two under way when the runtime goes.
        let (w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        let calls = [first, second].map(|r| queued(r, Deadline::NEVER, bombs()));
        let mut p = pump_of(w);
        p.push(&SETTINGS);
        p.run();
        drop(p.pump);
        for mut call in calls {
            assert!(evidence(&call).reused.is_some());
            assert_eq!(call.refusal(), ErrorKind::Local(LocalKind::Task));
        }
    }

    /// Bytes behind the end of an answer are a fault too, but not the first.
    #[test]
    fn excess_after_a_failed_write_does_not_hide_it() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().flushes = false;
        p.run();
        {
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nX";
            let mut script = p.script.0.lock().unwrap();
            script.flushes = true;
            script.breaks = Some(vec![answer.to_vec()]);
        }
        p.run();
        let (_, reader) = call.answer().unwrap();
        let error = Error::from_body(read(reader).1.unwrap_err());
        assert_eq!(error.kind(), ErrorKind::Transport);
    }

    /// A cause can wait for a place in the pool when it is dropped, and the one
    /// of its own connection may be all there is.
    #[test]
    fn a_cause_is_dropped_when_the_place_is_free() {
        struct Cause(Arc<Slots>, Arc<AtomicBool>);
        impl std::fmt::Debug for Cause {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("Cause")
            }
        }
        impl std::fmt::Display for Cause {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("cause")
            }
        }
        impl std::error::Error for Cause {}
        impl Drop for Cause {
            fn drop(&mut self) {
                let free = self.0.claim().is_some_and(|slot| slot.granted());
                self.1.store(free, SeqCst);
            }
        }
        struct Fails(Option<io::Error>);
        impl AsyncRead for Fails {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                self.0.take().map_or(Poll::Pending, |e| Poll::Ready(Err(e)))
            }
        }
        impl AsyncWrite for Fails {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(out.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        for idle in [true, false] {
            let slots = Slots::new(1);
            let slot = slots.claim().unwrap();
            let free = Arc::new(AtomicBool::new(false));
            let cfg = Arc::new(Settings::new(Config::default()).unwrap());
            let (entry, first, line) = Entry::open(1, 1, None, None);
            slot.serve(entry.capacity());
            let call = (!idle).then(|| queued(first, Deadline::NEVER, Body::empty()));
            let session = Session::new(h1(&cfg, Instant::now()), cfg, entry.capacity());
            let cause = Cause(Arc::clone(&slots), Arc::clone(&free));
            let io = Box::new(Fails(Some(io::Error::other(cause))));
            let work = Pump::new(line, session, io, slot);
            // The caller has given up.
            drop(call);
            futures_lite::future::block_on(pump(work, Arc::new(straumr_time::SystemClock)));
            assert!(free.load(SeqCst));
        }
    }
}
