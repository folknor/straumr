//! Runtime resources keyed by scheduler identities. No user waker is
//! cloned, invoked or destroyed under the route lock.
use super::*;
use crate::{
    client::{dial::Driven, pool::DialLease},
    locks::SchedulerLock,
    session::{Home, Room},
    tuning::pool::OFFER_TIME,
    *,
};
use std::{
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
};
use straumr_base::time::Alarm;
use straumr_base::{
    RankedGuard, nothing_locked,
    panics::discard,
    wakers::{CallerWaker, handoff, wake_all},
};

/// The callers of one route, in the order in which they came, shared with its connections.
///
/// A place that comes free is offered to the first of them, and only that one is woken. The
/// offer is no claim: the place stays free in its connection, which can expire or be evicted
/// as if there were none. It only hides the place from the others that can wait. In the same
/// order one caller at a time has the turn to decide on a dial, and those who can share that wait
/// for it. Who can is up to the [`Scheduler`].
///
/// Nobody can say whether a caller is still polled. A future that is kept and not polled, in
/// a `select!` for one, must not keep the others from a connection. So an offer and a turn
/// that are not taken within [`OFFER_TIME`] go to the next, and the caller gets its old place
/// in the order back once it is polled again. The pump of the connection sees to the offers.
/// The [`Attendant`], a task on the runtime of the route, sees to the turns, and polls a dial
/// that is ready and that its caller leaves alone for that long. The callers of the blocking
/// client are threads that wait for nothing else, so they have no attendant.
pub(crate) struct Waiting {
    table: SchedulerLock<Table>,
    turn: Duration,
}
#[derive(Default)]
struct Table {
    plan: Scheduler,
    ports: BTreeMap<WaiterId, Port>,
    /// The transports that the plan keeps.
    finished: BTreeMap<Stamp, Finished>,
    attended: bool,
    attendant: Option<Waker>,
}
#[derive(Default)]
struct Port {
    waker: Option<CallerWaker>,
    failure: Option<Error>,
    cap: Option<Weak<dyn Room>>,
    /// Its own.
    dial: Option<Weak<dyn Driven>>,
}
pub(crate) struct Waiter {
    waiting: Arc<Waiting>,
    id: WaiterId,
    permit: Option<Permit>,
}
pub(crate) struct Finished {
    pub transport: Transport,
    pub ticket: DialLease,
}
#[derive(Clone, Default)]
pub(crate) struct Permits {
    free: Arc<AtomicUsize>,
}
impl Permits {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            free: Arc::new(AtomicUsize::new(count)),
        }
    }
    pub(crate) fn try_take(&self) -> Option<Permit> {
        self.free
            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .ok()?;
        Some(Permit(self.clone()))
    }
    #[cfg(test)]
    pub(crate) fn available(&self) -> usize {
        self.free.load(SeqCst)
    }
    #[cfg(test)]
    pub(crate) fn set_available(&self, count: usize) {
        self.free.store(count, SeqCst);
    }
}

pub(crate) struct Permit(Permits);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.free.fetch_add(1, SeqCst);
    }
}

/// Who asks for a place, and so which of the free ones are there for it.
#[derive(Clone, Copy)]
pub(crate) enum Claim<'a> {
    /// It cannot wait, and takes any, also one that is offered to somebody.
    Any,
    /// It has just come and does not wait yet. What is offered is for others.
    Newcomer,
    /// It takes its own offer, and leaves those to others alone.
    Waiter(&'a Waiter),
}

/// Callers to wake, which dropping this does. That can run any code, so no lock
/// may be held.
#[derive(Default)]
#[must_use]
pub(crate) struct Calls {
    wakers: Vec<CallerWaker>,
    /// There is a new offer, also if its caller has left no waker yet. The pump has
    /// to be woken for it, to see to its end.
    pub(crate) offered: bool,
}

impl Drop for Calls {
    fn drop(&mut self) {
        // Also if there is nobody to wake this time.
        nothing_locked();
        handoff(std::mem::take(&mut self.wakers));
    }
}

impl Table {
    fn wake(&mut self, id: WaiterId) -> Option<CallerWaker> {
        self.ports.get_mut(&id)?.waker.take()
    }
    fn offers(&mut self, ids: Vec<WaiterId>, cap: &Weak<dyn Room>) -> Calls {
        let offered = !ids.is_empty();
        let wakers = ids
            .into_iter()
            .filter_map(|id| {
                let p = self.ports.get_mut(&id)?;
                p.cap = Some(Weak::clone(cap));
                p.waker.take()
            })
            .collect();
        Calls { offered, wakers }
    }
    /// Whose turn it is now, and the attendant, which sees to the end of that.
    fn turn(&mut self, next: Option<WaiterId>) -> Vec<CallerWaker> {
        let next = next.and_then(|id| self.wake(id));
        let attendant = self.attendant.take().map(CallerWaker::from);
        next.into_iter().chain(attendant).collect()
    }
    fn fail(&mut self, told: Vec<WaiterId>, error: &Error) -> Vec<CallerWaker> {
        let mut calls: Vec<_> = told
            .into_iter()
            .filter_map(|id| {
                let port = self.ports.get_mut(&id)?;
                port.failure = Some(error.clone());
                port.waker.take()
            })
            .collect();
        calls.extend(self.attendant.take().map(CallerWaker::from));
        calls
    }
}
impl Default for Waiting {
    fn default() -> Self {
        Self::new(OFFER_TIME)
    }
}
impl Waiting {
    pub(crate) fn new(turn: Duration) -> Self {
        Self {
            turn,
            table: SchedulerLock::default(),
        }
    }
    fn lock(&self) -> RankedGuard<'_, Table> {
        self.table.lock()
    }
    pub(crate) fn in_use(&self) -> bool {
        self.lock().plan.occupied()
    }
    #[cfg(test)]
    fn join(self: Arc<Self>, after: Option<Stamp>) -> Waiter {
        self.admit(after, Network::default(), &Permits::new(1))
            .unwrap()
    }
    pub(crate) fn admit(
        self: Arc<Self>,
        after: Option<Stamp>,
        network: Network,
        free: &Permits,
    ) -> Option<Waiter> {
        let permit = free.try_take()?;
        let mut t = self.lock();
        let id = t.plan.arrive(after, network)?;
        t.ports.insert(id, Port::default());
        drop(t);
        Some(Waiter {
            waiting: self,
            id,
            permit: Some(permit),
        })
    }
    #[cfg(test)]
    pub(crate) fn joined(&self) -> u64 {
        self.lock().plan.last
    }
    #[cfg(all(test, feature = "tokio"))]
    #[cfg(feature = "h2")]
    pub(crate) fn is_attended(&self) -> bool {
        self.lock().attendant.is_some()
    }
    pub(crate) fn offer(&self, cap: &Weak<dyn Room>, opened: Stamp, free: usize) -> Calls {
        let mut t = self.lock();
        let ids = t.plan.align(opened, free);
        t.offers(ids, cap)
    }
    pub(crate) fn trim(&self, opened: Stamp, free: usize) {
        self.lock().plan.trim(opened, free);
    }
    pub(crate) fn take(&self, opened: Stamp, free: usize, claim: Claim<'_>) -> bool {
        let own = match claim {
            Claim::Any => {
                self.trim(opened, free - 1);
                return true;
            }
            Claim::Newcomer => None,
            Claim::Waiter(w) if std::ptr::eq(self, w.waiting.as_ref()) => Some(w.id),
            Claim::Waiter(_) => return false,
        };
        self.lock().plan.take(opened, free, own)
    }
    pub(crate) fn withdraw(
        &self,
        cap: &Weak<dyn Room>,
        opened: Stamp,
        free: usize,
        id: WaiterId,
    ) -> Calls {
        let mut t = self.lock();
        t.plan.withdraw(id, opened);
        let ids = t.plan.align(opened, free);
        t.offers(ids, cap)
    }
    pub(crate) fn lapse(
        &self,
        cap: &Weak<dyn Room>,
        opened: Stamp,
        free: usize,
        now: Reading,
    ) -> (Calls, Deadline) {
        let mut t = self.lock();
        let (ids, end) = t.plan.lapse(opened, free, now, self.turn);
        (t.offers(ids, cap), end)
    }
    pub(crate) fn dial_polled(&self, id: WaiterId) {
        let mut t = self.lock();
        if Scheduler::owns(&t.plan.dials, id) {
            t.plan.polled(id);
        }
    }
    pub(crate) fn call(&self) {
        let wake = self.lock().attendant.take();
        wake_all(wake);
    }
    fn duty(&self, now: Reading, waker: &Waker) -> Task {
        let mut t = self.lock();
        t.attendant = Some(waker.clone());
        match t.plan.duty(now, self.turn) {
            Duty::Over => {
                t.attended = false;
                t.attendant = None;
                Task::Over
            }
            Duty::Wait(end) => {
                let dials = t.ports.values().filter_map(|port| port.dial.clone());
                Task::Wait(end, dials.collect())
            }
            Duty::Clear(opened) => Task::TakeDown(t.finished.remove(&opened)),
            Duty::Wake(next) => Task::Wake(next.and_then(|id| t.wake(id))),
        }
    }
    fn deserted(&self) {
        let gone = Error::new(crate::Reason::Local(crate::LocalKind::Task));
        let mut t = self.lock();
        t.attended = false;
        let told = t.plan.fail_all();
        let wakers = t.fail(told, &gone);
        let finished = std::mem::take(&mut t.finished);
        let ports = t.ports.values_mut();
        let dials: Vec<_> = ports.filter_map(|port| port.dial.take()).collect();
        drop(t);
        self.clear(finished.into_values());
        for dial in dials.iter().filter_map(Weak::upgrade) {
            dial.lost(gone.clone());
        }
        wake_all(wakers);
    }
    /// The plan counts this as one teardown, until all of them are gone.
    pub(crate) fn clear(&self, finished: impl IntoIterator<Item = Finished>) {
        finished.into_iter().for_each(discard);
        let mut t = self.lock();
        let next = t.plan.cleared();
        let wake = t.turn(next);
        drop(t);
        wake_all(wake);
    }
}
impl Waiter {
    pub(crate) fn gate(&self) -> &Arc<Waiting> {
        &self.waiting
    }
    pub(crate) fn failure(&self) -> Option<Error> {
        self.waiting.lock().ports[&self.id].failure.clone()
    }
    #[cfg(test)]
    pub(crate) fn offered(&self) -> bool {
        self.waiting.lock().plan.callers[&self.id].offer.is_some()
    }
    #[cfg(test)]
    pub(crate) fn resign(&self) -> bool {
        self.waiting.lock().plan.resign(self.id)
    }
    pub(crate) fn ticket(mut self) -> Self {
        self.permit = None;
        let old = self.waiting.lock().wake(self.id);
        discard(old);
        self
    }
    /// The one that has decided to dial has the room for it, and the connector is asked only now.
    pub(crate) fn dialing(self) -> Self {
        let mut t = self.waiting.lock();
        let next = t.plan.dial(self.id);
        let wake = t.turn(next);
        drop(t);
        wake_all(wake);
        self.ticket()
    }
    /// See [`Scheduler::hold`].
    pub(crate) fn hold(&self) -> bool {
        let mut t = self.waiting.lock();
        let held = t.plan.hold(self.id);
        let next = t.plan.turn.owner().filter(|next| *next != self.id);
        let wake = t.turn(next);
        drop(t);
        wake_all(wake);
        held
    }
    /// Tells the one that the turn was left to.
    pub(crate) fn yielded(&self, to: WaiterId) {
        let wake = self.waiting.lock().turn(Some(to));
        wake_all(wake);
    }
    pub(crate) fn watch(&self, waker: &Waker) {
        let waker = CallerWaker::new(waker);
        let mut t = self.waiting.lock();
        t.plan.polled(self.id);
        let old = t.ports.get_mut(&self.id).unwrap().waker.replace(waker);
        drop(t);
        discard(old);
    }
    pub(crate) fn immediate(&self, hidden: bool, now: Reading) -> bool {
        let mut t = self.waiting.lock();
        t.plan.quiet()
            && t.plan
                .decide(self.id, false, hidden, now, self.waiting.turn)
                == Admission::Dial
    }
    pub(crate) fn decide(
        &self,
        fallback: bool,
        hidden: bool,
        now: Reading,
    ) -> (Admission, Option<Finished>) {
        let mut t = self.waiting.lock();
        let action = t
            .plan
            .decide(self.id, fallback, hidden, now, self.waiting.turn);
        let finished = match &action {
            Admission::Collect(opened) | Admission::Discard(opened) => t.finished.remove(opened),
            _ => None,
        };
        (action, finished)
    }
    /// It waits on. If the place that it was offered is gone, whoever has the turn hears of that
    /// now, and not when the time of the offer is over.
    pub(crate) fn wait_on(&self) {
        let mut t = self.waiting.lock();
        let owner = t.plan.held_up(self.id).and_then(|id| t.wake(id));
        drop(t);
        wake_all(owner);
    }
    pub(crate) fn dials(&self, dial: Weak<dyn Driven>) -> Option<Error> {
        let mut t = self.waiting.lock();
        t.ports.get_mut(&self.id).and_then(|port| {
            port.dial = Some(dial);
            port.failure.clone()
        })
    }
    pub(crate) fn id(&self) -> WaiterId {
        self.id
    }
    pub(crate) fn help(&self, now: Reading) -> Option<Deadline> {
        self.waiting
            .lock()
            .plan
            .help(self.id, now, self.waiting.turn)
    }
    pub(crate) fn finish(
        self,
        transport: Transport,
        ticket: DialLease,
        number: Stamp,
        end: Deadline,
    ) {
        let finished = Finished { transport, ticket };
        let mut t = self.waiting.lock();
        if t.plan.finish(self.id, number, end) {
            t.finished.insert(number, finished);
        } else {
            drop(t);
            discard(finished);
        }
    }
    pub(crate) fn fail(&self, error: &Error) -> Vec<CallerWaker> {
        let mut t = self.waiting.lock();
        let told = t.plan.fail(self.id);
        t.fail(told, error)
    }
    pub(crate) fn fallback(&self, opened: Stamp) -> Vec<CallerWaker> {
        let mut t = self.waiting.lock();
        t.plan.fallback(opened);
        t.ports
            .values_mut()
            .filter_map(|p| p.waker.take())
            .collect()
    }
    pub(crate) fn attend(&self, home: &Home, clock: &straumr_base::Shared<dyn Clock>) {
        home.attend(|| {
            let mut t = self.waiting.lock();
            if t.attended || t.plan.callers[&self.id].failed {
                return None;
            }
            t.attended = true;
            drop(t);
            Some(Attendant {
                gate: Arc::downgrade(&self.waiting),
                alarm: Alarm::off(clock.clone()),
                over: false,
            })
        });
    }
}
impl Drop for Waiter {
    fn drop(&mut self) {
        let mut t = self.waiting.lock();
        let port = t.ports.remove(&self.id).unwrap();
        let left = t.plan.leave(self.id);
        let finished = left.clears.then(|| std::mem::take(&mut t.finished));
        let wake = t.turn(left.next);
        drop(t);
        self.permit = None;
        if left.offered
            && let Some(cap) = port.cap.as_ref().and_then(Weak::upgrade)
        {
            drop(cap.withdraw(self.id));
        }
        discard(port);
        wake_all(wake);
        if let Some(finished) = finished {
            self.waiting.clear(finished.into_values());
        }
    }
}
enum Task {
    /// Until then, or until it is called. Before that it looks after these, which are all the dials
    /// under way, whoever goes by which.
    Wait(Deadline, Vec<Weak<dyn Driven>>),
    Wake(Option<CallerWaker>),
    TakeDown(Option<Finished>),
    Over,
}

/// See [`Waiting`]. It is there from before it is spawned, so that a runtime that takes no more
/// tasks is noticed too. It keeps the gate only while it is polled.
struct Attendant {
    gate: Weak<Waiting>,
    alarm: Alarm,
    over: bool,
}

impl Future for Attendant {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(gate) = self.gate.upgrade() else {
            self.over = true;
            return Poll::Ready(());
        };
        loop {
            let now = straumr_base::time::now(self.alarm.cutoff().clock().as_ref());
            let end = match gate.duty(now, cx.waker()) {
                Task::Over => {
                    self.over = true;
                    return Poll::Ready(());
                }
                Task::Wake(next) => {
                    wake_all(next);
                    continue;
                }
                Task::TakeDown(finished) => {
                    gate.clear(finished);
                    continue;
                }
                Task::Wait(mut end, dials) => {
                    let mut helped = false;
                    for dial in dials.iter().filter_map(Weak::upgrade) {
                        match dial.help(now) {
                            Some(next) => end = end.earlier(next).unwrap_or(Deadline::At(now)),
                            None => helped = true,
                        }
                    }
                    if helped {
                        // Others have their turn on this thread as well.
                        straumr_base::time::repoll(cx.waker());
                        return Poll::Pending;
                    }
                    end
                }
            };
            self.alarm.set(end);
            std::task::ready!(self.alarm.poll(cx));
        }
    }
}

impl Drop for Attendant {
    fn drop(&mut self) {
        if !self.over
            && let Some(gate) = self.gate.upgrade()
        {
            gate.deserted();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Retirement;
    use crate::session::{Entry, Reservation, TestLine as Line, connection};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn exhausted_identities_return_the_admission_permit() {
        let waiting = Arc::new(Waiting::default());
        waiting.lock().plan.last = u64::MAX;
        let free = Permits::new(1);
        assert!(waiting.admit(None, Network::default(), &free).is_none());
        assert_eq!(free.available(), 1);
    }

    #[derive(Default)]
    struct Woken(AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }

    struct Route {
        room: Permits,
        waiting: Arc<Waiting>,
        count: Arc<Sequence>,
    }
    impl Route {
        fn new(permits: usize) -> Self {
            Self {
                room: Permits::new(permits),
                waiting: Arc::default(),
                count: Arc::default(),
            }
        }
        fn join(&self) -> Waiter {
            Arc::clone(&self.waiting).join(None)
        }
        fn open(&self) -> (Entry, Reservation, Line) {
            let opened = Entry::open(connection(), HttpProtocol::Http1, 1, None, None);
            let waiting = Arc::clone(&self.waiting);
            opened.0.join(self.room.clone(), waiting, &self.count);
            opened
        }
    }

    #[test]
    fn a_waker_that_panics_keeps_nobody_asleep() {
        let route = Route::new(0);
        let (entry, held, _line) = route.open();
        entry.capacity().set_max(3);
        let others = [(); 2].map(|()| {
            entry
                .reserve(straumr_base::time::Reading::system())
                .unwrap()
        });
        let waiters = [(); 3].map(|()| route.join());
        let woken = Arc::new(Woken::default());
        let seen = [0, 1].map(|index| {
            let (waker, counts) = straumr_test_wait::hostile::waker();
            waiters[index].watch(&waker);
            counts
        });
        waiters[2].watch(&Arc::clone(&woken).into());
        let pump = Arc::new(Woken::default());
        for held in others.into_iter().chain([held]) {
            entry.capacity().wake.register(&Arc::clone(&pump).into());
            // The first two are offered to one that panics each, which is nobody else's.
            assert!(!woken.0.load(SeqCst));
            drop(held);
            assert!(pump.0.swap(false, SeqCst));
        }
        assert!(entry.idle() && woken.0.load(SeqCst));
        assert_eq!(seen.map(|counter| counter.counts()), [(1, 1); 2]);

        // One that takes no part any more panics as well, and is gone.
        waiters[1].watch(&straumr_test_wait::hostile::waker().0);
        let [first, second, third] = waiters;
        let taken = [&second, &third].map(|w| look(&entry, w));
        assert!(taken.iter().all(Option::is_some));
        let last = look(&entry, &second);
        assert!(last.is_none(), "it is offered to the first");
        drop(first);
        assert_eq!(route.waiting.lock().plan.callers.len(), 2);
    }

    impl Route {
        fn offers(&self) -> Vec<WaiterId> {
            let table = self.waiting.lock();
            table
                .plan
                .callers
                .iter()
                .filter_map(|(&id, c)| c.offer.map(|_| id))
                .collect()
        }
    }
    fn look(entry: &Entry, waiter: &Waiter) -> Option<Reservation> {
        entry.reserve_at(straumr_base::time::Reading::system(), Claim::Waiter(waiter))
    }

    #[test]
    fn equal_waiter_numbers_from_different_routes_cannot_take_an_offer() {
        let route = Route::new(1);
        let other = Route::new(1);
        let (entry, held, _line) = route.open();
        let ours = route.join();
        let theirs = other.join();
        assert_eq!(ours.id, theirs.id);
        drop(held);
        assert!(look(&entry, &theirs).is_none());
        assert!(look(&entry, &ours).is_some());
    }

    #[test]
    fn a_place_is_offered_in_the_order_of_arrival() {
        let route = Route::new(1);
        let (entry, held, _line) = route.open();
        let [first, second] = [(); 2].map(|()| route.join());
        drop(held);
        let late = route.join();
        assert!(look(&entry, &second).is_none() && look(&entry, &late).is_none());
        assert!(entry.idle(), "an offer is no claim");
        let held = look(&entry, &first).unwrap();
        assert!(route.offers().is_empty());
        drop(first);
        drop(held);
        // One that gives up hands it on.
        assert_eq!(route.offers(), [second.id]);
        drop(second);
        assert_eq!(route.offers(), [late.id]);
        // Who cannot wait takes it all the same, and the offer is over.
        let held = entry
            .reserve(straumr_base::time::Reading::system())
            .unwrap();
        assert!(route.offers().is_empty());
        drop(held);
        assert_eq!(route.offers(), [late.id]);
        // So it is with a connection that takes no more requests.
        entry.capacity().drain(Retirement::GoAway);
        assert!(route.offers().is_empty() && !late.offered());
    }

    /// A caller whose last connection was lost comes first, and has no use for a place on one
    /// that was there by then.
    #[test]
    fn connections_from_before_a_loss_are_offered_to_others_only() {
        let route = Route::new(0);
        let (old, busy, _line) = route.open();
        let (lost, held, _lost_line) = route.open();
        lost.capacity().drain(Retirement::GoAway);
        drop(held);
        let after = lost.capacity().retired().unwrap();
        lost.capacity().drain(Retirement::PeerClosed);
        assert_eq!(lost.capacity().retired(), Some(after), "once and for all");
        let again = Arc::clone(&route.waiting).join(Some(after));
        let (new, other, _new_line) = route.open();
        let any = route.join();
        drop(busy);
        assert_eq!(route.offers(), [any.id]);
        drop(other);
        // Indexed by waiter, independent of the order of the two releases.
        assert_eq!(route.offers(), [again.id, any.id]);
        {
            let table = route.waiting.lock();
            for (id, entry) in [(again.id, &new), (any.id, &old)] {
                assert!(std::ptr::addr_eq(
                    table.ports[&id].cap.as_ref().unwrap().as_ptr(),
                    Arc::as_ptr(&entry.capacity()),
                ));
            }
        }
        assert!(look(&new, &again).is_some());
        drop(any);
        assert_eq!(route.offers(), [again.id]);
        // Alone it is offered no other from before either.
        let _late = Arc::clone(&route.waiting).join(Some(route.count.issue()));
        drop(again);
        assert!(route.offers().is_empty());
    }

    #[test]
    fn a_newcomer_takes_what_is_not_offered() {
        let route = Route::new(1);
        let (entry, held, _line) = route.open();
        let waiter = route.join();
        drop(held);
        entry.capacity().set_max(2);
        assert_eq!(route.offers(), [waiter.id]);
        let come = || entry.reserve_at(straumr_base::time::Reading::system(), Claim::Newcomer);
        let _one = come().expect("one of the two is offered to nobody");
        assert!(come().is_none());
        assert_eq!(route.offers(), [waiter.id]);
        assert!(look(&entry, &waiter).is_some());
        assert_eq!(route.waiting.joined(), 1);
    }

    /// The one that goes has its offer from the one connection. That lowers its
    /// limit, and the other has a place free.
    #[test]
    fn who_is_about_to_go_gets_no_offer() {
        let route = Route::new(2);
        let [(one, held, _line), (two, busy, _other)] = [(); 2].map(|()| route.open());
        let [first, second] = [(); 2].map(|()| route.join());
        drop(held);
        assert_eq!(route.offers(), [first.id]);
        route
            .waiting
            .lock()
            .plan
            .callers
            .get_mut(&first.id)
            .unwrap()
            .presence = Presence::Absent;
        one.capacity().set_max(0);
        assert!(route.offers().is_empty());
        drop(busy);
        assert_eq!(route.offers(), [second.id]);
        drop(first);
        assert!(look(&two, &second).is_some());
    }

    /// A caller that has the gate decides to dial while a place comes free.
    #[test]
    fn an_offer_that_comes_during_the_last_look_is_seen() {
        let route = Route::new(1);
        let (entry, held, _line) = route.open();
        let waiter = route.join();
        assert!(look(&entry, &waiter).is_none());
        drop(held);
        assert!(!waiter.resign());
        let held = look(&entry, &waiter).unwrap();
        assert!(waiter.resign());
        drop(held);
        assert!(route.offers().is_empty(), "it goes on without one");
        waiter.watch(Waker::noop());
        assert!(look(&entry, &waiter).is_some());
    }

    /// Whoever has the turn waits only as long as somebody can still take the place.
    #[test]
    fn a_turn_is_not_held_up_by_an_offer_that_came_to_nothing() {
        for taken in [true, false] {
            let route = Route::new(1);
            let (entry, held, _line) = route.open();
            let [first, second] = [(); 2].map(|()| route.join());
            drop(held);
            let now = straumr_base::time::Reading::system();
            let woken = Arc::new(Woken::default());
            second.watch(&Arc::clone(&woken).into());
            let blocked = second.decide(false, true, now).0;
            assert_eq!(
                blocked,
                Admission::Blocked(Deadline::after(now, OFFER_TIME))
            );
            first.wait_on();
            assert!(!woken.0.load(SeqCst), "the offer stands");
            let _held = taken.then(|| entry.reserve(now).unwrap());
            if !taken {
                entry.capacity().drain(Retirement::GoAway);
            }
            first.watch(Waker::noop());
            assert_eq!(first.decide(false, false, now).0, Admission::Wait);
            first.wait_on();
            assert!(woken.0.load(SeqCst));
            assert_eq!(second.decide(false, false, now).0, Admission::Dial);
        }
    }

    #[test]
    fn an_offer_that_nobody_takes_goes_on_to_the_next() {
        let route = Route::new(1);
        let (entry, held, _line) = route.open();
        let [parked, second] = [(); 2].map(|()| route.join());
        drop(held);
        let cap = entry.capacity();
        let start = straumr_base::time::Reading::system();
        let end = Deadline::after(start, OFFER_TIME);
        assert_eq!(cap.lapse(start), end);
        assert_eq!(cap.lapse(start + OFFER_TIME / 2), end);
        assert_eq!(route.offers(), [parked.id]);
        let late = start + OFFER_TIME;
        assert_eq!(cap.lapse(late), Deadline::after(late, OFFER_TIME));
        assert_eq!(route.offers(), [second.id]);
        // With nobody else there it is free for all, and the pump has no more to do.
        assert_eq!(cap.lapse(late + OFFER_TIME), Deadline::Never);
        assert!(route.offers().is_empty());
        // Polled again, it is before the other as it was.
        let held = entry
            .reserve(straumr_base::time::Reading::system())
            .unwrap();
        second.watch(Waker::noop());
        parked.watch(Waker::noop());
        drop(held);
        assert_eq!(route.offers(), [parked.id]);
    }
}
