//! The checkouts that would take a place on any connection of one route.
use super::pipe::Room;
use super::*;
use crate::locks::WaitingLock;
use std::sync::{Weak, atomic::AtomicUsize};
use straumr_base::{
    RankedGuard, nothing_locked,
    wakers::{CallerWaker, handoff},
};

/// Shared by the callers that wait and by the connections of the route, those
/// that come later too, so no connection has to be told who waits for it.
///
/// A place that comes free is offered to the caller that has waited longest, and
/// only that one is woken. The offer is no claim: the place stays free in its
/// connection, which can go idle, expire or be evicted as if there were none. All
/// it does is that other callers that can wait do not see the place. Without it a
/// caller that comes back for the next request has its old place again before
/// anybody who was woken has run, each time.
///
/// Nobody can say whether that caller is still polled. A future that is kept and
/// not polled, in a `select!` for one, must not cost others the place. So an offer
/// lapses after [`OFFER_TIME`], for which the pump of the connection wakes, and
/// that caller gets no other until it is polled again. It keeps its turn.
///
/// There are two who take a place without a look at offers: a caller that cannot
/// wait for one, and one that is about to return the failure of a shared dial.
/// Whoever has the turn to dial waits for a place that only an offer hides from it, but
/// no longer than an offer lasts.
///
/// A caller that makes its request again after a connection was lost wants none that
/// was in the pool before that. It has its turn like the others, and is offered
/// places on later connections only.
pub(crate) struct Waiting {
    table: WaitingLock<Table>,
    turn: Duration,
}

impl Default for Waiting {
    fn default() -> Self {
        Self::new(OFFER_TIME)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct WaiterId(u64);

#[derive(Default)]
struct Table {
    last: u64,
    /// In the order in which they came.
    waiters: BTreeMap<WaiterId, Seat>,
    /// At most one for each of them, and for each connection no more than it has
    /// places free.
    offers: BTreeMap<WaiterId, Offer>,
    /// The last to have the turn to dial. It can be waiting because of an offer to another. It
    /// is woken when anybody leaves, since that can be what it waits for.
    first: Option<WaiterId>,
}

#[derive(Default)]
struct Seat {
    waker: Option<CallerWaker>,
    /// It gets no offer: it is about to leave, or let one lapse and was not polled
    /// since.
    absent: bool,
    /// Only connections that came into the pool after this are of use to it.
    after: Option<Stamp>,
}

struct Offer {
    waiter: WaiterId,
    cap: Weak<dyn Room>,
    /// Set by the pump when it first sees the offer.
    end: Option<Deadline>,
}

impl Table {
    /// Takes back the offers of a connection that are more than its free places, the
    /// latest first, and returns how many are left. Whoever loses one was woken for
    /// it and has not looked since, so it needs no other wake.
    fn trim(&mut self, cap: &Weak<dyn Room>, free: usize) -> usize {
        let mut held = 0;
        self.offers.retain(|_, offer| {
            let own = offer.cap.ptr_eq(cap);
            held += usize::from(own);
            !own || held <= free
        });
        held.min(free)
    }

    /// Brings the offers of a connection in line with its free places.
    fn align(&mut self, cap: &Weak<dyn Room>, opened: Stamp, free: usize) -> Calls {
        let mut held = self.trim(cap, free);
        let mut calls = Calls::default();
        if held == free {
            return calls;
        }
        for (&waiter, seat) in &mut self.waiters {
            if seat.absent || !opened.newer_than(seat.after) || self.offers.contains_key(&waiter) {
                continue;
            }
            self.offers.insert(
                waiter,
                Offer {
                    waiter,
                    cap: Weak::clone(cap),
                    end: None,
                },
            );
            calls.offered = true;
            calls.wakers.extend(seat.waker.take());
            held += 1;
            if held == free {
                break;
            }
        }
        calls
    }

    fn offer_to(&self, waiter: WaiterId) -> Option<&Offer> {
        self.offers.get(&waiter)
    }
}

/// A caller that waits. Only one that has found no place is to become this: whoever is
/// in the table is offered places, and the pump arms a timer for each offer, also if the
/// caller is gone a moment later. Drop it without the lock of the pool.
pub(crate) struct Waiter {
    waiting: Arc<Waiting>,
    id: WaiterId,
    // Returned after removing the registration, including on cancellation.
    _permit: Permit,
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
    pub(super) fn try_take(&self) -> Option<Permit> {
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
    pub(super) fn set_available(&self, count: usize) {
        self.free.store(count, SeqCst);
    }
}

pub(super) struct Permit(Permits);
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
    pub(super) offered: bool,
}

impl Drop for Calls {
    fn drop(&mut self) {
        // Also if there is nobody to wake this time.
        nothing_locked();
        handoff(std::mem::take(&mut self.wakers));
    }
}

impl Waiting {
    pub(crate) fn new(turn: Duration) -> Self {
        Self {
            table: WaitingLock::default(),
            turn,
        }
    }

    fn lock(&self) -> RankedGuard<'_, Table> {
        self.table.lock()
    }

    /// The caller can use connections that came into the pool after `after`. None admits any age.
    #[cfg(test)]
    fn join(self: Arc<Self>, after: Option<Stamp>) -> Waiter {
        self.admit(after, &Permits::new(1)).unwrap()
    }

    pub(crate) fn admit(self: Arc<Self>, after: Option<Stamp>, free: &Permits) -> Option<Waiter> {
        let permit = free.try_take()?;
        let mut table = self.lock();
        table.last = table.last.checked_add(1)?;
        let id = WaiterId(table.last);
        let seat = Seat {
            after,
            ..Seat::default()
        };
        table.waiters.insert(id, seat);
        drop(table);
        Some(Waiter {
            waiting: self,
            id,
            _permit: permit,
        })
    }

    /// The connection has `free` places. Its capacity is locked here and in all
    /// that follows with a `cap`, so that the number is right. `opened` is when the
    /// connection came into the pool.
    pub(super) fn offer(&self, cap: &Weak<dyn Room>, opened: Stamp, free: usize) -> Calls {
        self.lock().align(cap, opened, free)
    }

    /// The connection has no more than `free` places. Offers none.
    pub(super) fn trim(&self, cap: &Weak<dyn Room>, free: usize) {
        self.lock().trim(cap, free);
    }

    /// Whether one of the `free` places, of which there is one at least, is there for
    /// `claim`, which then takes it.
    pub(super) fn take(&self, cap: &Weak<dyn Room>, free: usize, claim: Claim<'_>) -> bool {
        let mut table = self.lock();
        let own = match claim {
            Claim::Any => {
                table.trim(cap, free - 1);
                return true;
            }
            Claim::Newcomer => None,
            Claim::Waiter(waiter) if std::ptr::eq(self, waiter.waiting.as_ref()) => Some(waiter.id),
            Claim::Waiter(_) => return false,
        };
        let here = |offer: &Offer| offer.cap.ptr_eq(cap);
        let others = table
            .offers
            .values()
            .filter(|offer| here(offer) && Some(offer.waiter) != own);
        let there = others.count() < free;
        if there && own.is_some() {
            table
                .offers
                .retain(|_, offer| Some(offer.waiter) != own || !here(offer));
        }
        there
    }

    /// How many callers have waited so far.
    #[cfg(test)]
    pub(crate) fn joined(&self) -> u64 {
        self.lock().last
    }

    /// The caller does not use its offer, which goes on to the next.
    pub(super) fn withdraw(
        &self,
        cap: &Weak<dyn Room>,
        opened: Stamp,
        free: usize,
        waiter: WaiterId,
    ) -> Calls {
        let mut table = self.lock();
        table
            .offers
            .retain(|_, offer| offer.waiter != waiter || !offer.cap.ptr_eq(cap));
        table.align(cap, opened, free)
    }

    /// Passes on the offers that have lapsed. Returns when the next one does.
    pub(super) fn lapse(
        &self,
        cap: &Weak<dyn Room>,
        opened: Stamp,
        free: usize,
        now: straumr_time::Reading,
    ) -> (Calls, Deadline) {
        let mut table = self.lock();
        let Table {
            waiters, offers, ..
        } = &mut *table;
        offers.retain(|_, offer| {
            let over = offer.cap.ptr_eq(cap)
                && offer.end.is_some_and(|end| end.passed(now).unwrap_or(true));
            if over && let Some(seat) = waiters.get_mut(&offer.waiter) {
                seat.absent = true;
            }
            !over
        });
        let calls = table.align(cap, opened, free);
        let mut next = Deadline::Never;
        for offer in table.offers.values_mut() {
            if offer.cap.ptr_eq(cap) {
                let end = offer
                    .end
                    .get_or_insert_with(|| Deadline::after(now, self.turn));
                next = next.earlier(*end).expect("one session clock");
            }
        }
        (calls, next)
    }
}

impl Waiter {
    /// Look for a place after this and not before: one that comes free in between
    /// would wake nobody.
    pub(crate) fn watch(&self, waker: &Waker) {
        let mut waker = Some(CallerWaker::new(waker));
        if let Some(seat) = self.waiting.lock().waiters.get_mut(&self.id) {
            seat.absent = false;
            std::mem::swap(&mut seat.waker, &mut waker);
        }
        // What was there before is dropped here, without the lock.
        discard(waker);
    }

    /// Before the look of a caller that has the turn to dial, and of no other.
    pub(crate) fn lead(&self) {
        self.waiting.lock().first = Some(self.id);
    }

    /// Whether it has an offer, and so has to look again if it found no place: a
    /// connection that can no longer keep an offer takes it back, so this one came
    /// during that look.
    pub(crate) fn offered(&self) -> bool {
        self.waiting.lock().offer_to(self.id).is_some()
    }

    /// Hands an offer that it does not use on to the next, for whom it is hidden
    /// until then. It gets no other, so none is lost with it.
    fn leave(&self) -> Calls {
        let mut table = self.waiting.lock();
        if let Some(seat) = table.waiters.get_mut(&self.id) {
            seat.absent = true;
        }
        let cap = table.offer_to(self.id).map(|offer| Weak::clone(&offer.cap));
        drop(table);
        let Some(cap) = cap else {
            return Calls::default();
        };
        if let Some(cap) = cap.upgrade() {
            return cap.withdraw(self.id);
        }
        let mut table = self.waiting.lock();
        table.offers.remove(&self.id);
        Calls::default()
    }

    /// It found no place and goes on without one, so it gets no offer any more.
    /// False if one came during the look, which then has to be made again. The pool
    /// is locked from that look to here.
    pub(crate) fn resign(&self) -> bool {
        let mut table = self.waiting.lock();
        if table.offer_to(self.id).is_some() {
            return false;
        }
        if let Some(seat) = table.waiters.get_mut(&self.id) {
            seat.absent = true;
        }
        true
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        // Dropped last, without the lock: they run any code.
        let mut first = Calls::default();
        let _next = self.leave();
        let mut table = self.waiting.lock();
        let _seat = table.waiters.remove(&self.id);
        if table.first == Some(self.id) {
            table.first = None;
        }
        let id = table.first;
        if let Some(seat) = id.and_then(|id| table.waiters.get_mut(&id)) {
            first.wakers.extend(seat.waker.take());
        }
        drop(table);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_identities_return_the_admission_permit() {
        let waiting = Arc::new(Waiting::default());
        waiting.lock().last = u64::MAX;
        let free = Permits::new(1);
        assert!(waiting.admit(None, &free).is_none());
        assert_eq!(free.available(), 1);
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
            let opened = Entry::open(connection(), Protocol::Http1, 1, None, None);
            let waiting = Arc::clone(&self.waiting);
            opened.0.join(self.room.clone(), waiting, &self.count);
            opened
        }
    }

    #[test]
    fn a_waker_that_panics_keeps_nobody_asleep() {
        #[derive(Default)]
        struct Woken(AtomicBool);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, SeqCst);
            }
        }
        let route = Route::new(0);
        let (entry, held, _line) = route.open();
        entry.capacity().set_max(3);
        let others = [(); 2].map(|()| entry.reserve(straumr_time::Reading::system()).unwrap());
        let waiters = [(); 3].map(|()| route.join());
        let woken = Arc::new(Woken::default());
        let seen = [0, 1].map(|index| {
            let (waker, counts) = straumr_test_support::hostile::waker();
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
        waiters[1].watch(&straumr_test_support::hostile::waker().0);
        let [first, second, third] = waiters;
        let taken = [&second, &third].map(|w| look(&entry, w));
        assert!(taken.iter().all(Option::is_some));
        let last = look(&entry, &second);
        assert!(last.is_none(), "it is offered to the first");
        drop(first);
        assert_eq!(route.waiting.lock().waiters.len(), 2);
    }

    impl Route {
        fn offers(&self) -> Vec<WaiterId> {
            let table = self.waiting.lock();
            table.offers.keys().copied().collect()
        }
    }
    fn look(entry: &Entry, waiter: &Waiter) -> Option<Reservation> {
        entry.reserve_at(straumr_time::Reading::system(), Claim::Waiter(waiter))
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
        let held = entry.reserve(straumr_time::Reading::system()).unwrap();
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
                    table.offers[&id].cap.as_ptr(),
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
        let come = || entry.reserve_at(straumr_time::Reading::system(), Claim::Newcomer);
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
            .waiters
            .get_mut(&first.id)
            .unwrap()
            .absent = true;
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

    #[test]
    fn an_offer_that_nobody_takes_goes_on_to_the_next() {
        let route = Route::new(1);
        let (entry, held, _line) = route.open();
        let [parked, second] = [(); 2].map(|()| route.join());
        drop(held);
        let cap = entry.capacity();
        let start = straumr_time::Reading::system();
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
        let held = entry.reserve(straumr_time::Reading::system()).unwrap();
        second.watch(Waker::noop());
        parked.watch(Waker::noop());
        drop(held);
        assert_eq!(route.offers(), [parked.id]);
    }
}
