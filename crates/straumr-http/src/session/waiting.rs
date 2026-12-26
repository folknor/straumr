//! The checkouts that would take a place on any connection of one route.
use super::*;
use std::{
    sync::{MutexGuard, Weak},
    task::Waker,
};
use straumr_base::Lock;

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
/// Whoever has the gate, and so may dial, waits for a place that only an offer
/// hides from it, but no longer than an offer lasts.
///
/// A caller that makes its request again after a connection was lost wants none that
/// was in the pool before that. It has its turn like the others, and is offered
/// places on later connections only.
///
/// This lock is the last in the order: pool, slots, capacity, waiting.
#[derive(Default)]
pub(crate) struct Waiting(Lock<Table>);

#[derive(Default)]
struct Table {
    last: u64,
    /// In the order in which they came.
    waiters: BTreeMap<u64, Seat>,
    /// At most one for each of them, and for each connection no more than it has
    /// places free.
    offers: Vec<Offer>,
    /// The one that has the gate and only waits because of an offer to another. It
    /// is woken when anybody leaves, since that can be what it waits for.
    first: Option<u64>,
    /// Connections that are idle beyond the limit of the origin and stay open for
    /// the callers above, each at most once, from the first that came into the pool
    /// to the last. There is a caller for each of them that can use it: see
    /// [`Self::wanted`].
    spares: Vec<Spare>,
}

#[derive(Default)]
struct Seat {
    waker: Option<Waker>,
    /// It gets no offer: it is about to leave, or let one lapse and was not polled
    /// since.
    absent: bool,
    /// Only connections that came into the pool after this are of use to it.
    after: u64,
}

struct Spare {
    cap: Weak<Capacity>,
    /// When it came into the pool.
    opened: u64,
}

struct Offer {
    waiter: u64,
    cap: Weak<Capacity>,
    /// Set by the pump when it first sees the offer.
    end: Option<Deadline>,
}

impl Table {
    /// Takes back the offers of a connection that are more than its free places, the
    /// latest first, and returns how many are left. Whoever loses one was woken for
    /// it and has not looked since, so it needs no other wake.
    fn trim(&mut self, cap: &Weak<Capacity>, free: usize) -> usize {
        let mut held = 0;
        self.offers.retain(|offer| {
            let own = offer.cap.ptr_eq(cap);
            held += usize::from(own);
            !own || held <= free
        });
        held.min(free)
    }

    /// Whether the callers that wait can use all of the spares, one each. Whoever can
    /// use one can use all that are newer. So it is enough to look, for each, whether
    /// as many callers can use it as there are spares up to it. When this no longer
    /// holds because one caller has left, it does again without the oldest spare.
    fn wanted(&self) -> bool {
        self.spares.iter().enumerate().all(|(i, spare)| {
            let seats = self.waiters.values();
            seats.filter(|seat| seat.after < spare.opened).count() > i
        })
    }

    /// Brings the offers of a connection in line with its free places.
    fn align(&mut self, cap: &Weak<Capacity>, opened: u64, free: usize) -> Calls {
        let mut held = self.trim(cap, free);
        let mut calls = Calls::default();
        if held == free {
            return calls;
        }
        for (&waiter, seat) in &mut self.waiters {
            if seat.absent
                || seat.after >= opened
                || self.offers.iter().any(|offer| offer.waiter == waiter)
            {
                continue;
            }
            self.offers.push(Offer {
                waiter,
                cap: Weak::clone(cap),
                end: None,
            });
            calls.offered = true;
            calls.wakers.extend(seat.waker.take());
            held += 1;
            if held == free {
                break;
            }
        }
        calls
    }

    fn offer_to(&self, waiter: u64) -> Option<&Offer> {
        self.offers.iter().find(|offer| offer.waiter == waiter)
    }
}

/// A caller that waits. Only one that has found no place is to become this: whoever is
/// in the table is offered places, and the pump arms a timer for each offer, also if the
/// caller is gone a moment later. What comes free from here on is kept for it, or for
/// whoever is before it, until this is dropped. So keep it until the last look for
/// a place, and drop it without the lock of the pool.
pub(crate) struct Waiter {
    waiting: Arc<Waiting>,
    id: u64,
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
    wakers: Vec<Waker>,
    /// There is a new offer, also if its caller has left no waker yet. The pump has
    /// to be woken for it, to see to its end.
    pub(super) offered: bool,
}

impl Drop for Calls {
    fn drop(&mut self) {
        to_each(std::mem::take(&mut self.wakers), Waker::wake);
    }
}

impl Waiting {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock()
    }

    /// The caller can use connections that came into the pool after `after`. Zero is
    /// before all of them.
    pub(crate) fn join(self: Arc<Self>, after: u64) -> Waiter {
        let mut table = self.lock();
        table.last += 1;
        let id = table.last;
        let seat = Seat {
            after,
            ..Seat::default()
        };
        table.waiters.insert(id, seat);
        drop(table);
        Waiter { waiting: self, id }
    }

    /// The connection has `free` places. Its capacity is locked here and in all
    /// that follows with a `cap`, so that the number is right. `opened` is when the
    /// connection came into the pool.
    pub(super) fn offer(&self, cap: &Weak<Capacity>, opened: u64, free: usize) -> Calls {
        self.lock().align(cap, opened, free)
    }

    /// The connection has no more than `free` places. Offers none.
    pub(super) fn trim(&self, cap: &Weak<Capacity>, free: usize) {
        self.lock().trim(cap, free);
    }

    /// Whether one of the `free` places, of which there is one at least, is there for
    /// `claim`, which then takes it.
    pub(super) fn take(&self, cap: &Weak<Capacity>, free: usize, claim: Claim<'_>) -> bool {
        let mut table = self.lock();
        let own = match claim {
            Claim::Any => {
                table.trim(cap, free - 1);
                return true;
            }
            Claim::Newcomer => None,
            Claim::Waiter(waiter) => Some(waiter.id),
        };
        let here = |offer: &Offer| offer.cap.ptr_eq(cap);
        let others = table
            .offers
            .iter()
            .filter(|offer| here(offer) && Some(offer.waiter) != own);
        let there = others.count() < free;
        if there && own.is_some() {
            table
                .offers
                .retain(|offer| Some(offer.waiter) != own || !here(offer));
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
        cap: &Weak<Capacity>,
        opened: u64,
        free: usize,
        waiter: u64,
    ) -> Calls {
        let mut table = self.lock();
        table
            .offers
            .retain(|offer| offer.waiter != waiter || !offer.cap.ptr_eq(cap));
        table.align(cap, opened, free)
    }

    /// Passes on the offers that have lapsed. Returns when the next one does.
    pub(super) fn lapse(
        &self,
        cap: &Weak<Capacity>,
        opened: u64,
        free: usize,
        now: Instant,
    ) -> (Calls, Deadline) {
        let mut table = self.lock();
        let Table {
            waiters, offers, ..
        } = &mut *table;
        offers.retain(|offer| {
            let over = offer.cap.ptr_eq(cap) && offer.end.is_some_and(|end| end.passed(now));
            if over && let Some(seat) = waiters.get_mut(&offer.waiter) {
                seat.absent = true;
            }
            !over
        });
        let calls = table.align(cap, opened, free);
        let mut next = Deadline::NEVER;
        for offer in &mut table.offers {
            if offer.cap.ptr_eq(cap) {
                let end = offer
                    .end
                    .get_or_insert_with(|| Deadline::after(now, OFFER_TIME));
                next = next.min(*end);
            }
        }
        (calls, next)
    }

    /// Whether the idle connection may stay open for a caller that waits.
    pub(super) fn keep(&self, cap: &Weak<Capacity>, opened: u64) -> bool {
        let mut table = self.lock();
        if table.spares.iter().any(|spare| spare.cap.ptr_eq(cap)) {
            return true;
        }
        let at = table.spares.partition_point(|spare| spare.opened < opened);
        let cap = Weak::clone(cap);
        table.spares.insert(at, Spare { cap, opened });
        let wanted = table.wanted();
        if !wanted {
            table.spares.remove(at);
        }
        wanted
    }

    pub(super) fn forget(&self, cap: &Weak<Capacity>) {
        self.lock().spares.retain(|spare| !spare.cap.ptr_eq(cap));
    }
}

impl Waiter {
    /// Look for a place after this and not before: one that comes free in between
    /// would wake nobody.
    pub(crate) fn watch(&self, waker: &Waker) {
        let mut waker = Some(waker.clone());
        if let Some(seat) = self.waiting.lock().waiters.get_mut(&self.id) {
            seat.absent = false;
            std::mem::swap(&mut seat.waker, &mut waker);
        }
        // What was there before is dropped here, without the lock.
        drop(waker);
    }

    /// Before the look of a caller that has the gate.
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
        table.offers.retain(|offer| offer.waiter != self.id);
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
        // Dropped last. They can panic, and the connection must be seen to first.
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
        let spare = (!table.wanted()).then(|| table.spares.remove(0));
        drop(table);
        // By now it can be in use, or kept for somebody else. It decides from
        // what is so then, and whoever took it off the list has to ask it.
        if let Some(cap) = spare.and_then(|spare| spare.cap.upgrade()) {
            cap.rest();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    struct Route {
        room: Arc<AtomicUsize>,
        waiting: Arc<Waiting>,
        count: Arc<AtomicU64>,
    }
    impl Route {
        fn new(permits: usize) -> Self {
            Self {
                room: Arc::new(AtomicUsize::new(permits)),
                waiting: Arc::default(),
                count: Arc::default(),
            }
        }
        fn join(&self) -> Waiter {
            Arc::clone(&self.waiting).join(0)
        }
        fn open(&self) -> (Entry, Reservation, Line) {
            let opened = Entry::open(1, None, None);
            let waiting = Arc::clone(&self.waiting);
            opened.0.join(Arc::clone(&self.room), waiting, &self.count);
            opened
        }
        fn spares(&self) -> usize {
            self.waiting.lock().spares.len()
        }
        fn room(&self) -> usize {
            self.room.load(SeqCst)
        }
    }

    #[test]
    fn no_more_connections_stay_than_callers_wait() {
        let route = Route::new(0);
        let (one, two) = (route.join(), route.join());
        let opened = [(); 3].map(|()| route.open());
        let connections = opened.map(|(entry, held, line)| {
            drop(held);
            (entry, line)
        });
        let left = || connections.each_ref().map(|(entry, _)| entry.leaving());
        assert_eq!(left(), [false, false, true]);
        drop(one);
        assert_eq!(left().into_iter().filter(|gone| !gone).count(), 1);
        drop(two);
        assert_eq!(left(), [true; 3]);
        assert_eq!((route.spares(), route.room()), (0, 0));
    }

    #[test]
    fn a_spare_takes_a_permit_that_came_back_when_nobody_waits_any_more() {
        let route = Route::new(1);
        let (other, held, _other_line) = route.open();
        drop(held);
        assert_eq!(route.room(), 0);
        let waiter = route.join();
        let (entry, held, _line) = route.open();
        drop(held);
        assert_eq!(route.spares(), 1);
        drop(other);
        assert_eq!(route.room(), 1);
        drop(waiter);
        assert!(entry.idle());
        assert_eq!((route.spares(), route.room()), (0, 0));
        drop(entry);
        assert_eq!(route.room(), 1);
    }

    /// A caller that goes takes a spare off the list and asks it afterwards.
    /// In between it can have been used and kept again for somebody else.
    #[test]
    fn a_late_question_does_not_cost_the_next_caller_its_spare() {
        let route = Route::new(0);
        let _waiter = route.join();
        let (entry, held, _line) = route.open();
        drop(held);
        let cap = entry.capacity();
        for listed in [true, false] {
            if !listed {
                route.waiting.lock().spares.clear();
            }
            cap.rest();
            assert!(entry.idle());
            assert_eq!(route.spares(), 1);
        }
        // In use it is on no list, and the question changes nothing.
        let held = entry.reserve().unwrap();
        cap.rest();
        assert_eq!(route.spares(), 0);
        drop(held);
        // A permit that is there by then takes it off the list.
        route.room.store(1, SeqCst);
        cap.rest();
        assert!(entry.idle());
        assert_eq!((route.spares(), route.room()), (0, 0));
    }

    #[test]
    fn a_waker_that_panics_keeps_nobody_asleep() {
        struct Bad;
        impl std::task::Wake for Bad {
            fn wake(self: Arc<Self>) {
                panic!("a waker that panics");
            }
        }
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
        let others = [(); 2].map(|()| entry.reserve().unwrap());
        let waiters = [(); 3].map(|()| route.join());
        let woken = Arc::new(Woken::default());
        waiters[0].watch(&Arc::new(Bad).into());
        waiters[1].watch(&Arc::new(Bad).into());
        waiters[2].watch(&Arc::clone(&woken).into());
        let pump = Arc::new(Woken::default());
        for held in others.into_iter().chain([held]) {
            entry.capacity().wake.register(&Arc::clone(&pump).into());
            // The first two are offered to one that panics each.
            let dropped = std::panic::AssertUnwindSafe(|| drop(held));
            let panicked = std::panic::catch_unwind(dropped).is_err();
            assert_eq!(panicked, !woken.0.load(SeqCst));
            assert!(pump.0.swap(false, SeqCst));
        }
        assert!(entry.idle());

        // One that takes no part any more panics as well, and is gone.
        waiters[1].watch(&Arc::new(Bad).into());
        let [first, second, third] = waiters;
        let taken = [&second, &third].map(|w| look(&entry, w));
        assert!(taken.iter().all(Option::is_some));
        let last = look(&entry, &second);
        assert!(last.is_none(), "it is offered to the first");
        let dropped = std::panic::AssertUnwindSafe(|| drop(first));
        assert!(std::panic::catch_unwind(dropped).is_err());
        assert_eq!(route.waiting.lock().waiters.len(), 2);
    }

    impl Route {
        fn offers(&self) -> Vec<u64> {
            let table = self.waiting.lock();
            table.offers.iter().map(|offer| offer.waiter).collect()
        }
    }
    fn look(entry: &Entry, waiter: &Waiter) -> Option<Reservation> {
        entry.reserve_at(Instant::now(), Claim::Waiter(waiter))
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
        let held = entry.reserve().unwrap();
        assert!(route.offers().is_empty());
        drop(held);
        assert_eq!(route.offers(), [late.id]);
        // So it is with a connection that takes no more requests.
        entry.capacity().drain(Retirement::GoAway);
        assert!(route.offers().is_empty() && !late.offered());
    }

    /// A caller whose last connection was lost comes first, and has no use for one that
    /// was there by then: not for a place on it, and not for it to stay open.
    #[test]
    fn connections_from_before_a_loss_are_kept_and_offered_to_others_only() {
        let route = Route::new(0);
        let (old, busy, _line) = route.open();
        let (lost, held, _lost_line) = route.open();
        lost.capacity().drain(Retirement::GoAway);
        drop(held);
        let after = lost.capacity().retired().unwrap();
        lost.capacity().drain(Retirement::PeerClosed);
        assert_eq!(lost.capacity().retired(), Some(after), "once and for all");
        let again = Arc::clone(&route.waiting).join(after);
        let (new, other, _new_line) = route.open();
        let any = route.join();
        drop(busy);
        assert_eq!(route.offers(), [any.id]);
        drop(other);
        assert_eq!(route.offers(), [any.id, again.id]);
        assert!(look(&new, &again).is_some());
        assert_eq!(route.spares(), 2);
        drop(any);
        assert!(old.leaving() && !new.leaving());
        assert_eq!(route.offers(), [again.id]);
        // Alone it keeps no other from before either.
        let (older, held, _line) = route.open();
        let late = Arc::clone(&route.waiting).join(u64::MAX);
        drop(again);
        assert!(new.leaving());
        drop(held);
        assert!(older.leaving());
        drop(late);
    }

    #[test]
    fn a_newcomer_takes_what_is_not_offered() {
        let route = Route::new(1);
        let (entry, held, _line) = route.open();
        let waiter = route.join();
        drop(held);
        entry.capacity().set_max(2);
        assert_eq!(route.offers(), [waiter.id]);
        let come = || entry.reserve_at(Instant::now(), Claim::Newcomer);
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
        let start = Instant::now();
        let end = Deadline::after(start, OFFER_TIME);
        assert_eq!(cap.lapse(start), end);
        assert_eq!(cap.lapse(start + OFFER_TIME / 2), end);
        assert_eq!(route.offers(), [parked.id]);
        let late = start + OFFER_TIME;
        assert_eq!(cap.lapse(late), Deadline::after(late, OFFER_TIME));
        assert_eq!(route.offers(), [second.id]);
        // With nobody else there it is free for all, and the pump has no more to do.
        assert_eq!(cap.lapse(late + OFFER_TIME), Deadline::NEVER);
        assert!(route.offers().is_empty());
        // Polled again, it is before the other as it was.
        let held = entry.reserve().unwrap();
        second.watch(Waker::noop());
        parked.watch(Waker::noop());
        drop(held);
        assert_eq!(route.offers(), [parked.id]);
    }
}
