//! The checkouts that would take a place on any connection of one route.
use super::*;
use std::{
    sync::{Mutex, MutexGuard, PoisonError, Weak},
    task::Waker,
};

/// Shared by the callers that wait and by the connections of the route, those
/// that come later too, so no connection has to be told who waits for it.
///
/// A place that comes free is not given to one of the callers. Everybody is
/// woken and the first to look has it: nobody can say whether the one that waited
/// longest is still polled.
///
/// This lock is the last in the order: pool, slots, capacity, waiting.
#[derive(Default)]
pub(crate) struct Waiting(Mutex<Table>);

#[derive(Default)]
struct Table {
    last: u64,
    waiters: BTreeMap<u64, Option<Waker>>,
    /// Connections that are idle beyond the limit of the origin and stay open for
    /// the callers above. Never more than those, and each at most once.
    spares: Vec<Weak<Capacity>>,
}

/// A caller that waits. What comes free from here on is kept for it, or for
/// whoever is faster, until this is dropped. So keep it until the last look for
/// a place, and drop it without the lock of the pool.
pub(crate) struct Waiter {
    waiting: Arc<Waiting>,
    id: u64,
}

/// Callers to wake, which dropping this does. That can run any code, so no lock
/// may be held.
#[derive(Default)]
#[must_use]
pub(crate) struct Calls(Vec<Waker>);

impl Drop for Calls {
    fn drop(&mut self) {
        to_each(std::mem::take(&mut self.0), Waker::wake);
    }
}

impl Waiting {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn join(self: Arc<Self>) -> Waiter {
        let mut table = self.lock();
        table.last += 1;
        let id = table.last;
        table.waiters.insert(id, None);
        drop(table);
        Waiter { waiting: self, id }
    }

    pub(crate) fn call(&self) -> Calls {
        let mut table = self.lock();
        Calls(
            table
                .waiters
                .values_mut()
                .filter_map(Option::take)
                .collect(),
        )
    }

    /// Whether the idle connection may stay open for a caller that waits.
    pub(super) fn keep(&self, cap: &Weak<Capacity>) -> bool {
        let mut table = self.lock();
        if table.spares.iter().any(|spare| spare.ptr_eq(cap)) {
            return true;
        }
        let wanted = table.spares.len() < table.waiters.len();
        if wanted {
            table.spares.push(Weak::clone(cap));
        }
        wanted
    }

    pub(super) fn forget(&self, cap: &Weak<Capacity>) {
        self.lock().spares.retain(|spare| !spare.ptr_eq(cap));
    }
}

impl Waiter {
    /// Look for a place after this and not before: one that comes free in between
    /// would wake nobody.
    pub(crate) fn watch(&self, waker: &Waker) {
        let mut waker = Some(waker.clone());
        if let Some(slot) = self.waiting.lock().waiters.get_mut(&self.id) {
            std::mem::swap(slot, &mut waker);
        }
        // What was there before is dropped here, without the lock.
        drop(waker);
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let mut table = self.waiting.lock();
        // Dropped last. That can panic, and the connection must be seen to first.
        let _waker = table.waiters.remove(&self.id);
        let excess = table.spares.len() > table.waiters.len();
        let spare = excess.then(|| table.spares.pop()).flatten();
        drop(table);
        // By now it can be in use, or kept for somebody else. It decides from
        // what is so then, and whoever took it off the list has to ask it.
        if let Some(cap) = spare.and_then(|spare| spare.upgrade()) {
            cap.rest();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct Route {
        room: Arc<AtomicUsize>,
        waiting: Arc<Waiting>,
    }
    impl Route {
        fn new(permits: usize) -> Self {
            Self {
                room: Arc::new(AtomicUsize::new(permits)),
                waiting: Arc::default(),
            }
        }
        fn join(&self) -> Waiter {
            Arc::clone(&self.waiting).join()
        }
        fn open(&self) -> (Entry, Reservation, Line) {
            let opened = Entry::open(1, None, None);
            opened
                .0
                .join(Arc::clone(&self.room), Arc::clone(&self.waiting));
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
        let waiters = [(); 3].map(|()| route.join());
        let woken = Arc::new(Woken::default());
        waiters[0].watch(&Arc::new(Bad).into());
        waiters[1].watch(&Arc::new(Bad).into());
        waiters[2].watch(&Arc::clone(&woken).into());
        let (entry, held, _line) = route.open();
        let pump = Arc::new(Woken::default());
        entry.capacity().wake.register(&Arc::clone(&pump).into());
        let dropped = std::panic::AssertUnwindSafe(|| drop(held));
        assert!(std::panic::catch_unwind(dropped).is_err());
        assert!(woken.0.load(SeqCst) && pump.0.load(SeqCst));
        assert!(entry.idle());
    }
}
