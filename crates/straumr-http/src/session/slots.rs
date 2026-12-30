//! The client's connection slots: who holds each one, and who waits for one.
use super::pipe::Room;
use super::*;
use crate::locks::SlotsLock;
use std::{collections::VecDeque, future::poll_fn};
use straumr_base::{
    RankedGuard,
    wakers::{CallerWaker, handoff},
};
use straumr_diagnostics::ConnectionId;

/// Every connection holds a slot from its dial until its pump and its socket
/// are gone, which is some time after it stopped taking requests.
///
/// Whether a wait for a slot can end is asked of the connections that hold
/// them, so nobody has to remember who closed or evicted what. There are never
/// more callers waiting than held slots of connections that are leaving, which
/// cannot be undone. A slot that comes back goes to the caller that has waited
/// longest, and a newcomer cannot take it.
pub(crate) struct Slots {
    max: crate::ConnectionCount,
    /// Of all connections here.
    purpose: ClientPurpose,
    table: SlotsLock<Table>,
}

#[derive(Default)]
struct Table {
    /// Without a connection while it is being dialed.
    held: BTreeMap<ConnectionId, Option<Arc<dyn Room>>>,
    /// Not empty only while every slot is held.
    queue: VecDeque<(ConnectionId, Wait)>,
}

#[derive(Default)]
struct Wait {
    claimed: bool,
    waker: Option<CallerWaker>,
}
pub(crate) struct Granted(Slot);
pub(super) struct Serving(Slot);

/// A slot, or a place in the queue for one. Dropping it gives up either.
pub(crate) struct Slot {
    slots: Arc<Slots>,
    connection: ClientConnection,
}

impl Slots {
    pub(crate) fn purpose(&self) -> ClientPurpose {
        self.purpose
    }

    pub(crate) fn new(max: crate::ConnectionCount, purpose: ClientPurpose) -> Arc<Self> {
        Arc::new(Self {
            max,
            purpose,
            table: SlotsLock::default(),
        })
    }

    fn lock(&self) -> RankedGuard<'_, Table> {
        self.table.lock()
    }

    /// A free slot, or a wait for one that is on its way back and that nobody
    /// else is waiting for. How long that takes is up to the pump that holds
    /// it: its executor has to run, and its socket has to be dropped.
    pub(crate) fn claim(self: &Arc<Self>) -> Option<Slot> {
        let mut table = self.lock();
        let free = table.held.len() < self.max.get();
        if !free {
            // Leaving is irreversible. Stop as soon as one more departure
            // than queued callers is certain, even in a very large pool.
            let mut leaving = table.held.values().flatten().filter(|c| c.leaving());
            leaving.nth(table.queue.len())?;
        }
        // What is dialled for this slot has the number from its first step on.
        let connection = ClientConnection::next(self.purpose);
        let id = connection.id;
        if free {
            table.held.insert(id, None);
        } else {
            table.queue.push_back((id, Wait::default()));
        }
        drop(table);
        Some(Slot {
            slots: Arc::clone(self),
            connection,
        })
    }
}

impl Slot {
    /// The connection that it is for.
    pub(crate) fn connection(&self) -> ClientConnection {
        self.connection
    }
    fn id(&self) -> ConnectionId {
        self.connection.id
    }

    pub(crate) fn granted(&self) -> bool {
        self.slots.lock().held.contains_key(&self.id())
    }

    pub(crate) fn grant(self) -> Result<Granted> {
        if self.granted() {
            Ok(Granted(self))
        } else {
            Err(Error::invariant())
        }
    }

    /// Connections that are leaving are told once that somebody waits, since one may
    /// take its time over that. They see for themselves whether that is still so.
    pub(crate) fn wait(&self) -> impl Future<Output = Result<()>> + Send + use<> {
        let (slots, own) = (Arc::clone(&self.slots), self.id());
        let mut attached = false;
        poll_fn(move |cx| {
            // A caller's waker can run any code when it is cloned or dropped,
            // so that happens outside the lock.
            let mut waker = Some(CallerWaker::new(cx.waker()));
            let mut table = slots.lock();
            if table.held.contains_key(&own) {
                return Poll::Ready(Ok(()));
            }
            let mut leaving = Vec::new();
            let Some((_, wait)) = table.queue.iter_mut().find(|(id, _)| *id == own) else {
                drop(table);
                return Poll::Ready(Err(Error::new(crate::Reason::ConnectionClosed)));
            };
            if !attached && std::mem::replace(&mut wait.claimed, true) {
                drop(table);
                return Poll::Ready(Err(Error::invariant()));
            }
            attached = true;
            std::mem::swap(&mut wait.waker, &mut waker);
            if waker.is_none() {
                let held = table.held.values().flatten();
                leaving.extend(held.filter(|c| c.leaving()).cloned());
            }
            drop(table);
            discard(waker);
            for connection in leaving {
                connection.call();
            }
            Poll::Pending
        })
    }
}

impl Granted {
    pub(super) fn connection(&self) -> ClientConnection {
        self.0.connection()
    }
    pub(super) fn serve(self, cap: Arc<dyn Room>) -> Serving {
        // Only dropping the unique claim removes its held entry.
        let slot = self.0;
        *slot
            .slots
            .lock()
            .held
            .get_mut(&slot.id())
            .expect("held grant") = Some(cap);
        Serving(slot)
    }
}
impl Serving {
    pub(super) fn connection(&self) -> ClientConnection {
        self.0.connection()
    }
    pub(super) fn wanted(&self) -> bool {
        !self.0.slots.lock().queue.is_empty()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut table = self.slots.lock();
        let Some(served) = table.held.remove(&self.id()) else {
            let at = table.queue.iter().position(|(id, _)| *id == self.id());
            let given_up = at.and_then(|at| table.queue.remove(at));
            drop(table);
            handoff(given_up.and_then(|(_, wait)| wait.waker));
            return;
        };
        let next = table.queue.pop_front();
        if let Some((id, _)) = &next {
            table.held.insert(*id, None);
        }
        drop(table);
        drop(served);
        handoff(next.and_then(|(_, wait)| wait.waker));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};

    fn waiting(slot: &Slot) -> bool {
        block_on(poll_once(slot.wait())).is_none()
    }

    #[derive(Default)]
    struct Woken(AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }

    /// This can run while a connection unwinds, where another panic would end the process.
    #[test]
    fn a_waker_that_panics_is_not_heard_of_where_the_slot_goes() {
        let slots = Slots::new(
            crate::ConnectionCount::new(1).unwrap(),
            ClientPurpose::Application,
        );
        let held = slots.claim().unwrap();
        // Its connection takes no more requests.
        let (entry, _, _line) = Entry::open(connection(), Protocol::Http1, 1, None, None);
        let held = held.grant().unwrap().serve(entry.capacity());
        drop(entry);
        let next = slots.claim().unwrap();
        let (waker, counts) = straumr_test_support::hostile::waker();
        {
            let mut wait = std::pin::pin!(next.wait());
            let first = wait.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(first.is_pending());
        }
        drop(waker);
        drop(held);
        assert_eq!(counts.counts(), (1, 1));
        assert!(next.granted());
    }

    #[test]
    fn a_detached_wait_ends_on_cancellation_and_cannot_be_displaced() {
        let slots = Slots::new(
            crate::ConnectionCount::new(1).unwrap(),
            ClientPurpose::Application,
        );
        let held = slots.claim().unwrap().grant().unwrap();
        let (entry, _, _line) = Entry::open(connection(), Protocol::Http1, 1, None, None);
        let _held = held.serve(entry.capacity());
        drop(entry);
        let claim = slots.claim().unwrap();
        let mut wait = Box::pin(claim.wait());
        let heard = Arc::new(Woken::default());
        let waker = Arc::clone(&heard).into();
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(matches!(block_on(poll_once(claim.wait())), Some(Err(_))));
        drop(claim);
        assert!(heard.0.load(SeqCst));
        assert!(matches!(block_on(poll_once(wait)), Some(Err(_))));
    }

    #[test]
    fn a_wait_is_backed_by_a_leaving_connection_and_served_in_order() {
        let slots = Slots::new(
            crate::ConnectionCount::new(2).unwrap(),
            ClientPurpose::Application,
        );
        let dialing = slots.claim().unwrap();
        let slot = slots.claim().unwrap();
        assert!(slots.claim().is_none(), "nothing is on its way back");
        let (entry, reservation, _line) = Entry::open(connection(), Protocol::Http1, 1, None, None);
        let slot = slot.grant().unwrap().serve(entry.capacity());
        assert!(slots.claim().is_none(), "the connection is in use");
        drop(reservation);
        assert!(slots.claim().is_none(), "the pool has not let go of it");
        drop(entry);
        let first = slots.claim().unwrap();
        assert!(waiting(&first));
        assert!(slots.claim().is_none(), "the one slot is spoken for");
        // The wait can be given up, and then another caller may have it.
        drop(first);
        let second = slots.claim().unwrap();
        assert!(waiting(&second) && !second.granted());
        // Any slot that comes back will do, and a newcomer does not get it,
        // but the one that was promised is then on its way for the next.
        drop(dialing);
        assert!(second.granted() && !waiting(&second));
        let third = slots.claim().unwrap();
        assert!(!third.granted());
        assert!(slots.claim().is_none());
        drop(slot);
        assert!(third.granted());
        assert!(slots.claim().is_none());
        drop(third);
        assert!(slots.claim().unwrap().granted());
    }

    /// The caller can be cancelled after the slot became its own and before
    /// it looked again.
    #[test]
    fn a_granted_slot_nobody_took_goes_on_to_the_next() {
        let slots = Slots::new(
            crate::ConnectionCount::new(2).unwrap(),
            ClientPurpose::Application,
        );
        let leaving = [(); 2].map(|()| {
            let slot = slots.claim().unwrap();
            let (entry, _, _line) = Entry::open(connection(), Protocol::Http1, 1, None, None);
            slot.grant().unwrap().serve(entry.capacity())
        });
        let first = slots.claim().unwrap();
        let second = slots.claim().unwrap();
        let woken = [(); 2].map(|()| Arc::new(Woken::default()));
        for (slot, woken) in [&first, &second].into_iter().zip(&woken) {
            let waker = Arc::clone(woken).into();
            let mut wait = std::pin::pin!(slot.wait());
            let polled = wait.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
        }
        let woken = || woken.each_ref().map(|w| w.0.load(SeqCst));
        let [one, _other] = leaving;
        drop(one);
        assert!(first.granted() && !second.granted());
        assert_eq!(woken(), [true, false]);
        drop(first);
        assert!(second.granted());
        assert_eq!(woken(), [true, true]);
    }
}
