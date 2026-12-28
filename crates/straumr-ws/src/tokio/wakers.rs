use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// Who waits. A stream remembers one waker per direction, but both sides
/// write (the receiving one its Pongs) and share a timer, so the stream is
/// always polled with a waker that stands for both sides.
///
/// No waker is called, cloned, or dropped with a lock held: that is the
/// caller's code, and it may come straight back.
#[derive(Default)]
pub(super) struct Wakers {
    slots: SlotsLock<Slots>,
    changed: AtomicBool,
    /// A setter lost the clock while a poll had the core checked out.
    interrupted: AtomicBool,
}

#[derive(Default)]
struct Slots {
    recv: Option<Waker>,
    send: Option<Waker>,
    /// A poll is running: a wake is recorded, and delivered when it ends.
    polling: bool,
    fired: bool,
    contended: bool,
    rearm: bool,
    change: Option<Box<(Keepalive, Millis)>>,
}

impl Slots {
    fn slot(&mut self, side: Side) -> &mut Option<Waker> {
        match side {
            Side::Recv => &mut self.recv,
            Side::Send => &mut self.send,
        }
    }
}

impl Wakers {
    fn lock(&self) -> RankedGuard<'_, Slots> {
        self.slots.lock()
    }

    // No slots guard escapes this module. The split driver can enter here
    // while publishing a core, but no slots operation takes its lock.
    pub(super) fn begin(&self, side: Side, mine: Waker) -> (Option<Waker>, bool) {
        let mut slots = self.lock();
        slots.polling = true;
        let absent = slots.slot(side.other()).is_none();
        (slots.slot(side).replace(mine), absent)
    }

    pub(super) fn contend(&self, side: Side, mine: Waker) -> Option<Waker> {
        let mut slots = self.lock();
        // This caller needs another turn even if the transport never fires.
        // It says nothing about whether the current read was put off.
        slots.contended = true;
        slots.slot(side).replace(mine)
    }

    pub(super) fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
    }

    pub(super) fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Acquire)
    }

    pub(super) fn change(&self, rules: Keepalive, now: Millis) {
        let mut slots = self.lock();
        // budget: fixed: at most one pending change, only on contention
        **slots.change.get_or_insert_with(|| Box::new((rules, now))) = (rules, now);
        slots.rearm = true;
        self.changed.store(true, Ordering::Release);
    }

    pub(super) fn take_change(&self) -> Option<(Keepalive, Millis)> {
        // Only the poll owner consumes a change. Serialize the reset
        // with the next setter, without locking on every clock reading.
        if !self.changed.load(Ordering::Acquire) {
            return None;
        }
        let mut slots = self.lock();
        self.changed.store(false, Ordering::Relaxed);
        slots.change.take().map(|change| *change)
    }

    pub(super) fn finish(
        &self,
        side: Side,
        own: bool,
        other: bool,
    ) -> (Option<Waker>, Option<Waker>) {
        let mut slots = self.lock();
        slots.polling = false;
        if self.interrupted() {
            self.interrupted.store(false, Ordering::Relaxed);
        }
        let both = core::mem::take(&mut slots.fired) | core::mem::take(&mut slots.rearm);
        let other = other | core::mem::take(&mut slots.contended);
        let mine = (own || both).then(|| slots.slot(side).take()).flatten();
        let theirs = (other || both)
            .then(|| slots.slot(side.other()).take())
            .flatten();
        (mine, theirs)
    }

    pub(super) fn take_fired(&self) -> bool {
        core::mem::take(&mut self.lock().fired)
    }

    pub(super) fn restore_fired(&self, before: bool) -> bool {
        let mut slots = self.lock();
        let again = slots.fired;
        slots.fired |= before;
        again
    }

    /// The other half's next poll then lets this one's timer go. The
    /// half can be dropped from inside a poll.
    pub(super) fn forget(&self, side: Side) {
        let old = self.lock().slot(side).take();
        let_go(old);
    }

    pub(super) fn signal(&self) -> (Option<Waker>, Option<Waker>) {
        let mut slots = self.lock();
        if slots.polling {
            slots.fired = true;
            return (None, None);
        }
        (slots.recv.take(), slots.send.take())
    }

    pub(super) fn fire(&self) {
        let (recv, send) = self.signal();
        // The second is the other half's only wake, while the first can be that of a task that
        // is long gone.
        run_both(|| wake(recv), || wake(send));
    }
}

impl Wake for Wakers {
    fn wake(self: Arc<Self>) {
        self.fire();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.fire();
    }
}

pub(super) fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        nothing_locked();
        waker.wake();
    }
}
