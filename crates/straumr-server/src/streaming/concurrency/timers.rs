//! Timer callbacks run without a scheduler lock. A queue may sample its clock
//! under its own lock since both clock implementations are internal.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct TimerId(u64);

use super::*;
use crate::locks::QueueTimeLock;
use std::task::{Wake, Waker};
use straumr_base::{
    time::{Reading, TimeBase},
    wakers::wake_all,
};

pub(super) type Registration = Box<dyn Send>;

/// A queue clock driven explicitly, shared by all limits given a clone.
/// Advancing it settles due waits even if their tasks have stopped polling.
#[derive(Clone)]
pub struct ManualQueueClock(Arc<straumr_base::time::TimeSource<QueueTimeLock<Manual>>>);
struct Manual {
    now: Instant,
    due: BTreeMap<(Instant, TimerId), Waker>,
    next: u64,
    #[cfg(test)]
    refuse: bool,
}
impl ManualQueueClock {
    pub fn new(now: Instant) -> Self {
        Self(Arc::new(straumr_base::time::TimeSource::new(
            QueueTimeLock::new(Manual {
                now,
                due: BTreeMap::new(),
                next: 0,
                #[cfg(test)]
                refuse: false,
            }),
        )))
    }

    /// Move forward to an instant. Earlier readings have no effect.
    pub fn advance_to(&self, at: Instant) {
        let mut clock = self.0.lock();
        clock.now = clock.now.max(at);
        let mut wakes = Vec::new();
        while clock
            .due
            .first_key_value()
            .is_some_and(|(k, _)| k.0 <= clock.now)
        {
            if let Some((_, waker)) = clock.due.pop_first() {
                wakes.push(waker);
            }
        }
        drop(clock);
        wake_all(wakes);
    }

    /// Wake outstanding timers before their deadlines, as on keeper exit.
    #[cfg(test)]
    pub(super) fn stop(&self) {
        let due = std::mem::take(&mut self.0.lock().due);
        wake_all(due.into_values());
    }

    #[cfg(test)]
    pub(super) fn refuse(&self, on: bool) {
        self.0.lock().refuse = on;
    }
    /// The number of timers currently registered across all attached limits.
    pub fn pending(&self) -> usize {
        self.0.lock().due.len()
    }
}
struct Cancel(ManualQueueClock, (Instant, TimerId));
impl Drop for Cancel {
    fn drop(&mut self) {
        let old = self.0.0.lock().due.remove(&self.1);
        drop(old);
    }
}

struct Due(std::sync::Weak<Shared>, WaiterId);
impl Wake for Due {
    fn wake(self: Arc<Self>) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        let mut line = shared.line();
        let mut wakes = Vec::new();
        line.expire(shared.queue_time(), &mut wakes);
        // System timers also wake on keeper exit. A waiter left over
        // after expiry then has no timer and must not wait indefinitely.
        if let Some(waiter) = line.waiting.remove(&self.1) {
            let _settled = waiter.outcome.set(Outcome::Stopped);
            wakes.extend(line.wakers.remove(&self.1));
            line.retired.extend(waiter.timer);
        }
        shared.tell(line, wakes);
    }
}
impl Shared {
    pub(super) fn queue_time(&self) -> Reading {
        match &self.clock {
            Some(clock) => {
                let state = clock.0.lock();
                clock.0.base().reading(state.now)
            }
            // real-time: shared queue deadlines run on the system timer service.
            None => Reading::system(),
        }
    }
    pub(super) fn register(
        self: &Arc<Self>,
        id: WaiterId,
        at: Reading,
    ) -> Result<Registration, NoPlace> {
        let base = self
            .clock
            .as_ref()
            .map_or(TimeBase::System, |clock| clock.0.base());
        #[expect(
            clippy::expect_used,
            reason = "the queue makes every deadline from its own clock"
        )]
        let at = at.on(base).expect("foreign queue deadline");
        let wake = Waker::from(Arc::new(Due(Arc::downgrade(self), id)));
        let Some(clock) = &self.clock else {
            return straumr_host::SystemClock::register(at, wake)
                .map_err(|error| NoPlace::NoThread(std::io::Error::from(error).into()));
        };
        let mut state = clock.0.lock();
        #[cfg(test)]
        if state.refuse {
            return Err(NoPlace::NoThread(
                std::io::Error::other("timer refused").into(),
            ));
        }
        if state.now >= at {
            drop(state);
            straumr_base::wakers::wake(wake);
            return Ok(Box::new(()));
        }
        state.next += 1;
        let key = (at, TimerId(state.next));
        state.due.insert(key, wake);
        Ok(Box::new(Cancel(clock.clone(), key)))
    }
}
