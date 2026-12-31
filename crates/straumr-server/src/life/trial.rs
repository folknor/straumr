//! An admission script for HTTP/2 turns, including eviction before its wake.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
pub(crate) struct Trial {
    kept: bool,
    pub(super) listener: bool,
    pub(super) reports: PhaseLock<Vec<Failed>>,
    changes: PhaseLock<Vec<Change>>,
    pub(super) expired: AtomicBool,
    pub stopped: Arc<AtomicBool>,
    pub evicted: Arc<AtomicBool>,
}
impl Life {
    pub fn script(kept: bool, listener: bool) -> Self {
        let mut life = Self::default();
        Arc::get_mut(&mut life.0).unwrap().trial = Some(Trial {
            kept,
            listener,
            reports: PhaseLock::new(Vec::new()),
            changes: PhaseLock::new(Vec::new()),
            expired: Default::default(),
            stopped: Arc::default(),
            evicted: Arc::default(),
        });
        life
    }
    pub fn trial(&self) -> &Trial {
        self.0.trial.as_ref().unwrap()
    }
}
impl Trial {
    pub(super) fn change(&self, change: Change) -> Claim {
        self.changes.lock().push(change);
        self.kept.into()
    }
    pub fn expire(&self) {
        self.expired.store(true, Ordering::SeqCst);
    }
    pub fn reports(&self) -> Vec<Failed> {
        std::mem::take(&mut *self.reports.lock())
    }
    pub fn told(&self) -> Vec<&'static str> {
        self.changes
            .lock()
            .iter()
            .map(|c| match c {
                Change::Begin => "head",
                Change::Claim => "busy",
                Change::Idle(_) => "idle",
                Change::Resume => "resume",
            })
            .collect()
    }
    pub fn idle(&self) -> Vec<Reading> {
        self.changes
            .lock()
            .iter()
            .filter_map(|c| {
                if let Change::Idle(since) = c {
                    Some(*since)
                } else {
                    None
                }
            })
            .collect()
    }
}

#[test]
fn a_later_abort_cannot_change_what_ended_the_connection() {
    let stop = ShutdownHandle::detached();
    let clock = crate::clock::system();
    let now = straumr_base::time::now(clock.as_ref());
    let limits = Limits::listener(stop.clone(), Deadline::At(now), clock);
    let ended = Cancelled::ConnectionDeadline;
    assert_eq!(limits.sample(|| now).unwrap_err(), ended);
    stop.abort();
    assert_eq!(limits.deadline().unwrap_err(), ended);
    assert_eq!(limits.reason(), ended);
    assert_eq!(
        limits.sample(|| panic!("the end is known")).unwrap_err(),
        ended
    );
}
