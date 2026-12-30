//! The observer hears of a failure before the caller has it.
//!
//! A worker makes a failure known first, so that everybody stops at once, and then tells the
//! observer without any lock. Whoever is about to give the failures of a session to the caller
//! waits here until that is over. Otherwise the caller could have the error, and the observer
//! hear of the end of the session, before the event that says why.

use straumr_base::Signal;
use straumr_diagnostics::SessionId;

use crate::error::PipeFailure;
use crate::locks::ReportsLock;

/// The session of each report that is under way. There are few at any time, in all sessions.
static UNDER_WAY: ReportsLock<Vec<SessionId>> = ReportsLock::new(Vec::new());
static OVER: Signal = Signal::new();

/// The one way to tell of a [`PipeFailure`]. It is over when this is dropped, also if the
/// observer panics.
#[must_use]
pub(crate) struct Report {
    session: SessionId,
    failure: PipeFailure,
}

impl Report {
    /// To be called under the lock under which the failure becomes known.
    pub(crate) fn begin(failure: &PipeFailure, session: SessionId) -> Self {
        UNDER_WAY.lock().push(session);
        Self {
            session,
            failure: failure.clone(),
        }
    }

    /// To be called without a lock.
    pub(crate) fn tell(self) {
        // The event has no source to look for the original in.
        let source = &self.failure.source;
        let kind = source
            .as_io()
            .and_then(straumr_time::ended_by)
            .map_or_else(|| source.kind(), std::io::Error::kind);
        straumr_diagnostics::report!(straumr_diagnostics::Event::SftpPipeFailed {
            session: self.session,
            op: self.failure.operation,
            kind,
        });
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        let mut under_way = UNDER_WAY.lock();
        if let Some(at) = under_way.iter().position(|one| *one == self.session) {
            under_way.swap_remove(at);
        }
        drop(under_way);
        OVER.notify_all();
    }
}

/// Wait until the observer has heard of every failure that is known of this session. That
/// takes as long as the observer does, which has to be quick.
pub(crate) fn told(session: SessionId) {
    let mut under_way = UNDER_WAY.lock();
    while under_way.contains(&session) {
        under_way = OVER.wait(under_way);
    }
}
