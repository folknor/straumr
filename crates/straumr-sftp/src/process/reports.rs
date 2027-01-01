//! The observer hears of a failure before the caller has it.
//!
//! A worker makes a failure known first, so that everybody stops at once, and then tells the
//! observer without any lock. Whoever is about to give the failures of a session to the caller
//! waits here until that is over: the blocking driver with its thread, the Tokio driver as a
//! task, since its thread has others to run. Otherwise the caller could have the error, and the
//! observer hear of the end of the session, before the event that says why.

#[cfg(feature = "tokio")]
use std::task::{Context, Poll};

use straumr_base::Signal;
use straumr_base::ids::SessionId;
#[cfg(feature = "tokio")]
use straumr_base::wakers::{CallerWaker, wake_all};

use crate::locks::ReportsLock;
use crate::process::PipeFailure;

struct UnderWay {
    /// The session of each report. There are few at any time, in all sessions.
    reports: Vec<SessionId>,
    /// The task that waits for those of a session, which is one at most. The last report of the
    /// session takes it out.
    #[cfg(feature = "tokio")]
    tasks: Vec<(SessionId, CallerWaker)>,
}

static UNDER_WAY: ReportsLock<UnderWay> = ReportsLock::new(UnderWay {
    reports: Vec::new(),
    #[cfg(feature = "tokio")]
    tasks: Vec::new(),
});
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
        UNDER_WAY.lock().reports.push(session);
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
            .map(|error| straumr_host::stream::ended_by(error).unwrap_or(error))
            .map_or_else(|| source.kind().into(), straumr_host::failure::io_code);
        straumr_diagnostics::report!(crate::telemetry::Event::SftpPipeFailed {
            session: self.session,
            op: self.failure.operation,
            kind,
        });
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        let mut under_way = UNDER_WAY.lock();
        if let Some(at) = under_way
            .reports
            .iter()
            .position(|one| *one == self.session)
        {
            under_way.reports.swap_remove(at);
        }
        #[cfg(feature = "tokio")]
        let task = if under_way.reports.contains(&self.session) {
            None
        } else {
            under_way.take_task(self.session)
        };
        drop(under_way);
        OVER.notify_all();
        #[cfg(feature = "tokio")]
        wake_all(task);
    }
}

#[cfg(feature = "tokio")]
impl UnderWay {
    fn take_task(&mut self, session: SessionId) -> Option<CallerWaker> {
        let at = self.tasks.iter().position(|(of, _)| *of == session)?;
        Some(self.tasks.swap_remove(at).1)
    }
}

/// Wait until the observer has heard of every failure that is known of this session. That
/// takes as long as the observer does, which has to be quick.
pub(crate) fn told(session: SessionId) {
    let mut under_way = UNDER_WAY.lock();
    while under_way.reports.contains(&session) {
        under_way = OVER.wait(under_way);
    }
}

/// Whether a task waits for this session in [`poll_told`].
#[cfg(all(test, unix, feature = "tokio"))]
pub(crate) fn awaited(session: SessionId) -> bool {
    UNDER_WAY.lock().tasks.iter().any(|(of, _)| *of == session)
}

/// As [`told`], for a task. Only the last one that asked for a session is woken.
#[cfg(feature = "tokio")]
pub(crate) fn poll_told(session: SessionId, cx: &mut Context<'_>) -> Poll<()> {
    if !UNDER_WAY.lock().reports.contains(&session) {
        return Poll::Ready(());
    }
    // A waker is somebody else's code. It is cloned and dropped outside the lock.
    let waker = CallerWaker::new(cx.waker());
    let mut under_way = UNDER_WAY.lock();
    if !under_way.reports.contains(&session) {
        drop(under_way);
        return Poll::Ready(());
    }
    let old = under_way.take_task(session);
    under_way.tasks.push((session, waker));
    drop(under_way);
    drop(old);
    Poll::Pending
}
