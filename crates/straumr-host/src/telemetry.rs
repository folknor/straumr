//! Structured observations of host operations.
use crate::process::ProcessId;
use crate::{
    ThreadRole,
    process::{ProcessOwner, ProcessStopOp},
};
use straumr_diagnostics::{EventSubject as Subject, Level::Warn, Metadata as Meta};
straumr_diagnostics::events! {Event {
    /// The system timer keeper ended unexpectedly.
    TimerKeeperExited => Meta::new(Warn, None),
    /// Polling sleeps now wait in short steps after a start failure.
    TimerFallback => Meta::new(Warn, None),
    /// A replacement timer keeper has started.
    TimerRecovered { after: std::time::Duration, } => Meta::new(straumr_diagnostics::Level::Debug,None),
    /// No process was started, since as many of the family's are there as may be, or are
    /// waited for after a kill. Whoever wanted it has an error that says the same. This comes for
    /// each refusal.
    ProcessCapacity {
        limit: usize,
    } => Meta::new(Warn, None),
    /// A process was told to end five seconds ago and is still there, as when it hangs in a file
    /// system whose server is away. Told once for each, and it is still waited for.
    ///
    /// This comes from a thread for what is found out about killed processes, as some
    /// [`ProcessStopFailed`](Self::ProcessStopFailed) do. At most 256 reports wait for it, including delayed reap failures.
    /// Those that find no room are counted in `ReportsOmitted`.
    ProcessOutlivesKill {
        /// The kill was refused with this error, if any.
        refused: Option<straumr_base::IoCode>,
        owner: ProcessOwner,
        /// The number that the system gave the process.
        pid: ProcessId,
        /// So many are waited for that were seen to outlive their kill, of every owner and this one
        /// included. No event says that one of them has ended after all.
        count: usize,
    } => Meta::new(
        Warn,
        Some(match owner {
            ProcessOwner::SftpSession(id) => Subject::Session(id),
            ProcessOwner::Helper { number, .. } => Subject::Helper(number),
        }),
    ),
    /// Ending a process failed. After a refused kill it can go on for as long as it likes. After
    /// a failed `Reap` nobody may know what became of it. One that fails long after the kill is
    /// reported as [`ProcessOutlivesKill`](Self::ProcessOutlivesKill) is.
    ProcessStopFailed {
        owner: ProcessOwner,
        /// The number that the system gave the process. Another one can have it by now.
        pid: ProcessId,
        op: ProcessStopOp,
        kind: straumr_base::IoCode,
    } => Meta::new(
        Warn,
        Some(match owner {
            ProcessOwner::SftpSession(id) => Subject::Session(id),
            ProcessOwner::Helper { number, .. } => Subject::Helper(number),
        }),
    ),
    /// The system refused a thread. What needed it fails or goes on without, which its
    /// own error or event says.
    ThreadStartFailed {
        role: ThreadRole,
        kind: straumr_base::IoCode,
    } => Meta::new(
        Warn,
        if let ThreadRole::Http(id) = role {
            Some(Subject::Connection(id))
        } else {
            None
        },
    ),
}}
