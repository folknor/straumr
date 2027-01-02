//! Readiness is advisory. Always probe again after registration.
#[cfg(target_os = "linux")]
use crate::process::ProcessId;
#[cfg(target_os = "linux")]
use std::{io, sync::Arc};
use straumr_base::time::Backoff;
/// Why process observation switched to another backend. Counted once
/// per failed setup or wait, never once per retry of the polling loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchFallback {
    /// The kernel has no process descriptors.
    Unsupported,
    /// The host refused a process descriptor.
    Denied,
    /// The process or system descriptor limit was reached.
    Exhausted,
    /// Another error opening a descriptor.
    Open,
    /// Polling the descriptor failed.
    Readiness,
}
impl WatchFallback {
    fn counter(self) -> &'static std::sync::atomic::AtomicUsize {
        use std::sync::atomic::AtomicUsize;
        static COUNTS: [AtomicUsize; WatchFallback::Readiness as usize + 1] =
            [const { AtomicUsize::new(0) }; WatchFallback::Readiness as usize + 1];
        &COUNTS[self as usize]
    }
    /// Process-wide count since startup, wrapping at the machine word size.
    pub fn count(self) -> usize {
        self.counter().load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(target_os = "linux")]
    fn record(self) {
        self.counter()
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(target_os = "linux")]
fn descriptor<T>(open: impl FnOnce() -> rustix::io::Result<T>) -> Result<T, WatchFallback> {
    use rustix::io::Errno;
    open().map_err(|error| match error {
        Errno::NOSYS => WatchFallback::Unsupported,
        Errno::PERM | Errno::ACCESS => WatchFallback::Denied,
        Errno::MFILE | Errno::NFILE => WatchFallback::Exhausted,
        _ => WatchFallback::Open,
    })
}

/// Readiness only advises another observation. The process number can
/// already have been reused, so always check again after opening.
#[cfg(target_os = "linux")]
fn end_of(pid: ProcessId) -> Result<std::os::fd::OwnedFd, WatchFallback> {
    let pid = rustix::process::Pid::from_raw(pid.0.cast_signed()).ok_or(WatchFallback::Open)?;
    descriptor(|| rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()))
}

use crate::tuning::process::LIVE_POLL_MAX;

/// Polling fallback shared by live callers. A detached reaper can wait longer.
pub(super) fn live_pauses() -> Backoff {
    let policy = super::PRODUCTION;
    Backoff::new(policy.first, LIVE_POLL_MAX, policy.part)
}

/// Waits for the end of the process on the thread of the writer.
#[cfg(target_os = "linux")]
pub struct ProcessEnd<P = ProcessId> {
    /// Its number, and then a descriptor that is open only while a session ends.
    pub process: P,
    /// Closing the writer cancels the wait.
    pub wake: Arc<io::PipeReader>,
}

#[cfg(target_os = "linux")]
impl ProcessEnd {
    pub fn open(self) -> Option<ProcessEnd<std::os::fd::OwnedFd>> {
        Some(ProcessEnd {
            process: end_of(self.process).inspect_err(|why| why.record()).ok()?,
            wake: self.wake,
        })
    }
}

#[cfg(target_os = "linux")]
impl ProcessEnd<std::os::fd::OwnedFd> {
    /// Until the process has ended or the session has stopped, or this cannot be waited for.
    pub fn wait(self) -> std::ops::ControlFlow<()> {
        use rustix::event::{PollFd, PollFlags, poll};
        let mut fds = [
            PollFd::new(&self.process, PollFlags::IN),
            PollFd::new(&*self.wake, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Err(rustix::io::Errno::INTR) => continue,
                Ok(_) if !fds[1].revents().is_empty() => return std::ops::ControlFlow::Break(()),
                Ok(_)
                    if !fds[0]
                        .revents()
                        .intersects(PollFlags::ERR | PollFlags::NVAL) => {}
                _ => WatchFallback::Readiness.record(),
            }
            return std::ops::ControlFlow::Continue(());
        }
    }
}

/// Nothing tells of the end of a process here that a stop could end the wait for.
#[cfg(not(target_os = "linux"))]
pub enum ProcessEnd {}

#[cfg(not(target_os = "linux"))]
impl ProcessEnd {
    pub fn wait(self) -> std::ops::ControlFlow<()> {
        match self {}
    }
}

#[cfg(test)]
mod tests;
