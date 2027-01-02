//! A single owner from spawn through handoff, including setup failures.
use super::observation::{Probe, look};
use super::{Child, DESK, ExitStatus, Kept, Lease, ProcessOwner, Reaper, io};
use crate::process::ProcessId;
use std::sync::Arc;

/// A terminal observation. An ordinary wait failure ends observation but still
/// requires cleanup. Losing ownership forbids even a second probe at cleanup.
#[derive(Clone, Debug)]
pub enum End {
    Exited(ExitStatus),
    Lost(Arc<io::Error>),
    Failed(Arc<io::Error>),
}

struct Live {
    process: Child,
    kept: Kept,
    owner: ProcessOwner,
}

/// Owns the helper until exit or handoff to the reaper.
pub struct Supervised {
    live: Option<Live>,
    pid: ProcessId,
    end: Option<End>,
}

/// The helper output, if requested as a pipe.
pub struct Streams {
    pub stdout: Option<std::process::ChildStdout>,
}

impl Reaper {
    /// Install the owner before any fallible pipe setup or runtime registration.
    /// The optional extra lease follows the child through reaping.
    pub fn spawn(
        self,
        command: &mut std::process::Command,
        owner: ProcessOwner,
        kept: Option<Lease>,
    ) -> io::Result<(Supervised, Streams)> {
        let mut process = command.spawn()?;
        let streams = Streams {
            stdout: process.stdout.take(),
        };
        Ok((
            Supervised {
                pid: ProcessId(process.id()),
                live: Some(Live {
                    process,
                    kept: (self.0, kept),
                    owner,
                }),
                end: None,
            },
            streams,
        ))
    }
}

impl Supervised {
    pub fn id(&self) -> ProcessId {
        self.pid
    }

    /// Repeat the first terminal answer without consulting the OS again.
    fn observe(&mut self) -> Option<End> {
        let Some(live) = self.live.as_mut() else {
            return self.end.clone();
        };
        let end = observe(&mut live.process, &mut self.end)?;
        if !matches!(end, End::Failed(_)) {
            self.live = None;
        }
        Some(end)
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        // Observation removes an exited or lost child before any handoff.
        if let Some(live) = self.live.take() {
            DESK.stop(live.process, Some(live.kept), live.owner);
        }
    }
}

/// The caller holds the other end across its deadline-aware wait. Closing
/// it interrupts a descriptor wait even when the clock is a manual one.
pub struct Cancellation(#[cfg(target_os = "linux")] Option<Arc<io::PipeReader>>);

pub fn cancellation() -> (Option<io::PipeWriter>, Cancellation) {
    #[cfg(target_os = "linux")]
    {
        if let Ok((read, write)) = io::pipe() {
            return (Some(write), Cancellation(Some(Arc::new(read))));
        }
        (None, Cancellation(None))
    }
    #[cfg(not(target_os = "linux"))]
    (None, Cancellation())
}

impl Cancellation {
    /// A wait for the end of the process that closing the other end ends too. None where
    /// there is no such wait: then its end has to be asked for.
    #[cfg(target_os = "linux")]
    fn watch(self, process: ProcessId) -> Option<super::ProcessEnd<std::os::fd::OwnedFd>> {
        let wake = self.0?;
        super::ProcessEnd { process, wake }.open()
    }
    #[cfg(not(target_os = "linux"))]
    fn watch(self, _: ProcessId) -> Option<super::ProcessEnd> {
        let Self() = self;
        None
    }
}

impl Supervised {
    /// Wait after draining output. The fallback is bounded by the caller's
    /// clock and may stop the wait at any turn.
    pub fn wait(
        mut self,
        cancel: Cancellation,
        mut pause: impl FnMut(std::time::Duration) -> bool,
    ) -> Option<End> {
        if let Some(end) = self.observe() {
            return Some(end);
        }
        if let Some(watch) = cancel.watch(self.pid) {
            // Behind the opening, so it was the right process if it still runs.
            if let Some(end) = self.observe() {
                return Some(end);
            }
            if watch.wait().is_break() {
                return None;
            }
        }
        let mut backoff = super::watch::live_pauses();
        loop {
            if let Some(end) = self.observe() {
                return Some(end);
            }
            if !pause(backoff.pause()) {
                return None;
            }
        }
    }
}

pub(super) fn observe(process: &mut impl super::Process, saved: &mut Option<End>) -> Option<End> {
    if saved.is_none() {
        *saved = Some(match look(process) {
            Probe::Exited(status) => End::Exited(status),
            Probe::Gone(error) => End::Lost(Arc::new(error)),
            Probe::Ours(Some(error)) => End::Failed(Arc::new(error)),
            Probe::Ours(None) | Probe::Interrupted => return None,
        });
    }
    saved.clone()
}
