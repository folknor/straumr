//! Readiness is advisory. Always probe again after registration.
#[cfg(any(target_os = "linux", feature = "tokio-process"))]
use crate::ProcessId;
#[cfg(all(feature = "tokio-process", unix))]
use std::task::Poll;
use std::time::Duration;
#[cfg(feature = "tokio-process")]
use std::{
    future::{Future, poll_fn},
    pin::pin,
};
#[cfg(target_os = "linux")]
use std::{io, sync::Arc};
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
    /// The descriptor could not be made nonblocking.
    Flags,
    /// The runtime could not register the descriptor.
    Registration,
    /// Polling the descriptor failed.
    Readiness,
    /// The descriptor became readable before exit could be observed.
    Early,
    /// No Unix child signal subscription could be maintained.
    Signal,
}
impl WatchFallback {
    fn counter(self) -> &'static std::sync::atomic::AtomicUsize {
        use std::sync::atomic::AtomicUsize;
        static COUNTS: [AtomicUsize; WatchFallback::Signal as usize + 1] =
            [const { AtomicUsize::new(0) }; WatchFallback::Signal as usize + 1];
        &COUNTS[self as usize]
    }
    /// Process-wide count since startup, wrapping at the machine word size.
    pub fn count(self) -> usize {
        self.counter().load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(any(target_os = "linux", all(feature = "tokio-process", unix)))]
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

/// Polling fallback shared by live callers. A detached reaper can wait longer.
#[derive(Default)]
pub struct Backoff(Option<Duration>);
impl Backoff {
    pub const MAX: Duration = crate::tuning::process::LIVE_POLL_MAX;
    pub fn pause(&mut self) -> Duration {
        let pause = self.0.unwrap_or(super::PRODUCTION.first);
        self.0 = Some((pause * super::PRODUCTION.growth).min(Self::MAX));
        pause
    }
}
#[cfg(target_os = "linux")]
#[test]
fn descriptor_failures_select_a_reason_without_a_host_prerequisite() {
    use rustix::io::Errno;
    for (error, reason) in [
        (Errno::NOSYS, WatchFallback::Unsupported),
        (Errno::PERM, WatchFallback::Denied),
        (Errno::MFILE, WatchFallback::Exhausted),
    ] {
        assert_eq!(descriptor::<()>(|| Err(error)), Err(reason));
    }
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
    pub fn open(self) -> Option<Self> {
        match self {}
    }

    pub fn wait(self) -> std::ops::ControlFlow<()> {
        match self {}
    }
}
#[cfg(all(feature = "tokio-process", unix))]
fn register_driver<T>(operation: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut result = None;
    straumr_base::panics::contain(|| result = Some(operation()));
    result.unwrap_or_else(|| Err(std::io::Error::other("Tokio driver unavailable")))
}
/// Wait for something about the process, which `ask` finds out.
///
/// On Linux a descriptor of the process says when to ask, to this task and no other,
/// however many sessions end at once. Where that is not to be had, or it says so too early, as
/// for a process that is being traced, this [asks again and again](asked).
#[cfg(feature = "tokio-process")]
pub async fn settled<T>(process: ProcessId, ask: impl FnMut() -> Option<T>) -> T {
    #[cfg(all(feature = "tokio-process", target_os = "linux"))]
    let mut ask = ask;
    #[cfg(all(feature = "tokio-process", target_os = "linux"))]
    if let Ok(end) = registered(process).inspect_err(|why| why.record()) {
        // Behind the opening, so it was the right process if it still runs.
        if let Some(answer) = ask() {
            return answer;
        }
        match end.readable().await {
            Ok(_) => {
                if let Some(answer) = ask() {
                    return answer;
                } else {
                    WatchFallback::Early.record();
                }
            }
            Err(_) => WatchFallback::Readiness.record(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = process;
    asked(ask).await
}

/// See [`end_of`]. To be polled by the current runtime.
#[cfg(all(feature = "tokio-process", target_os = "linux"))]
#[expect(unsafe_code, reason = "Tokio asks for a promise about the descriptor")]
fn registered(
    process: ProcessId,
) -> Result<::tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>, WatchFallback> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let end = end_of(process)?;
    // Tokio asks for this too, though nobody reads here. Asked for at the opening it would take
    // Linux 5.10.
    let flags = fcntl_getfl(&end).map_err(|_| WatchFallback::Flags)?;
    fcntl_setfl(&end, flags | OFlags::NONBLOCK).map_err(|_| WatchFallback::Flags)?;
    // SAFETY: the descriptor was opened just now and nobody else has it. An `OwnedFd` stays the
    // same open descriptor until it is dropped, and the `AsyncFd` holds it until it has
    // deregistered it.
    registration(|| unsafe {
        ::tokio::io::unix::AsyncFd::register_with_interest(end, ::tokio::io::Interest::READABLE)
            .map_err(io::Error::from)
    })
}

#[cfg(all(feature = "tokio-process", target_os = "linux"))]
fn registration<T>(register: impl FnOnce() -> io::Result<T>) -> Result<T, WatchFallback> {
    register_driver(register).map_err(|_| WatchFallback::Registration)
}

/// Wait for something about the process by asking again and again.
///
/// On Unix the signal that a child has ended says when to ask, at once and even while
/// the time of the runtime is paused. The pauses are for when it does not come: it
/// cannot be registered, or somebody else has replaced its handler.
#[cfg(feature = "tokio-process")]
pub async fn asked<T>(mut ask: impl FnMut() -> Option<T>) -> T {
    // Before the first look, so that no end falls between the two.
    #[cfg(unix)]
    let mut children = {
        use ::tokio::signal::unix::{SignalKind, signal};
        register_driver(|| signal(SignalKind::child()))
            .inspect_err(|_| WatchFallback::Signal.record())
            .ok()
    };
    let mut backoff = Backoff::default();
    loop {
        if let Some(answer) = ask() {
            return answer;
        }

        // real-time: how often to ask goes by the runtime, and no clock of a session tells of the end.
        let mut pause = pin!(::tokio::time::sleep(backoff.pause()));
        poll_fn(|cx| {
            #[cfg(unix)]
            if let Some(signal) = &mut children {
                match signal.poll_recv(cx) {
                    Poll::Ready(Some(())) => return Poll::Ready(()),
                    Poll::Ready(None) => {
                        WatchFallback::Signal.record();
                        children = None;
                    }
                    Poll::Pending => {}
                }
            }
            pause.as_mut().poll(cx)
        })
        .await;
    }
}

#[cfg(all(feature = "tokio-process", target_os = "linux"))]
#[test]
fn registration_failure_preserves_the_reason() {
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _enter = runtime.enter();
    assert_eq!(
        registration::<()>(|| Err(io::ErrorKind::PermissionDenied.into())),
        Err(WatchFallback::Registration)
    );
}

/// Whether a blocking driver has a result, a reliable wake (including a
/// pending output drain), or must probe again on a timer.
pub enum Next<T> {
    Done(T),
    Notified,
    Poll,
}

/// Inspect before sleeping, including on a deadline wake. Drivers retain
/// their own clock and arrange for the wake before the inspection.
pub fn blocking<D, T>(
    driver: &mut D,
    mut inspect: impl FnMut(&mut D) -> Next<T>,
    mut sleep: impl FnMut(&mut D, Option<Duration>) -> std::ops::ControlFlow<T>,
) -> T {
    let mut backoff = Backoff::default();
    loop {
        let delay = match inspect(driver) {
            Next::Done(result) => return result,
            Next::Notified => None,
            Next::Poll => Some(backoff.pause()),
        };
        if let std::ops::ControlFlow::Break(result) = sleep(driver, delay) {
            return result;
        }
    }
}

#[test]
fn notifications_do_not_advance_the_fallback() {
    let mut pauses = Vec::new();
    blocking(
        &mut pauses,
        |seen| match seen.len() {
            0 | 3 => Next::Notified,
            11 => Next::Done(()),
            _ => Next::Poll,
        },
        |seen, delay| {
            seen.push(delay.unwrap_or_default().as_millis());
            std::ops::ControlFlow::Continue(())
        },
    );
    assert_eq!(pauses, [0, 1, 2, 0, 4, 8, 16, 32, 50, 50, 50]);
}
