//! The process of a session, owned from its first moment to its last.
//!
//! Tokio's own `Command::spawn` can fail with the process already running: it starts
//! that first, and then registers its pipes and the wait for its end. A process it could
//! not register is reaped once it ends, but not killed. So the standard library starts it
//! here, and whatever fails afterwards drops a [`Child`], which kills. Tokio has no way
//! to take over such a process, so waiting for its end is done here too, and one that was
//! killed is reaped by the thread that does so for all.
//! On Windows, going by its source, that also spares an executor that polls inside
//! `wake` a deadlock: Tokio would wake it from a callback of the system, and dropping
//! the wait there waits for that callback.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::process::{ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::Arc;
#[cfg(unix)]
use std::task::Poll;

use ::tokio::runtime::Handle;
use ::tokio::task::JoinHandle;
use straumr_diagnostics::process::Reaper;

use crate::error::StopFailure;
use crate::locks::{ChildLock, KnownLock};
use crate::process::{Backoff, ProcessFailure};

/// Shared with the task that waits for its end. Empty once it is being cleaned up, or left
/// alone.
type Process = Arc<ChildLock<Option<std::process::Child>>>;

/// Kills the process when it is dropped, unless [`Child::forget`] was called.
pub(super) struct Child {
    process: Process,
    /// The number of the session.
    session: straumr_diagnostics::SessionId,
    reaper: Option<Reaper>,
    runtime: Handle,
    watch: Option<JoinHandle<()>>,
}

/// Our ends of the pipes, as far as there are any, and the number of the process.
pub(super) struct Stdio {
    pub(super) pid: crate::process::ProcessId,
    pub(super) stdin: Option<ChildStdin>,
    pub(super) stdout: Option<ChildStdout>,
    /// On Windows the driver makes this pipe itself.
    #[cfg(not(windows))]
    pub(super) stderr: Option<std::process::ChildStderr>,
}

impl Child {
    /// Start the process, to be waited for on the current runtime.
    ///
    /// All else that `command` holds, such as a file for the process, is let go.
    pub(super) fn spawn(
        reaper: Reaper,
        mut command: Command,
        session: straumr_diagnostics::SessionId,
    ) -> io::Result<(Self, Stdio)> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let mut process = command.spawn()?;
        let stdio = Stdio {
            pid: crate::process::ProcessId(process.id()),
            stdin: process.stdin.take(),
            stdout: process.stdout.take(),
            #[cfg(not(windows))]
            stderr: process.stderr.take(),
        };
        let child = Self {
            process: Arc::new(ChildLock::new(Some(process))),
            session,
            reaper: Some(reaper),
            runtime,
            watch: None,
        };
        // What the caller has put in there can do anything as it goes, so the process
        // has its owner by then.
        drop(command);
        Ok((child, stdio))
    }

    pub(super) fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        look(&self.process)
    }

    /// From now on the end of the process is recorded in `state`, and wakes who waits
    /// there. Only a session that is ending asks for this: an idle one is to cost no
    /// wake-ups, and no descriptor.
    pub(super) fn watch(&mut self, state: &Arc<KnownLock<ProcessFailure>>) {
        if self.watch.is_none() {
            let (process, state) = (Arc::clone(&self.process), Arc::clone(state));
            let guard = crate::process::Worker::Watcher(Arc::clone(&state));
            self.watch = Some(self.runtime.spawn(async move {
                let _guard = guard;
                settled(&process, || {
                    let known = crate::process::observe(&state, || look(&process));
                    known.is_settled().then_some(())
                })
                .await;
                crate::process::wake(&state);
            }));
        }
    }

    /// Kill the process, and see to it that it is reaped, whatever becomes of the runtime.
    /// Return the first error.
    pub(super) fn stop(&mut self) -> Option<StopFailure> {
        // The lease is consumed at most once, together with the child.
        let reaper = self.reaper.take()?;
        let process = self.take()?;
        crate::process::stop(reaper, process, self.session)
    }

    /// Leave the process alone. There is none any more.
    pub(super) fn forget(&mut self) {
        drop(self.take());
    }

    fn take(&mut self) -> Option<std::process::Child> {
        if let Some(watch) = self.watch.take() {
            watch.abort();
        }
        self.process.lock().take()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One that is not here any more has nothing to say.
fn look(process: &ChildLock<Option<std::process::Child>>) -> io::Result<Option<ExitStatus>> {
    let mut process = process.lock();
    process
        .as_mut()
        .map_or(Ok(None), std::process::Child::try_wait)
}

/// Wait for something about the process, which `ask` finds out.
///
/// On Linux a descriptor of the process says when to ask, to this task and no other,
/// however many sessions end at once. Where that is not to be had, or it says so too early, as
/// for a process that is being traced, this [asks again and again](asked).
async fn settled<T>(
    process: &ChildLock<Option<std::process::Child>>,
    ask: impl FnMut() -> Option<T>,
) -> T {
    #[cfg(target_os = "linux")]
    let mut ask = ask;
    #[cfg(target_os = "linux")]
    if let Ok(end) = end_of(process).inspect_err(|why| why.record()) {
        // Behind the opening, so it was the right process if it still runs.
        if let Some(answer) = ask() {
            return answer;
        }
        match end.readable().await {
            Ok(_) => {
                if let Some(answer) = ask() {
                    return answer;
                } else {
                    crate::WatchFallback::Early.record();
                }
            }
            Err(_) => crate::WatchFallback::Readiness.record(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = process;
    asked(ask).await
}

/// See [`crate::process::end_of`]. To be polled by the current runtime.
#[cfg(target_os = "linux")]
#[expect(unsafe_code, reason = "Tokio asks for a promise about the descriptor")]
fn end_of(
    process: &ChildLock<Option<std::process::Child>>,
) -> Result<::tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>, crate::WatchFallback> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let pid = process
        .lock()
        .as_ref()
        .ok_or(crate::WatchFallback::Open)?
        .id();
    let end = crate::process::end_of(crate::process::ProcessId(pid))?;
    // Tokio asks for this too, though nobody reads here. Asked for at the opening it would take
    // Linux 5.10.
    let flags = fcntl_getfl(&end).map_err(|_| crate::WatchFallback::Flags)?;
    fcntl_setfl(&end, flags | OFlags::NONBLOCK).map_err(|_| crate::WatchFallback::Flags)?;
    // SAFETY: the descriptor was opened just now and nobody else has it. An `OwnedFd` stays the
    // same open descriptor until it is dropped, and the `AsyncFd` holds it until it has
    // deregistered it.
    registration(|| unsafe {
        ::tokio::io::unix::AsyncFd::register_with_interest(end, ::tokio::io::Interest::READABLE)
            .map_err(io::Error::from)
    })
}

#[cfg(target_os = "linux")]
fn registration<T>(register: impl FnOnce() -> io::Result<T>) -> Result<T, crate::WatchFallback> {
    straumr_time::TokioClock::register(register).map_err(|_| crate::WatchFallback::Registration)
}

/// Wait for something about the process by asking again and again.
///
/// On Unix the signal that a child has ended says when to ask, at once and even while
/// the time of the runtime is paused. The pauses are for when it does not come: it
/// cannot be registered, or somebody else has replaced its handler.
async fn asked<T>(mut ask: impl FnMut() -> Option<T>) -> T {
    // Before the first look, so that no end falls between the two.
    #[cfg(unix)]
    let mut children = {
        use ::tokio::signal::unix::{SignalKind, signal};
        straumr_time::TokioClock::register(|| signal(SignalKind::child()))
            .inspect_err(|_| crate::WatchFallback::Signal.record())
            .ok()
    };
    let mut backoff = Backoff::default();
    loop {
        if let Some(answer) = ask() {
            return answer;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "Child exit polling follows runtime time even with a custom session clock."
        )]
        // real-time: how often to ask goes by the runtime, and no clock of a session tells of the end.
        let mut pause = pin!(::tokio::time::sleep(backoff.next()));
        poll_fn(|cx| {
            #[cfg(unix)]
            if let Some(signal) = &mut children {
                match signal.poll_recv(cx) {
                    Poll::Ready(Some(())) => return Poll::Ready(()),
                    Poll::Ready(None) => {
                        crate::WatchFallback::Signal.record();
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

/// What a test does between the start of the process and all that can fail after it.
#[cfg(test)]
pub(super) mod faults {
    use std::cell::RefCell;

    type Step = Box<dyn FnOnce()>;

    thread_local! {
        static STARTED: RefCell<Option<Step>> = const { RefCell::new(None) };
    }

    #[cfg(unix)]
    pub(super) fn when_started(step: impl FnOnce() + 'static) {
        STARTED.set(Some(Box::new(step)));
    }

    pub(in crate::driver::tokio) fn started() {
        if let Some(step) = STARTED.take() {
            step();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::cell::Cell;
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::os::fd::OwnedFd;
    use std::rc::Rc;
    use std::task::{Context, Waker};

    use ::tokio::runtime::Builder;
    use rustix::io::Errno;
    use rustix::process::{Pid, test_kill_process};

    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn registration_failure_preserves_the_reason() {
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        assert_eq!(
            registration::<()>(|| Err(io::ErrorKind::PermissionDenied.into())),
            Err(crate::WatchFallback::Registration)
        );
    }

    use crate::driver::tokio::Sftp;
    use crate::{Error, SessionOptions};

    /// One that has ended can still be asked for until it is reaped.
    fn is_reaped_soon(pid: Pid) {
        straumr_test_support::eventually("the process to be reaped", || {
            test_kill_process(pid) == Err(Errno::SRCH)
        });
    }

    /// No pipe can be registered with a runtime that is gone, and nobody there reaps.
    #[test]
    fn a_process_that_cannot_be_registered_is_killed_and_reaped() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let handle = runtime.handle().clone();
        let _entered = handle.enter();

        let (reader, writer) = io::pipe().unwrap();
        let mut command = straumr_test_support::require_peer("sh");
        // The end of its input means nothing to it.
        command.args(["-c", "echo $$ >&2; exec sleep 30"]);
        let pid = Rc::new(Cell::new(None));
        let seen = Rc::clone(&pid);
        faults::when_started(move || {
            drop(runtime);
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).unwrap();
            seen.set(Pid::from_raw(line.trim().parse().unwrap()));
        });
        let mut connecting = pin!(Sftp::from_command_with_stderr(
            command,
            File::from(OwnedFd::from(writer)),
            SessionOptions::default(),
        ));
        let mut result = Poll::Pending;
        straumr_test_support::eventually("spawn before registration", || {
            result = connecting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            result.is_ready()
        });
        assert!(
            matches!(
                result,
                Poll::Ready(Err(Error::Pipes {
                    session: Some(_),
                    stage: crate::PipeStage::Register(crate::Stream::Stdin),
                    ..
                }))
            ),
            "{result:?}"
        );
        is_reaped_soon(pid.get().expect("the process has run"));
    }

    /// The runtime is never driven again.
    #[test]
    fn a_process_is_reaped_without_its_runtime() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let pids: Vec<_> = runtime.block_on(async {
            (0..20)
                .map(|_| {
                    let mut command = straumr_test_support::require_peer("sleep");
                    command.arg("30");
                    let reaper = crate::process::reaper().unwrap();
                    let (_child, stdio) =
                        Child::spawn(reaper, command, crate::session::next_id()).unwrap();
                    Pid::from_raw(stdio.pid.0.cast_signed()).unwrap()
                })
                .collect()
        });
        for pid in pids {
            is_reaped_soon(pid);
        }
        drop(runtime);
    }

    /// Somebody else reaps the process, so no wait of ours can succeed.
    #[test]
    fn a_failed_reap_is_told_once_whoever_finds_out() {
        use crate::process::failed_ops;
        use straumr_test_support::observed;
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let steal = || {
            let child = straumr_test_support::require_peer("true").spawn().unwrap();
            rustix::process::waitpid(
                Some(Pid::from_child(&child)),
                rustix::process::WaitOptions::empty(),
            )
            .unwrap();
            Arc::new(ChildLock::new(Some(child)))
        };
        let _entered = runtime.enter();
        let child = |process| Child {
            process,
            session: crate::session::next_id(),
            reaper: Some(crate::process::reaper().unwrap()),
            runtime: Handle::current(),
            watch: None,
        };
        let ((), told) = observed(|| drop(child(steal())));
        assert_eq!(failed_ops(&told), (vec![], vec![crate::StopOp::Reap]));

        // The session looks, and so does the task that waits for the end.
        let state = Arc::new(KnownLock::new(ProcessFailure::default()));
        let mut child = child(steal());
        let ((), told) = observed(|| {
            child.watch(&state);
            runtime.block_on(child.watch.as_mut().unwrap()).unwrap();
            assert!(crate::process::observe(&state, || child.try_wait()).has_ended());
        });
        assert_eq!(failed_ops(&told), (vec![crate::PipeOp::Wait], vec![]));
        let ((), told) = observed(|| {
            child.forget();
            drop(child);
        });
        assert_eq!(told, []);
    }

    type Owned = ChildLock<Option<std::process::Child>>;

    /// Ends with its input, and not before somebody waits for that.
    fn cat() -> (Owned, Option<ChildStdin>) {
        let mut process = straumr_test_support::require_peer("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let input = process.stdin.take();
        (ChildLock::new(Some(process)), input)
    }

    /// By whatever tells of it here, and where nothing but the signal does.
    #[test]
    fn an_end_is_noticed_while_time_is_paused() {
        noticed_while_time_is_paused(async |process| {
            #[cfg(target_os = "linux")]
            straumr_test_support::require_process_descriptors();
            settled(process, || look(process).transpose()).await
        });
        noticed_while_time_is_paused(async |process| asked(|| look(process).transpose()).await);
    }

    /// The time of the runtime stands still, since there is always something to do.
    fn noticed_while_time_is_paused(
        wait: impl AsyncFnOnce(&Owned) -> io::Result<ExitStatus> + Send + 'static,
    ) {
        let exit = straumr_test_support::watched(straumr_test_support::patience(), || {
            let runtime = Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                ::tokio::spawn(async {
                    loop {
                        ::tokio::task::yield_now().await;
                    }
                });
                let (process, input) = cat();
                let mut end = pin!(wait(&process));
                let early = poll_fn(|cx| Poll::Ready(end.as_mut().poll(cx))).await;
                assert!(early.is_pending());
                drop(input);
                end.await.unwrap()
            })
        });
        assert!(exit.success());
    }

    #[cfg(target_os = "linux")]
    struct Wakes(std::sync::atomic::AtomicUsize);

    #[cfg(target_os = "linux")]
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Whoever waits for another process is not even woken.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_end_is_told_to_one_alone() {
        use ::tokio::signal::unix::{SignalKind, signal};
        straumr_test_support::require_process_descriptors();
        straumr_test_support::watched(straumr_test_support::patience(), || {
            let runtime = Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let (ends, stays) = (cat(), cat());
                let wakes = Arc::new(Wakes(0.into()));
                let waker = Waker::from(Arc::clone(&wakes));
                let mut other = pin!(settled(&stays.0, || look(&stays.0).transpose()));
                let polled = other.as_mut().poll(&mut Context::from_waker(&waker));
                assert!(polled.is_pending());
                let mut end = pin!(settled(&ends.0, || look(&ends.0).transpose()));
                let polled = poll_fn(|cx| Poll::Ready(end.as_mut().poll(cx))).await;
                assert!(polled.is_pending());

                // Once this has heard of the end, so has everybody who listens for the signal.
                let mut children = signal(SignalKind::child()).unwrap();
                drop(ends.1);
                assert!(end.await.unwrap().success());
                children.recv().await.unwrap();
                assert_eq!(wakes.0.load(std::sync::atomic::Ordering::Relaxed), 0);
                drop(stays.1);
                assert!(other.await.unwrap().success());
            });
        });
    }
}
