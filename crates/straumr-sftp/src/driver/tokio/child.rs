//! The process of a session, owned from its first moment to its last.
//!
//! Tokio's own `Command::spawn` can fail with the process already running: it starts
//! that first, and then registers its pipes and the wait for its end. A process it could
//! not register is reaped once it ends, but not killed. So the standard library starts it
//! here, and whatever fails afterwards drops a [`Child`], which kills. Tokio has no way
//! to take over such a process, so waiting for its end and reaping are done here too.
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
use straumr_base::Lock;

use ::tokio::runtime::Handle;
use ::tokio::task::JoinHandle;

use crate::error::PipeFailure;
use crate::process::{Backoff, ProcessFailure};

/// Shared with the tasks that wait for its end.
type Process = Arc<Lock<std::process::Child>>;

/// Kills the process when it is dropped, unless [`Child::forget`] was called.
pub(super) struct Child {
    process: Process,
    runtime: Handle,
    watch: Option<JoinHandle<()>>,
    stopped: bool,
}

/// Our ends of the pipes, as far as there are any.
pub(super) struct Stdio {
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
    pub(super) fn spawn(mut command: Command) -> io::Result<(Self, Stdio)> {
        // Panics outside a runtime, so it comes first.
        let runtime = Handle::current();
        // For those that it could not start a thread for.
        #[cfg(unix)]
        orphans::reap();
        let mut process = command.spawn()?;
        let stdio = Stdio {
            stdin: process.stdin.take(),
            stdout: process.stdout.take(),
            #[cfg(not(windows))]
            stderr: process.stderr.take(),
        };
        let child = Self {
            process: Arc::new(Lock::new(process)),
            runtime,
            watch: None,
            stopped: false,
        };
        // What the caller has put in there can do anything as it goes, so the process
        // has its owner by then.
        drop(command);
        Ok((child, stdio))
    }

    pub(super) fn id(&self) -> u32 {
        with(&self.process, |process| process.id())
    }

    pub(super) fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        look(&self.process)
    }

    /// From now on the end of the process is recorded in `state`, and wakes who waits
    /// there. Only a session that is ending asks for this: an idle one is to cost no
    /// wake-ups.
    pub(super) fn watch(&mut self, state: &Arc<Lock<ProcessFailure>>) {
        if self.watch.is_none() {
            let (process, state) = (Arc::clone(&self.process), Arc::clone(state));
            self.watch = Some(self.runtime.spawn(async move {
                settled(|| {
                    let known = crate::process::observe(&state, || look(&process));
                    known.is_settled().then_some(())
                })
                .await;
                crate::process::wake(&state);
            }));
        }
    }

    /// Kill the process, and see to it that it is reaped. Return the first error.
    pub(super) fn stop(&mut self) -> Option<PipeFailure> {
        if std::mem::replace(&mut self.stopped, true) {
            return None;
        }
        if let Some(watch) = &self.watch {
            watch.abort();
        }
        let runtime = &self.runtime;
        crate::process::stop(
            Arc::clone(&self.process),
            |process| look(process),
            |process| with(process, std::process::Child::kill),
            // On a runtime that is shut down this drops `killed`.
            |process| {
                let killed = Killed(Some(Arc::clone(&process)));
                drop(runtime.spawn(async move {
                    let end = ended(&process).await;
                    killed.settle();
                    if let Err(error) = end {
                        crate::process::report_reap_failure(error);
                    }
                }));
            },
        )
    }

    /// Leave the process alone. There is none any more.
    pub(super) fn forget(&mut self) {
        self.stopped = true;
        if let Some(watch) = &self.watch {
            watch.abort();
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.stop();
    }
}

fn with<T>(
    process: &Lock<std::process::Child>,
    ask: impl FnOnce(&mut std::process::Child) -> T,
) -> T {
    ask(&mut process.lock())
}

fn look(process: &Lock<std::process::Child>) -> io::Result<Option<ExitStatus>> {
    with(process, std::process::Child::try_wait)
}

/// Wait for the end of the process.
async fn ended(process: &Lock<std::process::Child>) -> io::Result<ExitStatus> {
    settled(|| look(process).transpose()).await
}

/// Wait for something about the process by asking again and again.
///
/// On Unix the signal that a child has ended says when to ask, at once and even while
/// the time of the runtime is paused. The pauses are for when it does not come: it
/// cannot be registered, or somebody else has replaced its handler.
async fn settled<T>(mut ask: impl FnMut() -> Option<T>) -> T {
    // Before the first look, so that no end falls between the two.
    #[cfg(unix)]
    let mut children = {
        use ::tokio::signal::unix::{SignalKind, signal};
        signal(SignalKind::child()).ok()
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
        let mut pause = pin!(::tokio::time::sleep(backoff.next()));
        poll_fn(|cx| {
            #[cfg(unix)]
            if let Some(signal) = &mut children {
                match signal.poll_recv(cx) {
                    Poll::Ready(Some(())) => return Poll::Ready(()),
                    Poll::Ready(None) => children = None,
                    Poll::Pending => {}
                }
            }
            pause.as_mut().poll(cx)
        })
        .await;
    }
}

/// A process that has been told to end. The runtime can go away before it has, and with
/// that the task that waits for it. On Unix it is then not left behind as a zombie.
/// Elsewhere nothing stays of a process once its handle is closed.
///
/// Empty once that task has seen the end, or has failed to, which it tells itself.
struct Killed(Option<Process>);

impl Killed {
    fn settle(mut self) {
        drop(self.0.take());
    }
}

#[cfg(unix)]
impl Drop for Killed {
    fn drop(&mut self) {
        let Some(process) = self.0.take() else {
            return;
        };
        match look(&process) {
            Ok(Some(_)) => {}
            Ok(None) => orphans::adopt(process),
            Err(error) => crate::process::report_reap_failure(error),
        }
    }
}

/// The killed processes that no runtime waits for any more.
#[cfg(unix)]
mod orphans {
    use std::sync::MutexGuard;
    use std::thread;
    use straumr_base::Lock;

    use straumr_diagnostics::NamedThread;
    use straumr_time::Backoff;

    use super::{Process, look};
    use crate::limits::{ORPHAN_BACKOFF_MAX, REAP_BACKOFF_INITIAL};

    struct Orphans {
        waiting: Vec<Process>,
        /// Whether a thread is there to reap them. It ends when there are none left.
        reaper: bool,
    }

    static ORPHANS: Lock<Orphans> = Lock::new(Orphans {
        waiting: Vec::new(),
        reaper: false,
    });

    fn lock() -> MutexGuard<'static, Orphans> {
        ORPHANS.lock()
    }

    pub(super) fn adopt(process: Process) {
        lock().waiting.push(process);
        reap();
    }

    /// Start the thread if it is needed. If that fails, they wait for the next call.
    pub(super) fn reap() {
        let mut orphans = lock();
        if orphans.reaper || orphans.waiting.is_empty() {
            return;
        }
        orphans.reaper = true;
        drop(orphans);
        if NamedThread::new("orphans").spawn(run).is_err() {
            lock().reaper = false;
        }
    }

    fn run() {
        // Even a kill can take for ever, or be refused.
        let mut pauses = Backoff::new(REAP_BACKOFF_INITIAL, ORPHAN_BACKOFF_MAX);
        loop {
            let mut lost = Vec::new();
            let mut orphans = lock();
            orphans.waiting.retain(|process| match look(process) {
                Ok(exit) => exit.is_none(),
                // Asking again would say the same: nobody can wait for it any more.
                Err(error) => {
                    lost.push(error);
                    false
                }
            });
            let done = orphans.waiting.is_empty();
            if done {
                // Under the same lock: one that comes later gets a new thread.
                orphans.reaper = false;
            }
            // The observer is somebody else's code.
            drop(orphans);
            for error in lost {
                crate::process::report_reap_failure(error);
            }
            if done {
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the orphan reaper outlives the runtime and has no session clock"
            )]
            thread::sleep(pauses.pause());
        }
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
        drop(runtime);
        let _entered = handle.enter();

        let (reader, writer) = io::pipe().unwrap();
        let mut command = straumr_test_support::require_peer("sh");
        // The end of its input means nothing to it.
        command.args(["-c", "echo $$ >&2; exec sleep 30"]);
        let pid = Rc::new(Cell::new(None));
        let seen = Rc::clone(&pid);
        faults::when_started(move || {
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).unwrap();
            seen.set(Pid::from_raw(line.trim().parse().unwrap()));
        });
        let connecting = pin!(Sftp::from_command_with_stderr(
            command,
            File::from(OwnedFd::from(writer)),
            SessionOptions::default(),
        ));
        let result = connecting.poll(&mut Context::from_waker(Waker::noop()));
        assert!(
            matches!(result, Poll::Ready(Err(Error::Pipes { .. }))),
            "{result:?}"
        );
        is_reaped_soon(pid.get().expect("the process has run"));
    }

    /// The runtime goes before the task that reaps has had a turn.
    #[test]
    fn a_process_that_outlives_its_runtime_is_reaped() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let pids: Vec<_> = runtime.block_on(async {
            (0..20)
                .map(|_| {
                    let mut command = straumr_test_support::require_peer("sleep");
                    command.arg("30");
                    let (child, _) = Child::spawn(command).unwrap();
                    Pid::from_raw(child.id().cast_signed()).unwrap()
                })
                .collect()
        });
        drop(runtime);
        for pid in pids {
            is_reaped_soon(pid);
        }
    }

    /// Somebody else reaps the process, so no wait of ours can succeed.
    #[test]
    fn a_failed_reap_is_told_once_whoever_finds_out() {
        use crate::process::told;
        told::listen(|| {});
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let steal = || {
            let child = straumr_test_support::require_peer("true").spawn().unwrap();
            rustix::process::waitpid(
                Some(Pid::from_child(&child)),
                rustix::process::WaitOptions::empty(),
            )
            .unwrap();
            Arc::new(Lock::new(child))
        };
        // The runtime is gone before the task has had a turn.
        drop(Killed(Some(steal())));
        assert_eq!(told::ops(), [crate::PipeOp::Reap]);

        let _entered = runtime.enter();
        let child = |process| Child {
            process,
            runtime: Handle::current(),
            watch: None,
            stopped: false,
        };
        drop(child(steal()));
        assert_eq!(told::ops(), [crate::PipeOp::Reap]);

        // The session looks, and so does the task that waits for the end.
        let state = Arc::new(Lock::new(ProcessFailure::default()));
        let mut child = child(steal());
        child.watch(&state);
        runtime.block_on(child.watch.as_mut().unwrap()).unwrap();
        let known = crate::process::observe(&state, || child.try_wait());
        assert!(known.has_ended());
        drop(known);
        assert_eq!(told::ops(), [crate::PipeOp::Wait]);
        child.forget();
        drop(child);
        assert_eq!(told::ops(), []);
    }

    /// The time of the runtime stands still, since there is always something to do.
    #[test]
    fn an_end_is_noticed_while_time_is_paused() {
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
                // Ends with its input, and not before somebody waits for that.
                let mut process = straumr_test_support::require_peer("cat")
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                let input = process.stdin.take();
                let process = Lock::new(process);
                let mut end = pin!(ended(&process));
                let early = poll_fn(|cx| Poll::Ready(end.as_mut().poll(cx))).await;
                assert!(early.is_pending());
                drop(input);
                end.await.unwrap()
            })
        });
        assert!(exit.success());
    }
}
