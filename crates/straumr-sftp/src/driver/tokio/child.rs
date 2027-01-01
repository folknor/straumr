//! The process of a session, owned from its first moment to its last.
//!
//! The shared supervisor owns the child before Tokio registers any pipe.
//! A registration failure or a stopped runtime still leaves a cleanup path.

use std::io;
use std::process::Command;
use std::sync::Arc;

use ::tokio::runtime::Handle;
use ::tokio::task::JoinHandle;
use straumr_host::process::{End, Reaper, Streams, Supervised, settled};

use crate::locks::{ChildLock, KnownLock};
use crate::process::ProcessRecord;
use crate::process::StopFailure;

/// Shared with the task that waits for its end. Empty once it is being cleaned up, or left
/// alone.
type Process = Arc<ChildLock<Option<Supervised>>>;

/// Kills the process when it is dropped, if it is still ours.
pub(super) struct Child {
    process: Process,
    /// The number of the session.
    session: straumr_base::ids::SessionId,
    runtime: Handle,
    watch: Option<JoinHandle<()>>,
}

impl Child {
    /// Start the process, to be waited for on the current runtime.
    ///
    /// All else that `command` holds, such as a file for the process, is let go.
    pub(super) fn spawn(
        reaper: Reaper,
        mut command: Command,
        session: straumr_base::ids::SessionId,
    ) -> io::Result<(Self, Streams)> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let (process, stdio) = reaper.spawn(
            &mut command,
            straumr_host::process::ProcessOwner::SftpSession(session),
            None,
        )?;
        let child = Self {
            process: Arc::new(ChildLock::new(Some(process))),
            session,
            runtime,
            watch: None,
        };
        // What the caller has put in there can do anything as it goes, so the process
        // has its owner by then.
        drop(command);
        Ok((child, stdio))
    }

    pub(super) fn observe(&self) -> Option<End> {
        look(&self.process)
    }

    /// From now on the end of the process is recorded in `state`, and wakes who waits
    /// there. Only a session that is ending asks for this: an idle one is to cost no
    /// wake-ups, and no descriptor.
    pub(super) fn watch(&mut self, state: &Arc<KnownLock<ProcessRecord>>) {
        if self.watch.is_none() {
            let (process, state) = (Arc::clone(&self.process), Arc::clone(state));
            let guard = crate::process::Worker::Watcher(Arc::clone(&state));
            self.watch = Some(self.runtime.spawn(async move {
                let _guard = guard;
                let Some(pid) = process.lock().as_ref().map(Supervised::id) else {
                    return;
                };
                settled(pid, || {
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
        if let Some(watch) = self.watch.take() {
            watch.abort();
        }
        let process = self.process.lock().take()?;
        crate::process::stop(process, self.session)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One that is not here any more has nothing to say.
fn look(process: &ChildLock<Option<Supervised>>) -> Option<End> {
    process.lock().as_mut().and_then(Supervised::observe)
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
    use std::{
        future::{Future, poll_fn},
        pin::pin,
        process::ExitStatus,
        task::Poll,
    };
    use straumr_host::process::asked;

    use ::tokio::runtime::Builder;
    use rustix::io::Errno;
    use rustix::process::{Pid, test_kill_process};

    use super::*;
    use crate::client::Error;
    use crate::driver::tokio::Sftp;
    use crate::settings::SessionOptions;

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
        let mut command = straumr_test_support::HostTool::Sh.command();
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
                    stage: crate::process::PipeStage::Register(crate::process::Stream::Stdin),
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
                    let mut command = straumr_test_support::HostTool::Sleep.command();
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
        let _entered = runtime.enter();
        let steal = || {
            let (child, stdio) = Child::spawn(
                crate::process::reaper().unwrap(),
                straumr_test_support::HostTool::True.command(),
                crate::session::next_id(),
            )
            .unwrap();
            rustix::process::waitpid(
                Pid::from_raw(stdio.pid.0.cast_signed()),
                rustix::process::WaitOptions::empty(),
            )
            .unwrap();
            child
        };
        let ((), told) = observed(|| drop(steal()));
        assert_eq!(failed_ops(&told), (vec![], vec![crate::StopOp::Reap]));

        // The session looks, and so does the task that waits for the end.
        let state = Arc::new(KnownLock::new(ProcessRecord::default()));
        let mut child = steal();
        let ((), told) = observed(|| {
            child.watch(&state);
            runtime.block_on(child.watch.as_mut().unwrap()).unwrap();
            assert!(crate::process::observe(&state, || child.observe()).has_ended());
        });
        assert_eq!(
            failed_ops(&told),
            (vec![crate::model::PipeOp::Wait], vec![])
        );
        let ((), told) = observed(|| {
            assert!(matches!(child.observe(), Some(End::Lost(_))));
            drop(child);
        });
        assert!(told.is_empty());
    }

    type Owned = ChildLock<Option<Supervised>>;

    /// Ends with its input, and not before somebody waits for that.
    fn cat() -> (Owned, Option<std::process::ChildStdin>) {
        let (process, streams) = crate::process::reaper()
            .unwrap()
            .spawn(
                straumr_test_support::HostTool::Cat
                    .command()
                    .stdin(std::process::Stdio::piped()),
                straumr_host::process::ProcessOwner::SftpSession(crate::session::next_id()),
                None,
            )
            .unwrap();
        let input = streams.stdin;
        (ChildLock::new(Some(process)), input)
    }

    fn pid(process: &Owned) -> crate::process::ProcessId {
        process.lock().as_ref().unwrap().id()
    }
    fn status(process: &Owned) -> Option<io::Result<ExitStatus>> {
        look(process).map(|end| match end {
            End::Exited(status) => Ok(status),
            End::Failed(error) | End::Lost(error) => Err(io::Error::other(error)),
        })
    }

    /// By whatever tells of it here, and where nothing but the signal does.
    #[test]
    fn an_end_is_noticed_while_time_is_paused() {
        noticed_while_time_is_paused(async |process| {
            #[cfg(target_os = "linux")]
            straumr_test_support::require_process_descriptors();
            settled(pid(process), || status(process)).await
        });
        noticed_while_time_is_paused(async |process| asked(|| status(process)).await);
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
                let mut other = pin!(settled(pid(&stays.0), || status(&stays.0)));
                let polled = other.as_mut().poll(&mut Context::from_waker(&waker));
                assert!(polled.is_pending());
                let mut end = pin!(settled(pid(&ends.0), || status(&ends.0)));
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
