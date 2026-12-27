//! How the family starts its threads: named alike, and with one event for a thread
//! that the system refuses, but for the one that would tell of it. It is here since every crate with threads depends on this
//! one, which has the event.
use crate::locks::HandoverLock;
use std::{
    fmt::{self, Write},
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    thread,
};
use straumr_base::panics::Contained;

const PREFIX: &str = "straumr-";

/// Linux keeps this many bytes of a name, and `ps`, `top` and debuggers show no more.
const SHOWN: usize = 15;

/// A thread of the family, to be started under the name `straumr-<name>`.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct NamedThread {
    name: &'static str,
    id: Option<u64>,
    stack: Option<usize>,
}

impl NamedThread {
    /// The name is without the prefix, and no other thread of the family has it. With
    /// more than seven bytes, two threads could look the same to the system.
    pub const fn new(name: &'static str) -> Self {
        debug_assert!(PREFIX.len() + name.len() <= SHOWN);
        Self {
            name,
            id: None,
            stack: None,
        }
    }

    /// Tells threads of one kind apart. It follows the name, so a panic and
    /// [`thread::current`] show all of it, and the system perhaps only its start.
    pub const fn with_id(mut self, id: u64) -> Self {
        self.id = Some(id);
        self
    }

    pub const fn with_stack_size(mut self, bytes: usize) -> Self {
        self.stack = Some(bytes);
        self
    }

    /// Start it. A refusal is reported here, and returned for the caller to act on.
    ///
    /// Whoever wants to know what comes of it keeps the handle. Without that the thread goes on by
    /// itself.
    pub fn spawn<T: Send + 'static>(
        self,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<ThreadHandle<T>> {
        self.spawn_untold(run)
            .inspect_err(|error| self.report_refusal(error))
    }

    /// The same with something that the thread is to have. If there is no thread it comes back
    /// with the error. With [`spawn`](Self::spawn) it would be dropped in there, before the caller
    /// knows of the refusal.
    pub fn spawn_with<V: Send + 'static, T: Send + 'static>(
        self,
        given: V,
        run: impl FnOnce(V) -> T + Send + 'static,
    ) -> Result<ThreadHandle<T>, (V, io::Error)> {
        let (ours, theirs) = Handover::pair(given);
        self.spawn(move || {
            let given = theirs.take();
            run(given)
        })
        .map_err(|error| (ours.take(), error))
    }

    pub(crate) fn report_refusal(self, error: &io::Error) {
        crate::report!(crate::Event::ThreadStartFailed {
            name: self.name,
            kind: error.kind(),
        });
    }

    /// The same without a report, for who holds a lock.
    pub(crate) fn spawn_untold<T: Send + 'static>(
        self,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<ThreadHandle<T>> {
        let mut name = format!("{PREFIX}{}", self.name);
        if let Some(id) = self.id {
            let _infallible = write!(name, "-{id}");
        }
        let mut builder = thread::Builder::new().name(name);
        if let Some(bytes) = self.stack {
            builder = builder.stack_size(bytes);
        }
        let run = move || {
            // panic: goes to whoever joins the thread. If nobody does, `Contained` drops it.
            Contained::new(Some(catch_unwind(AssertUnwindSafe(run))))
        };
        builder.spawn(run).map(ThreadHandle)
    }
}

/// What goes to a thread, or back if that does not start. One of the two takes it, and what is
/// left of this has nothing.
struct Handover<V>(Arc<HandoverLock<Option<V>>>);

impl<V> Handover<V> {
    fn pair(given: V) -> (Self, Self) {
        let shared = Arc::new(HandoverLock::new(Some(given)));
        (Self(Arc::clone(&shared)), Self(shared))
    }
    fn take(self) -> V {
        let given = self.0.lock().take();
        given.expect("a thread that was refused has not run")
    }
}

/// A thread that was started, as [`thread::JoinHandle`].
///
/// If nobody joins the thread, what it returned or panicked with is dropped where the last of the
/// two goes, the thread or this. The standard library ends the process if that drop panics. Here
/// the panic stays where it is.
pub struct ThreadHandle<T>(thread::JoinHandle<Contained<Option<thread::Result<T>>>>);

impl<T> ThreadHandle<T> {
    /// Wait for its end. The error is what it panicked with, for the caller to drop with care.
    pub fn join(self) -> thread::Result<T> {
        let mut outcome = self.0.join()?;
        outcome.take().expect("taken only here")
    }

    pub fn thread(&self) -> &thread::Thread {
        self.0.thread()
    }
}

impl<T> fmt::Debug for ThreadHandle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ThreadHandle").field(self.thread()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, panic::panic_any, process::Command, sync::mpsc, time::Duration};

    #[test]
    fn a_thread_has_its_whole_name() {
        let name = || thread::current().name().map(str::to_owned);
        let plain = NamedThread::new("read").spawn(name).unwrap();
        assert_eq!(plain.join().unwrap().as_deref(), Some("straumr-read"));
        let numbered = NamedThread::new("http").with_id(1234).spawn(name).unwrap();
        assert_eq!(
            numbered.join().unwrap().as_deref(),
            Some("straumr-http-1234")
        );
    }

    // own patience: straumr-test-support is built on this crate.
    const PATIENCE: Duration = Duration::from_secs(10);

    /// Says when it is dropped, and panics then with one that panics again.
    struct Bomb(mpsc::Sender<()>, usize);
    impl Drop for Bomb {
        fn drop(&mut self) {
            let _told = self.0.send(());
            if let Some(left) = self.1.checked_sub(1) {
                panic_any(Bomb(self.0.clone(), left));
            }
        }
    }

    thread_local! {
        /// Hung up when the thread ends, which is after it has let go of its result.
        static LIVES: RefCell<Option<mpsc::Sender<()>>> = const { RefCell::new(None) };
    }

    /// The process ends if one of these gets away, so this runs in one of its own. That it is
    /// still there at the end is the point.
    #[test]
    fn what_nobody_joins_a_thread_for_ends_no_process() {
        let run = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "thread::tests::the_child_joins_nobody"])
            .args(["--ignored", "--nocapture"])
            .output()
            .unwrap();
        let [out, err] = [&run.stdout, &run.stderr].map(|text| String::from_utf8_lossy(text));
        // A name that no test has is a success too.
        let ran = out.contains("test result: ok. 1 passed;");
        assert!(run.status.success() && ran, "{out}{err}");
    }

    #[test]
    #[ignore = "run in a process of its own by the test that wants to see it survive"]
    fn the_child_joins_nobody() {
        for panics in [false, true] {
            for handle_first in [false, true] {
                let (dropped, drops) = mpsc::channel();
                let (lives, end) = mpsc::channel();
                let (go, gate) = mpsc::channel::<()>();
                let bomb = Bomb(dropped, 2);
                let run = move || {
                    LIVES.set(Some(lives));
                    gate.recv().unwrap();
                    if panics {
                        panic_any(bomb);
                    }
                    bomb
                };
                let mut handle = Some(NamedThread::new("read").spawn(run).unwrap());
                if handle_first {
                    handle = None;
                }
                go.send(()).unwrap();
                let ended = end.recv_timeout(PATIENCE);
                assert_eq!(ended, Err(mpsc::RecvTimeoutError::Disconnected));
                assert_eq!(drops.try_recv().is_ok(), handle_first);
                drop(handle);
                if !handle_first {
                    drops.try_recv().unwrap();
                }
            }
        }
    }

    /// Says on which thread it is dropped, and if that is for a panic.
    struct Given(mpsc::Sender<(thread::ThreadId, bool)>);
    impl Drop for Given {
        fn drop(&mut self) {
            let _told = self.0.send((thread::current().id(), thread::panicking()));
        }
    }

    /// The system drops what the thread was to run, and so does this.
    #[test]
    fn what_a_refused_thread_was_to_have_comes_back() {
        let (dropped, drops) = mpsc::channel();
        let (ours, theirs) = Handover::pair(Given(dropped));
        let run = move || drop(theirs.take());
        drop(run);
        assert!(drops.try_recv().is_err());
        drop(ours.take());
        assert_eq!(drops.try_recv(), Ok((thread::current().id(), false)));
    }

    /// Although the other end is still there.
    #[test]
    fn what_a_thread_has_goes_with_it() {
        let (dropped, drops) = mpsc::channel();
        let (ours, theirs) = Handover::pair(Given(dropped));
        let run = move || {
            let _given = theirs.take();
            panic!("the thread");
        };
        let handle = NamedThread::new("read").spawn::<()>(run).unwrap();
        let id = handle.thread().id();
        assert!(handle.join().is_err());
        assert_eq!(drops.try_recv(), Ok((id, true)));
        assert!(ours.0.lock().is_none());
    }

    #[test]
    fn a_thread_gets_what_it_is_given() {
        let double = |n: u32| n * 2;
        let handle = NamedThread::new("read").spawn_with(21, double).unwrap();
        assert_eq!(handle.join().unwrap(), 42);
    }

    /// Elsewhere the standard library may not take such a size for the system to refuse.
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn the_system_refuses_a_thread() {
        let greedy = NamedThread::new("read").with_stack_size(1 << 60);
        let refused = greedy.spawn_with(7, drop::<u32>);
        let (given, error) = refused.err().unwrap();
        assert_eq!(given, 7);
        assert!(error.raw_os_error().is_some(), "{error:?}");
    }

    #[test]
    fn whoever_joins_a_thread_gets_what_came_of_it() {
        let (dropped, drops) = mpsc::channel();
        for panics in [false, true] {
            let bomb = Bomb(dropped.clone(), 0);
            let run = move || {
                if panics {
                    panic_any(bomb);
                }
                bomb
            };
            let handle = NamedThread::new("read").spawn(run).unwrap();
            assert_eq!(handle.thread().name(), Some("straumr-read"));
            let own = match handle.join() {
                Ok(bomb) => {
                    assert!(!panics);
                    bomb
                }
                Err(payload) => {
                    assert!(panics);
                    *payload.downcast().unwrap()
                }
            };
            assert!(drops.try_recv().is_err());
            drop(own);
            drops.try_recv().unwrap();
        }
    }
}
