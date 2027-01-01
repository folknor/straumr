//! How the family starts its threads: named alike, and with one event for a thread
//! that the system refuses. The process reporter's own refusal waits for its next start.
//! Every crate with threads depends on this one, which has the event.
use std::{
    fmt, io,
    panic::{AssertUnwindSafe, catch_unwind},
    thread,
};
use straumr_base::panics::Contained;

use crate::{telemetry::Event, tuning::SHOWN};
use straumr_base::ids::ConnectionId;

macro_rules! prefix {
    () => {
        "straumr-"
    };
}

const PREFIX: &str = prefix!();

macro_rules! roles {
    ($($role:ident => $name:literal),+) => {
        /// A process-wide thread role. Only HTTP pumps carry a connection number.
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub enum ThreadRole { Http(ConnectionId), $($role),+ }
        impl ThreadRole {
            /// Prefix of numbered HTTP pump names.
            pub const HTTP_PREFIX: &'static str = concat!(prefix!(), "http-");

            /// The name given to the thread builder, including the HTTP connection number.
            pub fn thread_name(self) -> std::borrow::Cow<'static, str> {
                match self {
                    Self::Http(id) => format!("{}{id}", Self::HTTP_PREFIX).into(),
                    $(Self::$role => concat!(prefix!(), $name).into()),+
                }
            }

            pub const fn name(self)->&'static str {
                match self { Self::Http(_)=>"http", $(Self::$role=>$name),+ }
            }
        }
        const _: () = {
            let names=["http",$($name),+];
            let mut i=0;
            while i<names.len() {
                let name=names[i].as_bytes();
                assert!(name.len()+PREFIX.len()<=SHOWN);
                let mut k=0;
                while k<name.len(){assert!(name[k]!=0);k+=1;}
                let mut j=0;
                while j<i {
                    let other=names[j].as_bytes();
                    let mut n=0;
                    while n<name.len() && n<other.len() && name[n]==other[n]{n+=1;}
                    assert!(n!=name.len() || n!=other.len());
                    j+=1;
                }
                i+=1;
            }
        };
    }
}
roles!(Read=>"read",Write=>"write",Stderr=>"stderr",Intr=>"intr",Timer=>"timer",Reaper=>"reaper",Report=>"report",Stub=>"stub",Verify=>"verify",Worker=>"worker",Aside=>"aside",Lookup=>"lookup",Poll=>"poll",Pac=>"pac",Offload=>"offload",TlsJob=>"tls-job");

/// A thread of the family, to be started under the name `straumr-<name>`.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct NamedThread {
    role: ThreadRole,
    stack: Option<usize>,
}
impl NamedThread {
    pub const fn new(role: ThreadRole) -> Self {
        Self { role, stack: None }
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
        // On refusal the builder drops the unused closure on this thread. A panic
        // from its captures must not replace the error or prevent its report.
        let mut pending = Contained::new(Some(run));
        self.spawn_untold(move || pending.take().expect("run only once")())
            .inspect_err(|error| self.report_refusal(error))
    }

    pub(crate) fn report_refusal(self, error: &io::Error) {
        straumr_diagnostics::report!(self.refusal(error));
    }

    pub(crate) fn refusal(self, error: &io::Error) -> Event {
        Event::ThreadStartFailed {
            role: self.role,
            kind: error.kind(),
        }
    }

    /// The same without a report, for who holds a lock.
    pub(crate) fn spawn_untold<T: Send + 'static>(
        self,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<ThreadHandle<T>> {
        let name = self.role.thread_name().into_owned();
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
    use std::{cell::RefCell, panic::panic_any, sync::mpsc};
    use straumr_test_wait::patience;

    #[test]
    fn a_refused_pump_keeps_its_full_identity() {
        let error = io::ErrorKind::PermissionDenied.into();
        let id = ConnectionId::next();
        let event = NamedThread::new(ThreadRole::Http(id)).refusal(&error);
        assert_eq!(
            event.subject(),
            Some(straumr_diagnostics::EventSubject::Connection(id))
        );
        assert_eq!(
            NamedThread::new(ThreadRole::Timer)
                .refusal(&error)
                .subject(),
            None
        );
    }

    #[test]
    fn a_thread_has_its_whole_name() {
        let name = || thread::current().name().map(str::to_owned);
        let plain = NamedThread::new(ThreadRole::Read).spawn(name).unwrap();
        assert_eq!(plain.join().unwrap().as_deref(), Some("straumr-read"));
        let id = ConnectionId::next();
        let numbered = NamedThread::new(ThreadRole::Http(id)).spawn(name).unwrap();
        assert_eq!(
            numbered.join().unwrap().as_deref(),
            Some(format!("straumr-http-{id}").as_str())
        );
    }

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
        use straumr_test_wait::child;
        const NAME: &str = "thread::tests::the_child_joins_nobody";
        let mut command = child::command(NAME, "");
        command.arg("--ignored");
        child::run(&mut command, NAME, "");
    }

    #[test]
    #[ignore = "run in a process of its own by the test that wants to see it survive"]
    fn the_child_joins_nobody() {
        use straumr_test_wait::child;
        const NAME: &str = "thread::tests::the_child_joins_nobody";
        if !child::enter(NAME, "") {
            return;
        }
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
                let mut handle = Some(NamedThread::new(ThreadRole::Read).spawn(run).unwrap());
                if handle_first {
                    handle = None;
                }
                go.send(()).unwrap();
                let ended = end.recv_timeout(patience());
                assert_eq!(ended, Err(mpsc::RecvTimeoutError::Disconnected));
                assert_eq!(drops.try_recv().is_ok(), handle_first);
                drop(handle);
                if !handle_first {
                    drops.try_recv().unwrap();
                }
            }
        }
        child::complete(NAME, "");
    }

    /// Elsewhere the standard library may not take such a size for the system to refuse.
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn the_system_refuses_a_thread() {
        let greedy = NamedThread::new(ThreadRole::Read).with_stack_size(1 << 60);
        let (dropped, drops) = mpsc::channel();
        let bomb = Bomb(dropped, 1);
        let (started, events) = straumr_diagnostics::gather(|| greedy.spawn(move || drop(bomb)));
        let error = started.unwrap_err();
        assert!(error.raw_os_error().is_some(), "{error:?}");
        assert_eq!(drops.try_iter().count(), 2);
        if straumr_diagnostics::REPORTING {
            assert_eq!(
                events,
                [Event::ThreadStartFailed {
                    role: ThreadRole::Read,
                    kind: error.kind(),
                }]
            );
        } else {
            assert!(events.is_empty());
        }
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
            let handle = NamedThread::new(ThreadRole::Read).spawn(run).unwrap();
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
