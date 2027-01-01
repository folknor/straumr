//! A guard for work that has to stay on the thread of the test.

use crate::{Unfinished, end_of, patience};
use std::{
    any::Any,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::SeqCst},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

/// Interrupts the work of this thread if that takes too long, for example by shutting down the
/// other end of a socket. The work is what happens before this is dropped, and it may borrow.
///
/// Dropping this disarms it, whether the work returned or panicked, and joins its threads. If the
/// time was up, that is a panic, unless there is one already.
///
/// An interrupt can fail, or end only one of several waits. Work that is not over as long again
/// after it can be ended by nobody, so the process is aborted then, and says why. The other tests of
/// the process end with it, as they would if it hung.
#[must_use = "the guard is off once this is dropped"]
pub struct Guard {
    times: Times,
    state: Arc<AtomicU8>,
    /// Hung up when the work is over.
    end: Option<Sender<()>>,
    watchdog: Option<JoinHandle<Option<Late>>>,
}

#[derive(Clone, Copy)]
struct Times {
    /// Until the interrupt.
    work: Duration,
    /// After it, until the process is ended.
    again: Duration,
    /// For the interrupt to end, once the work has.
    interrupt: Duration,
}

const RUNS: u8 = 0;
const OVER: u8 = 1;
/// The watchdog has given up. Of this and `OVER` only one ever comes, so nobody ends the process
/// for work that is over.
const GIVEN_UP: u8 = 2;

/// The interrupt was run, and how it went.
type Late = Result<thread::Result<()>, Unfinished>;

impl Guard {
    pub fn new(limit: Duration, interrupt: impl FnOnce() + Send + 'static) -> Self {
        let times = Times {
            work: limit,
            again: limit,
            interrupt: limit,
        };
        Self::with_last(times, interrupt, abort)
    }

    /// The threads are there before the work begins, so a system that refuses one fails the test
    /// while nothing can hang.
    fn with_last(
        times: Times,
        interrupt: impl FnOnce() + Send + 'static,
        last: impl FnOnce(String) + Send + 'static,
    ) -> Self {
        let (now, asked) = mpsc::channel::<()>();
        let interrupter = thread::spawn(move || {
            if asked.recv().is_ok() {
                interrupt();
            }
        });
        let state = Arc::new(AtomicU8::new(RUNS));
        let shared = Arc::clone(&state);
        let (end, over) = mpsc::channel();
        let watchdog = thread::spawn(move || {
            let late = !ends(&over, times.work);
            if late {
                let _asked = now.send(());
                if !ends(&over, times.again)
                    && shared
                        .compare_exchange(RUNS, GIVEN_UP, SeqCst, SeqCst)
                        .is_ok()
                {
                    last(format!(
                        "a test exceeded {:?} and went on after its interrupt",
                        times.work
                    ));
                }
            }
            drop(now);
            // What an interrupt has captured can hang too as it is dropped, run or not.
            let ended = end_of(interrupter, times.interrupt);
            (late || ended.is_err()).then_some(ended)
        });
        Self {
            times,
            state,
            end: Some(end),
            watchdog: Some(watchdog),
        }
    }

    /// The same as dropping it.
    #[track_caller]
    pub fn disarm(self) {
        drop(self);
    }
}

/// Whether the work is over within that time.
fn ends(over: &Receiver<()>, limit: Duration) -> bool {
    // real-time: it is a guard against hanging.
    over.recv_timeout(limit) != Err(RecvTimeoutError::Timeout)
}

/// An independent watchdog for an isolated test whose reactor must have
/// no timer. Each report starts a fresh interval on the watchdog thread.
#[must_use]
pub struct Progress {
    report: Option<Sender<(usize, &'static str)>>,
    watch: Option<JoinHandle<()>>,
}

impl Progress {
    pub fn start(phase: &'static str) -> Self {
        Self::with_limit(phase, patience())
    }

    fn with_limit(phase: &'static str, limit: Duration) -> Self {
        let (report, updates) = mpsc::channel();
        let watch = thread::spawn(move || {
            let mut last = (0, phase);
            loop {
                // real-time: The watchdog must outlive stalled test clocks.
                match updates.recv_timeout(limit) {
                    Ok(next) => last = next,
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        abort(format!("round {} stalled in {}", last.0, last.1));
                        break;
                    }
                }
            }
        });
        Self {
            report: Some(report),
            watch: Some(watch),
        }
    }

    pub fn at(&self, round: usize, phase: &'static str) {
        self.report.as_ref().unwrap().send((round, phase)).unwrap();
    }

    pub fn disarm(self) {
        drop(self);
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        drop(self.report.take());
        if let Some(task) = self.watch.take()
            && let Err(panic) = task.join()
            && !thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}

fn abort(why: String) {
    // Whoever is stuck can hold the lock of stderr.
    let says = thread::Builder::new().spawn(move || {
        let _written = writeln!(std::io::stderr(), "{why}: aborting");
    });
    if let Ok(says) = says {
        let _said = end_of(says, Duration::from_secs(1));
    }
    std::process::abort();
}

/// Return the words of a panic, failing the test if the closure returns.
#[track_caller]
pub fn panic_text(test: impl FnOnce()) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test)).unwrap_err();
    text(&*payload).to_owned()
}

fn text(payload: &(dyn Any + Send)) -> &str {
    let text = payload.downcast_ref::<String>().map(String::as_str);
    text.or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("a panic without words")
}

impl Drop for Guard {
    #[expect(
        clippy::print_stderr,
        reason = "report watchdog failure during another panic"
    )]
    fn drop(&mut self) {
        // If the watchdog was first, the process ends while this waits for it below.
        let _first = self.state.compare_exchange(RUNS, OVER, SeqCst, SeqCst);
        drop(self.end.take());
        let Some(watchdog) = self.watchdog.take() else {
            return;
        };
        let (limit, last) = (self.times.work, self.times.interrupt);
        // It waits for the interrupt, and has the usual time for itself.
        let why = match end_of(watchdog, last.saturating_add(patience())) {
            Ok(Ok(None)) => return,
            Ok(Ok(Some(Ok(Ok(()))))) => format!("test exceeded {limit:?}"),
            Ok(Ok(Some(Ok(Err(payload))))) => {
                let said = format!(
                    "test exceeded {limit:?}, and its interrupt failed: {}",
                    text(&*payload)
                );
                // Its drop could panic, perhaps during a panic.
                std::mem::forget(payload);
                said
            }
            Ok(Ok(Some(Err(Unfinished)))) => {
                format!("the interrupt of a guard is not over after {last:?}")
            }
            Ok(Err(_)) | Err(Unfinished) => "the watchdog of a guard is lost".to_owned(),
        };
        if thread::panicking() {
            eprintln!("{why}");
        } else {
            panic!("{why}");
        }
    }
}

/// Do borrowed work on this thread under a [`Guard`] with the usual [`patience`].
#[track_caller]
pub fn guarded(interrupt: impl FnOnce() + Send + 'static, work: impl FnOnce()) {
    let guard = Guard::new(patience(), interrupt);
    work();
    guard.disarm();
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(50);

    #[test]
    fn progress_stalls_only_while_armed() {
        use crate::child;
        const NAME: &str = "guard::tests::progress_stalls_only_while_armed";
        let case = child::Case::new(NAME, "stall");
        if let Some(_entered) = case.enter() {
            let guard = Progress::with_limit("start", SHORT);
            guard.at(7, "read");
            loop {
                thread::park();
            }
        }
        let guard = Progress::start("start");
        guard.at(1, "write");
        guard.disarm();
        let result = case.command().observe(patience(), child::Ends::Dies);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("round 7 stalled in read"));
    }

    /// Cut off at once, and then with all the time that a busy machine can take.
    fn cut() -> Times {
        Times {
            work: SHORT,
            again: patience(),
            interrupt: patience(),
        }
    }

    fn never(why: String) {
        std::panic::panic_any(why);
    }

    use crate::panic_text;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn finished_work_disarms_the_guard() {
        let mut ran = false;
        guarded(|| panic!("unexpected interrupt"), || ran = true);
        assert!(ran);
    }

    #[test]
    fn an_interrupt_ends_the_work_and_fails_the_test() {
        let (stop, work) = mpsc::channel::<()>();
        let said = panic_text(|| {
            let guard = Guard::with_last(cut(), move || drop(stop), never);
            assert!(work.recv().is_err());
            guard.disarm();
        });
        assert_eq!(said, format!("test exceeded {SHORT:?}"));
    }

    /// The last step here lets the work go in place of ending the process.
    #[test]
    fn an_interrupt_that_fails_is_not_the_end_of_it() {
        for panics in [false, true] {
            let (stop, work) = mpsc::channel::<()>();
            let (tells, told) = mpsc::channel();
            let interrupt = move || {
                if panics {
                    panic!("there is no socket");
                }
            };
            let last = move |why| {
                tells.send(why).unwrap();
                drop(stop);
            };
            let said = panic_text(|| {
                let times = Times {
                    again: SHORT,
                    ..cut()
                };
                let guard = Guard::with_last(times, interrupt, last);
                assert!(work.recv().is_err());
                guard.disarm();
            });
            assert_eq!(said.ends_with("there is no socket"), panics, "{said}");
            assert!(told.try_recv().unwrap().contains("exceeded"));
        }
    }

    #[test]
    fn work_that_panics_disarms_the_guard_and_is_what_the_test_fails_with() {
        let (held, interrupt) = mpsc::channel::<()>();
        let usual = Times {
            work: patience(),
            ..cut()
        };
        let said = panic_text(|| {
            let _guard = Guard::with_last(usual, move || drop(held), never);
            panic!("the work");
        });
        assert_eq!(said, "the work");
        // The threads are gone, and with them what the interrupt held.
        assert_eq!(interrupt.try_recv(), Err(mpsc::TryRecvError::Disconnected));

        // Also if the interrupt is why it panics.
        let (stop, work) = mpsc::channel::<()>();
        let said = panic_text(|| {
            let _guard = Guard::with_last(cut(), move || drop(stop), never);
            work.recv().expect("the work was cut off");
        });
        assert!(said.starts_with("the work was cut off"), "{said}");
    }

    /// Once as it runs, and once as what it holds is dropped unused.
    #[test]
    fn an_interrupt_that_hangs_does_not_hold_the_test() {
        struct Stuck(Receiver<()>);
        impl Drop for Stuck {
            fn drop(&mut self) {
                let _released = self.0.recv();
            }
        }
        for runs in [true, false] {
            let (_release, gate) = mpsc::channel::<()>();
            let (stop, work) = mpsc::channel::<()>();
            let stuck = Stuck(gate);
            let interrupt = move || {
                drop(stop);
                drop(stuck);
            };
            let said = panic_text(|| {
                let times = Times {
                    work: if runs { SHORT } else { patience() },
                    interrupt: SHORT,
                    ..cut()
                };
                let guard = Guard::with_last(times, interrupt, never);
                if runs {
                    assert!(work.recv().is_err());
                }
                guard.disarm();
            });
            assert!(said.contains("interrupt of a guard is not over"), "{said}");
        }
    }

    #[test]
    fn nobody_gives_up_on_work_that_is_over() {
        let (gives_up, given_up) = mpsc::channel();
        for _ in 0..20 {
            let gives_up = gives_up.clone();
            let limit = Duration::from_millis(1);
            let last = move |why| gives_up.send(why).unwrap();
            let times = Times {
                work: limit,
                again: limit,
                ..cut()
            };
            let guard = Guard::with_last(times, || (), last);
            // real-time: about when the watchdog decides. Whoever is first, the two agree.
            thread::sleep(limit * 2);
            let state = Arc::clone(&guard.state);
            let _late = catch_unwind(AssertUnwindSafe(|| guard.disarm()));
            let decided = state.load(SeqCst);
            // real-time: one that was given up may still be about to say so.
            let said = given_up.recv_timeout(if decided == GIVEN_UP {
                patience()
            } else {
                limit
            });
            assert_eq!(said.is_ok(), decided == GIVEN_UP);
        }
    }
}
