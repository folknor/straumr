//! Calls to the system that nothing interrupts, such as reading a file whose
//! server is gone.
use crate::answer::{NoAnswer, answer};
use std::io;
use straumr_http::Cutoff;

/// Why there is no result.
#[derive(Debug)]
pub(crate) enum Unanswered {
    /// Every place is taken, by work that may have been left behind.
    Capacity,
    /// The time is up. The work may still be at it, or was never begun.
    Expired,
    /// The work panicked. Only who waits for the result can find this out, and on
    /// Windows nothing does so through here.
    #[cfg(any(not(windows), test))]
    Gone,
    Start(io::Error),
}

/// Of a file, which nothing else is read by that is reported as one.
#[cfg(any(unix, feature = "pac"))]
impl From<Unanswered> for crate::FileFailure {
    fn from(why: Unanswered) -> Self {
        match why {
            Unanswered::Capacity => Self::ReaderCapacity,
            Unanswered::Expired => Self::Deadline,
            #[cfg(any(not(windows), test))]
            Unanswered::Gone => Self::Stopped,
            Unanswered::Start(error) => Self::WorkerStart(error),
        }
    }
}

/// Runs `work` on a thread of its own, which is left behind if it does not
/// return by `end`.
///
/// `places` bounds the number of such threads. The work gets a permit of it, taken
/// at once or not at all, and holds it until it is over, also when nobody waits for
/// it any more. It is free again before the result is there. Waiting for a permit
/// would be charged to the lookup and would hold one of the few places for lookups.
///
/// Work of several steps has to look at `end` before each of them, since what
/// held up one can let go hours later.
#[cfg(any(not(windows), test))]
pub(crate) fn aside<T: Send + 'static>(
    end: &Cutoff,
    places: &'static async_lock::Semaphore,
    work: impl FnOnce(async_lock::SemaphoreGuard<'static>) -> T + Send + 'static,
) -> Result<T, Unanswered> {
    begin(end, places, work)?.finish(end)
}

/// The same without the wait. The work is not begun past `end`, and a wait for it can
/// be shorter or longer than that.
pub(crate) fn begin<T: Send + 'static>(
    end: &Cutoff,
    places: &'static async_lock::Semaphore,
    work: impl FnOnce(async_lock::SemaphoreGuard<'static>) -> T + Send + 'static,
) -> Result<Underway<T>, Unanswered> {
    if end.expired() {
        return Err(Unanswered::Expired);
    }
    let slot = places.try_acquire().ok_or(Unanswered::Capacity)?;
    spawn(end, move || work(slot))
}

/// Work on a thread of its own. Whoever has this can wait for it more than once.
pub(crate) struct Underway<T>(async_channel::Receiver<Option<T>>);

impl<T> Underway<T> {
    /// The result, or `None` if the thread got to run too late to begin. It is given
    /// once: after that, as after a panic, the work is [`NoAnswer::Gone`].
    /// [`NoAnswer::Expired`] means that it is still at it.
    pub(crate) fn wait(&self, end: &Cutoff) -> Result<Option<T>, NoAnswer> {
        answer(end, &self.0)
    }

    /// The same at once.
    #[cfg(feature = "pac")]
    pub(crate) fn look(&self) -> Result<Option<T>, NoAnswer> {
        use async_channel::TryRecvError::{Closed, Empty};
        self.0.try_recv().map_err(|why| match why {
            Empty => NoAnswer::Expired,
            Closed => NoAnswer::Gone,
        })
    }

    /// Without taking the result.
    #[cfg(all(test, feature = "pac"))]
    pub(crate) fn is_over(&self) -> bool {
        !self.0.is_empty() || self.0.is_closed()
    }

    #[cfg(any(not(windows), test))]
    fn finish(self, end: &Cutoff) -> Result<T, Unanswered> {
        match self.wait(end) {
            Ok(Some(result)) => Ok(result),
            Ok(None) | Err(NoAnswer::Expired) => Err(Unanswered::Expired),
            Err(NoAnswer::Gone) => Err(Unanswered::Gone),
        }
    }
}

fn spawn<T: Send + 'static>(
    end: &Cutoff,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<Underway<T>, Unanswered> {
    let (tx, rx) = async_channel::bounded(1);
    let until = end.clone();
    // It can start a thread itself, and be refused that while it is waited for.
    let run = straumr_diagnostics::carry(move || {
        // The thread can get to run late.
        let result = (!until.expired()).then(work);
        drop(tx.try_send(result));
    });
    straumr_diagnostics::NamedThread::new("aside")
        .spawn(run)
        .map_err(Unanswered::Start)?;
    Ok(Underway(rx))
}

#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod bounded {
    use super::{Cutoff, Unanswered, io};

    /// Reads the output of a helper under the place that its supervisor has, which is
    /// taken until both are done.
    pub(crate) fn read_output<T: Send + 'static>(
        end: &Cutoff,
        slot: std::sync::Arc<async_lock::SemaphoreGuard<'static>>,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Unanswered> {
        super::spawn(end, move || {
            let _slot = slot;
            work()
        })?
        .finish(end)
    }

    /// Why a source was not read to its end.
    #[derive(Debug)]
    pub(crate) enum Unread {
        Expired,
        TooLong,
        Failed(io::Error),
    }

    /// Of a file that is open.
    impl From<Unread> for crate::FileFailure {
        fn from(why: Unread) -> Self {
            match why {
                Unread::Expired => Self::Deadline,
                Unread::TooLong => Self::TooLong,
                Unread::Failed(error) => Self::Read(error),
            }
        }
    }

    /// All of `source`, if that is at most `limit` bytes. It is read into one wiped
    /// allocation, since settings can hold a password.
    pub(crate) fn read_within(
        mut source: impl io::Read,
        limit: usize,
        end: &Cutoff,
    ) -> Result<straumr_crypto::Zeroizing<Vec<u8>>, Unread> {
        let mut out = straumr_crypto::Zeroizing::new(vec![0; limit + 1]);
        let mut len = 0;
        while len < out.len() {
            if end.expired() {
                return Err(Unread::Expired);
            }
            match source.read(&mut out[len..]) {
                Ok(0) => {
                    out.truncate(len);
                    return Ok(out);
                }
                Ok(n) => len += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Unread::Failed(e)),
            }
        }
        Err(Unread::TooLong)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Arc, Mutex, mpsc},
        thread,
        time::{Duration, Instant},
    };
    use straumr_http::{Clock, SystemClock};

    const LONG: Duration = Duration::from_secs(10);

    /// A permit is held by the work and not by who waits for it.
    #[test]
    fn a_permit_is_free_when_the_work_is_over() {
        static PLACES: async_lock::Semaphore = async_lock::Semaphore::new(1);
        let slot = || PLACES.try_acquire();
        for _ in 0..200 {
            let end = Cutoff::after(Arc::new(SystemClock), LONG);
            let done = aside(&end, &PLACES, |_| 7);
            assert!(matches!(done, Ok(7)));
            assert!(slot().is_some());
        }
        let (release, hold) = mpsc::channel::<()>();
        // The time is up once the work has begun, however late that is.
        let clock = Arc::new(crate::testing::Manual::new());
        let short = Cutoff::after(Arc::<crate::testing::Manual>::clone(&clock), LONG);
        let left = aside(&short, &PLACES, move |_slot| {
            clock.pass(LONG);
            let _released = hold.recv();
        });
        assert!(matches!(left, Err(Unanswered::Expired)));
        assert!(slot().is_none());
        let live = Cutoff::after(Arc::new(SystemClock), LONG);
        let full = aside::<()>(&live, &PLACES, |_| panic!("no free place"));
        assert!(matches!(full, Err(Unanswered::Capacity)));
        drop(release);
        let begun = crate::testing::monotonic_now();
        while slot().is_none() {
            assert!(begun.elapsed() < LONG);
            thread::sleep(Duration::from_millis(1));
        }
        let end = Cutoff::after(Arc::new(SystemClock), LONG);
        let broken = aside(&end, &PLACES, |_slot| panic!("the work"));
        assert!(matches!(broken, Err::<(), _>(Unanswered::Gone)));
        assert!(slot().is_some());
    }

    /// Neither here nor on the thread, when that gets to run too late.
    #[test]
    fn nothing_begins_past_the_end() {
        struct Late {
            start: Instant,
            readings: Mutex<usize>,
            in_time: usize,
        }
        impl Clock for Late {
            fn now(&self) -> Instant {
                let mut readings = self.readings.lock().unwrap();
                *readings += 1;
                let late = *readings > self.in_time;
                self.start + if late { LONG } else { Duration::ZERO }
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        // The first reading makes the cutoff, the second one is before the thread.
        for in_time in [1, 2] {
            let clock = Arc::new(Late {
                start: crate::testing::monotonic_now(),
                readings: Mutex::default(),
                in_time,
            });
            let end = Cutoff::after(clock, Duration::from_secs(1));
            let (began, begins) = mpsc::channel();
            static PLACE: async_lock::Semaphore = async_lock::Semaphore::new(1);
            let result = aside(&end, &PLACE, move |_| began.send(()).unwrap());
            assert!(matches!(result, Err(Unanswered::Expired)));
            // Ends with the thread, which has the other end.
            assert!(begins.recv().is_err(), "{in_time}");
        }
    }

    #[cfg(any(
        all(unix, any(test, not(target_os = "macos"))),
        all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
    ))]
    #[test]
    fn a_source_is_read_up_to_its_limit() {
        use super::bounded::{Unread, read_within};

        let end = Cutoff::after(Arc::new(SystemClock), LONG);
        for (bytes, fits) in [(0, true), (9, true), (10, true), (11, false), (99, false)] {
            let source = vec![b'x'; bytes];
            match read_within(source.as_slice(), 10, &end) {
                Ok(all) => assert!(fits && all.len() == bytes),
                Err(why) => assert!(!fits && matches!(why, Unread::TooLong), "{why:?}"),
            }
        }
        let endless = read_within(io::repeat(0), 10, &end);
        assert!(matches!(endless, Err(Unread::TooLong)));
        // A source that was opened too late is not read.
        let none = Cutoff::after(Arc::new(SystemClock), Duration::ZERO);
        let late = read_within(io::empty(), 10, &none);
        assert!(matches!(late, Err(Unread::Expired)));
    }
}
