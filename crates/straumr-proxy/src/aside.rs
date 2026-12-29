//! Calls to the system that nothing interrupts, such as reading a file whose
//! server is gone.
use crate::{
    WorkerFailure,
    answer::{NoAnswer, answer},
};
use straumr_time::Cutoff;

/// Why there is no result.
#[derive(Debug)]
pub(crate) enum Unanswered {
    /// The time is up. The work may still be at it, or was never begun.
    Expired,
    /// The work itself has no part in it, unless it panicked.
    Worker(WorkerFailure),
}

/// Of a file, which nothing else is read by that is reported as one.
#[cfg(any(unix, feature = "pac"))]
impl From<Unanswered> for crate::FileFailure {
    fn from(why: Unanswered) -> Self {
        match why {
            Unanswered::Expired => Self::Deadline,
            Unanswered::Worker(why) => Self::Worker(why),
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
    let slot = places
        .try_acquire()
        .ok_or(Unanswered::Worker(WorkerFailure::Capacity))?;
    spawn(end, move || work(slot))
}

/// Work on a thread of its own. Whoever has this can wait for it more than once.
pub(crate) struct Underway<T>(async_channel::Receiver<Option<T>>);

/// Only terminal observations enter the DNS cache. A wait that times
/// out leaves the receiver live for a later poll.
pub(crate) enum Completion<T> {
    Finished(T),
    Skipped,
    Lost,
}
impl<T> From<Option<T>> for Completion<T> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Skipped, Self::Finished)
    }
}
impl<T> Underway<T> {
    pub(crate) fn wait(&self, end: &Cutoff) -> std::task::Poll<Completion<T>> {
        use std::task::Poll::*;
        match answer(end, &self.0) {
            Ok(value) => Ready(value.into()),
            Err(NoAnswer::Expired) => Pending,
            Err(NoAnswer::Gone) => Ready(Completion::Lost),
        }
    }

    #[cfg(feature = "pac")]
    pub(crate) fn look(&self) -> std::task::Poll<Completion<T>> {
        use async_channel::TryRecvError::{Closed, Empty};
        use std::task::Poll::*;
        match self.0.try_recv() {
            Ok(value) => Ready(value.into()),
            Err(Empty) => Pending,
            Err(Closed) => Ready(Completion::Lost),
        }
    }

    /// Without taking the result.
    #[cfg(all(test, feature = "pac"))]
    pub(crate) fn is_over(&self) -> bool {
        !self.0.is_empty() || self.0.is_closed()
    }

    fn finish(self, end: &Cutoff) -> Result<T, Unanswered> {
        use std::task::Poll::*;
        match self.wait(end) {
            Ready(Completion::Finished(result)) => Ok(result),
            Ready(Completion::Skipped) | Pending => Err(Unanswered::Expired),
            Ready(Completion::Lost) => Err(Unanswered::Worker(WorkerFailure::Stopped)),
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
    straumr_diagnostics::NamedThread::new(straumr_diagnostics::ThreadRole::Aside)
        .spawn(run)
        .map_err(|error| Unanswered::Worker(WorkerFailure::Start(error)))?;
    Ok(Underway(rx))
}

#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod bounded {
    use super::{Cutoff, Unanswered};
    use std::io;

    /// Reads the output of a helper under the place that its supervisor has, which is
    /// taken until both are done.
    pub(crate) fn read_output<T: Send + 'static>(
        end: &Cutoff,
        slot: straumr_diagnostics::process::Lease,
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
        io,
        sync::{Arc, mpsc},
        time::Duration,
    };
    use straumr_time::SystemClock;

    const BUDGET: Duration = Duration::from_secs(10);

    /// A permit is held by the work and not by who waits for it.
    #[test]
    fn a_permit_is_free_when_the_work_is_over() {
        static PLACES: async_lock::Semaphore = async_lock::Semaphore::new(1);
        let slot = || PLACES.try_acquire();
        for _ in 0..200 {
            let end = Cutoff::after(Arc::new(SystemClock), BUDGET);
            let done = aside(&end, &PLACES, |_| 7);
            assert!(matches!(done, Ok(7)));
            assert!(slot().is_some());
        }
        let (release, hold) = mpsc::channel::<()>();
        // The time is up once the work has begun, however late that is.
        let clock = straumr_test_support::HandClock::new();
        let short = Cutoff::after(clock.handle(), BUDGET);
        let left = aside(&short, &PLACES, move |_slot| {
            clock.advance(BUDGET);
            let _released = hold.recv();
        });
        assert!(matches!(left, Err(Unanswered::Expired)));
        assert!(slot().is_none());
        let live = Cutoff::after(Arc::new(SystemClock), BUDGET);
        let full = aside::<()>(&live, &PLACES, |_| panic!("no free place"));
        assert!(matches!(
            full,
            Err(Unanswered::Worker(WorkerFailure::Capacity))
        ));
        drop(release);
        straumr_test_support::eventually("a free place", || slot().is_some());
        let end = Cutoff::after(Arc::new(SystemClock), BUDGET);
        let broken = aside(&end, &PLACES, |_slot| panic!("the work"));
        assert!(matches!(
            broken,
            Err::<(), _>(Unanswered::Worker(WorkerFailure::Stopped))
        ));
        assert!(slot().is_some());
    }

    /// Neither here nor on the thread, when that gets to run too late.
    #[test]
    fn nothing_begins_past_the_end() {
        // The first reading makes the cutoff, the second one is before the thread.
        for in_time in [1, 2] {
            let clock = crate::testing::Late::after(in_time);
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

        let end = Cutoff::after(Arc::new(SystemClock), BUDGET);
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
