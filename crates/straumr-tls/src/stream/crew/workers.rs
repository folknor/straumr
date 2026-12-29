//! Worker lifetime, handoff and retirement after admission.
use super::{Busy, Crew};
use alloc::boxed::Box;
use std::{io, sync::mpsc, thread::ThreadId};
use straumr_base::panics::contain;

pub(super) type Job = Box<dyn FnOnce() + Send>;

/// The one way to give a thread work. It is with the idle ones, with whoever reserved the
/// thread, or with the thread itself beside its job. If it is dropped, the thread ends.
pub(super) struct Hand {
    pub(super) thread: ThreadId,
    jobs: mpsc::Sender<Work>,
}

/// What a thread is sent. It keeps itself reachable for the next one with `hand`.
struct Work {
    job: Job,
    hand: Hand,
    busy: Busy,
}

impl Crew {
    /// Admission already counted the thread. The closure owns that count
    /// even if the OS refuses to start it and the builder drops the closure.
    pub(super) fn start(&'static self) -> io::Result<Hand> {
        struct Live(&'static Crew);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.load().live -= 1;
            }
        }
        let live = Live(self);
        let (jobs, queue) = mpsc::channel();
        let thread = straumr_diagnostics::NamedThread::new(straumr_diagnostics::ThreadRole::TlsJob)
            .spawn(move || {
                let _live = live;
                self.serve(&queue);
            })?;
        Ok(Hand {
            thread: thread.thread().id(),
            jobs,
        })
    }

    fn serve(&self, queue: &mpsc::Receiver<Work>) {
        let mut next = queue.recv().ok();
        while let Some(Work { job, hand, busy }) = next {
            // With the wake in it, which can be any code of the executor's. Only then
            // is the thread free for others.
            contain(job);
            let thread = hand.thread;
            {
                let mut load = self.load();
                busy.settle(&mut load);
                if load.idle.len() >= self.retain {
                    return;
                }
                load.idle.push(hand);
            }
            // real-time: the threads are those of the process, and no connection's clock is theirs.
            next = self.after_wait(thread, queue.recv_timeout(self.patience).ok(), || {
                queue.recv().ok()
            });
        }
    }

    fn after_wait(
        &self,
        thread: ThreadId,
        work: Option<Work>,
        reserved: impl FnOnce() -> Option<Work>,
    ) -> Option<Work> {
        work.or_else(|| {
            // The hand can be reserved as its time runs out.
            if self.retire(thread) {
                None
            } else {
                reserved()
            }
        })
    }

    /// Whether the thread was idle still, and is not any more.
    fn retire(&self, thread: ThreadId) -> bool {
        let mut load = self.load();
        let at = load.idle.iter().position(|hand| hand.thread == thread);
        at.map(|at| load.idle.remove(at)).is_some()
    }
}

impl Hand {
    pub(super) fn give(self, job: Job, busy: Busy) {
        let jobs = self.jobs.clone();
        let hand = self;
        // Dropping the rejected job also drops its promise, notifying the task.
        if let Err(rejected) = jobs.send(Work { job, hand, busy }) {
            straumr_base::panics::discard(rejected);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Purpose;
    use super::*;
    use core::time::Duration;
    use straumr_test_support::{eventually, patience};

    #[test]
    fn a_reserved_thread_outlasts_its_time_and_an_idle_one_ends() {
        for give in [true, false] {
            let crew: &'static Crew = Box::leak(Box::new(Crew::new(2, 1, 1)));
            let (jobs, queue) = mpsc::channel();
            let (entered, ready) = mpsc::channel();
            let (start, reserved) = mpsc::channel();
            let (waiting, ack) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                let thread = std::thread::current().id();
                crew.load().idle.push(Hand { thread, jobs });
                entered.send(()).unwrap();
                reserved.recv_timeout(patience()).unwrap();
                // Inject timeout after the parent took the hand. Acknowledge
                // the retirement decision before the job can be submitted.
                if let Some(Work { job, .. }) = crew.after_wait(thread, None, || {
                    waiting.send(()).unwrap();
                    queue.recv_timeout(patience()).ok()
                }) {
                    job();
                    true
                } else {
                    false
                }
            });
            ready.recv_timeout(patience()).unwrap();
            let mut load = crew.load();
            let hand = load.idle.pop().unwrap();
            let busy = Busy::new(crew, Purpose::Check, &mut load);
            drop(load);
            start.send(()).unwrap();
            ack.recv_timeout(patience()).unwrap();
            if give {
                let expected = hand.thread;
                let job = move || assert_eq!(std::thread::current().id(), expected);
                hand.give(Box::new(job), busy);
            } else {
                drop((hand, busy));
            }
            assert_eq!(
                straumr_test_support::joined("reserved worker", patience(), worker),
                give
            );
            assert_eq!(crew.stats().busy, 0);
        }
        // Smoke test the real receive timeout on a genuinely idle thread.
        static IDLE: Crew = {
            let mut crew = Crew::new(2, 1, 1);
            crew.patience = Duration::from_millis(20);
            crew
        };
        drop(IDLE.reserve(Purpose::Check).unwrap());
        eventually("idle worker exit", || IDLE.load().live == 0);
        assert!(IDLE.load().idle.is_empty());
    }

    #[test]
    fn a_worker_beyond_the_reserve_exits_after_its_job() {
        let mut crew = Crew::new(2, 1, 1);
        crew.retain = 0;
        let crew: &'static Crew = Box::leak(Box::new(crew));
        let mut reserved = crew.reserve(Purpose::Check).unwrap();
        assert!(crew.reserve(Purpose::Check).is_err());
        let (done, wait) = mpsc::channel();
        reserved.give(Box::new(move || wait.recv().unwrap()));
        assert!(crew.reserve(Purpose::Check).is_err());
        done.send(()).unwrap();
        eventually("worker exit", || crew.load().live == 0);
        assert!(crew.load().idle.is_empty());
        drop(crew.reserve(Purpose::Check).unwrap());
        eventually("reservation released", || crew.load().live == 0);
    }
}
