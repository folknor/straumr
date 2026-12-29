//! Bounded thread reservations shared by signer waits and verifier jobs.
use crate::locks::CrewLock;
use crate::tls::limits::{CREW_IDLE, CREW_THREADS, IDLE_THREAD};
use alloc::{boxed::Box, vec::Vec};
use core::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use std::{io, sync::mpsc, thread::ThreadId};
use straumr_base::{RankedGuard, panics::contain};

type Job = Box<dyn FnOnce() + Send>;

pub(super) static CREW: Crew = Crew::new(IDLE_THREAD);

/// The reservation lasts through the executor wake, even if the task
/// consumes its result and starts another handshake inside that wake.
pub(super) struct Crew {
    live: AtomicUsize,
    maximum: usize,
    retain: usize,
    /// Threads without work, newest last.
    idle: CrewLock<Vec<Hand>>,
    patience: Duration,
}

/// The one way to give a thread work. It is with the idle ones, with whoever reserved the
/// thread, or with the thread itself beside its job. If it is dropped, the thread ends.
pub(super) struct Hand {
    pub(super) thread: ThreadId,
    jobs: mpsc::Sender<(Job, Hand)>,
}

impl Crew {
    pub(super) const fn new(patience: Duration) -> Self {
        Self::limited(patience, CREW_THREADS, CREW_IDLE)
    }

    const fn limited(patience: Duration, maximum: usize, retain: usize) -> Self {
        Self {
            live: AtomicUsize::new(0),
            maximum,
            retain,
            idle: CrewLock::new(Vec::new()),
            patience,
        }
    }

    pub(super) fn idle(&self) -> RankedGuard<'_, Vec<Hand>> {
        self.idle.lock()
    }

    /// Takes a thread, or starts one. Only that can fail, and there is no job yet that
    /// could be lost by it.
    pub(super) fn reserve(&'static self) -> io::Result<Hand> {
        let idle = self.idle().pop();
        if let Some(hand) = idle {
            return Ok(hand);
        }
        struct Live(&'static Crew);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.live.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let mut count = self.live.load(Ordering::Relaxed);
        loop {
            if count >= self.maximum {
                return Err(io::Error::other("TLS worker capacity exhausted"));
            }
            match self.live.compare_exchange_weak(
                count,
                count + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => count = actual,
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

    fn serve(&self, queue: &mpsc::Receiver<(Job, Hand)>) {
        let mut next = queue.recv().ok();
        while let Some((job, hand)) = next {
            // With the wake in it, which can be any code of the executor's. Only then
            // is the thread free for others.
            contain(job);
            let thread = hand.thread;
            {
                let mut idle = self.idle();
                if idle.len() >= self.retain {
                    return;
                }
                idle.push(hand);
            }
            // real-time: the threads are those of the process, and no connection's clock is theirs.
            next = match queue.recv_timeout(self.patience) {
                Ok(next) => Some(next),
                Err(_) if self.retire(thread) => None,
                // It was reserved as its time ran out.
                Err(_) => queue.recv().ok(),
            };
        }
    }

    /// Whether the thread was idle still, and is not any more.
    fn retire(&self, thread: ThreadId) -> bool {
        let mut idle = self.idle();
        let at = idle.iter().position(|hand| hand.thread == thread);
        at.map(|at| idle.remove(at)).is_some()
    }
}

impl Hand {
    pub(super) fn give(self, job: Job) {
        let jobs = self.jobs.clone();
        // Dropping the rejected job also drops its promise, notifying the task.
        if let Err(rejected) = jobs.send((job, self)) {
            straumr_base::panics::discard(rejected);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::{eventually, patience};

    #[test]
    fn capacity_is_held_until_the_worker_exits() {
        let crew: &'static Crew = Box::leak(Box::new(Crew::limited(patience(), 1, 0)));
        let hand = crew.reserve().unwrap();
        assert!(crew.reserve().is_err());
        let (done, wait) = mpsc::channel();
        hand.give(Box::new(move || wait.recv().unwrap()));
        assert!(crew.reserve().is_err());
        done.send(()).unwrap();
        eventually("worker exit", || crew.live.load(Ordering::Relaxed) == 0);
        assert!(crew.idle().is_empty());
        drop(crew.reserve().unwrap());
        eventually("reservation released", || {
            crew.live.load(Ordering::Relaxed) == 0
        });
    }
}
