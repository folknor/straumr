//! The threads that a server runs its work on, kept for the next when they are done.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct WorkerId(u64);

use crate::{
    events::WeakSink,
    locks::{RefusingLock, SpareLock},
    time::Deadline,
};
use std::{
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::Instant,
};
use straumr_base::RankedGuard;

pub(crate) type Job = Box<dyn FnOnce() + Send>;

/// The threads a server runs its work on: the connections of a blocking server,
/// from the first on, offloaded synchronous handlers, layers and body
/// producers. It keeps finished threads for reuse, so a job that finds one costs no thread
/// spawn and runs where the allocator's thread cache is already warm. It only
/// keeps threads: it never caps them. Connections are bounded by admission,
/// offloads by the [`App`](crate::web::App)'s permits, which a server shares with every other
/// server serving the same `App`, or by those of the [`Workers`](crate::web::Workers) that a reply
/// was given. The newest idle thread is taken first, and
/// one left idle for the idle timeout ends, as do all of them with the last
/// clone.
///
/// Each server builds its own from its `worker_idle_timeout`. Work that no
/// server drives uses [`shared`](Self::shared), unless it is told otherwise:
///
/// - a connection that you drive yourself by [`Resources::threads`](crate::web::Resources::threads),
/// - a request made in the process by [`Request::set_threads`](crate::web::Request::set_threads),
/// - the body of a reply that has not been through an app by [`Reply::with_workers`](crate::web::Reply::with_workers).
///
/// Clones share the threads, and a clone stays usable after its server has stopped.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "web"),
    expect(unreachable_pub, reason = "it is public with `web`")
)]
pub struct Threads(Arc<Pool>);
struct Pool {
    host: crate::clock::HostTime,
    idle_timeout: straumr_base::time::Timeout,
    spare: SpareLock<Idle>,
    ids: AtomicU64,
    /// Those of the server whose threads these are. The process-wide default has none.
    events: WeakSink,
    /// The last thread that was asked for did not start.
    refusing: RefusingLock<crate::events::Failing>,
    /// No thread can be started, as on a system that has run out of them.
    #[cfg(test)]
    barren: std::sync::atomic::AtomicBool,
}
#[derive(Default)]
struct Idle {
    /// Threads waiting for work, newest last. One that waits and is not
    /// listed belongs to a [`Reserved`].
    workers: Vec<Spare>,
    /// How many [`Owed`] there are.
    owed: usize,
}
impl Idle {
    /// The newest, if there are more than `left` whose time is not over. The newest entry has
    /// the latest deadline, and a worker can still be waiting for the lock when its time is up.
    fn take(&mut self, left: usize, now: Instant) -> Option<Worker> {
        let last = self.workers.len().checked_sub(left + 1)?;
        // real-time: see `Threads::rest`.
        if self.workers[last]
            .until
            .passed(straumr_base::time::TimeBase::System.reading(now))?
        {
            return None;
        }
        self.workers.pop().map(|spare| spare.worker)
    }
}
/// The way to hand a thread some work. There is one for each thread, and it is
/// in the list, in a [`Reserved`] or with the job the thread has. An idle
/// thread has neither this nor the pool, so it ends when nobody else has.
struct Worker {
    id: WorkerId,
    tx: mpsc::SyncSender<Message>,
    notified: Arc<AtomicBool>,
}
struct Spare {
    worker: Worker,
    /// When it has been idle for long enough.
    until: Deadline,
}
enum Message {
    Run(Work),
    /// A reservation was given back without a job.
    Idle(Arc<AtomicBool>),
}
struct Work {
    job: Job,
    worker: Worker,
    threads: Threads,
}
#[cfg(feature = "web")]
impl Default for Threads {
    /// New ones, which end after ten idle seconds.
    fn default() -> Self {
        Self::new(straumr_base::time::Timeout::After(
            crate::tuning::DEFAULT_WORKER_IDLE_TIMEOUT,
        ))
    }
}
impl Threads {
    /// Threads of one's own, which nobody shares but the clones. No
    /// [`ListenerEvent::NoThread`](crate::ListenerEvent::NoThread) tells of them, since they are
    /// no server's.
    #[cfg(feature = "web")]
    pub fn new(idle_timeout: straumr_base::time::Timeout) -> Self {
        Self::of_server(idle_timeout, WeakSink::default())
    }
    /// The server hears if the system gives it no threads.
    pub(crate) fn of_server(idle_timeout: straumr_base::time::Timeout, events: WeakSink) -> Self {
        Self(Arc::new(Pool {
            host: Default::default(),
            idle_timeout,
            spare: SpareLock::default(),
            ids: AtomicU64::new(0),
            events,
            refusing: RefusingLock::default(),
            #[cfg(test)]
            barren: false.into(),
        }))
    }
    /// Those of the server, if these are the threads of one.
    #[cfg(feature = "web")]
    pub(crate) fn events(&self) -> &WeakSink {
        &self.0.events
    }
    /// How many the system was asked for.
    #[cfg(all(test, feature = "web"))]
    pub(crate) fn started(&self) -> u64 {
        self.0.ids.load(Ordering::Relaxed)
    }
    #[cfg(all(test, feature = "web"))]
    pub(crate) fn owed(&self) -> usize {
        self.spare().owed
    }
    #[cfg(all(test, feature = "web"))]
    pub(crate) fn idle(&self) -> usize {
        self.spare().workers.len()
    }
    #[cfg(all(test, feature = "web", feature = "tokio", feature = "compression"))]
    pub(crate) fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    #[cfg(all(test, feature = "web"))]
    pub(crate) fn set_barren(&self, barren: bool) {
        self.0.barren.store(barren, Ordering::Relaxed);
    }
    /// Those of the process, for work that no server drives. They end after ten idle seconds.
    #[cfg(feature = "web")]
    #[must_use]
    pub fn shared() -> Self {
        static SHARED: std::sync::LazyLock<Threads> = std::sync::LazyLock::new(Threads::default);
        SHARED.clone()
    }
    fn spare(&self) -> RankedGuard<'_, Idle> {
        self.0.spare.lock()
    }
    /// List a thread that is idle from now on.
    fn rest(&self, worker: Worker, notify: bool) -> Deadline {
        let mut spare = self.spare();
        // real-time: servers with clocks of their own can share the threads.
        let until = Deadline::after(
            straumr_base::time::TimeBase::System.reading(self.0.host.host_time()),
            self.0.idle_timeout,
        );
        // The deadline lives here. One outstanding notice suffices until the
        // receiver asks for the latest deadline under this same lock.
        if !self.0.idle_timeout.is_zero()
            && (!notify
                || worker.notified.swap(true, Ordering::Relaxed)
                || worker
                    .tx
                    .try_send(Message::Idle(std::sync::Arc::clone(&worker.notified)))
                    .is_ok())
        {
            spare.workers.push(Spare { worker, until });
        }
        until
    }
    /// Take an idle thread, or start one, without giving it anything to do
    /// yet. Only that can fail.
    #[cfg(feature = "web")]
    pub(crate) fn reserve(&self) -> io::Result<Reserved> {
        let spare = self.spare().take(0, self.0.host.host_time());
        self.reserved(spare)
    }
    /// An idle thread, or a new one, for a connection that has just come. It takes no spare
    /// one that would leave fewer than are [owed](Self::owe), or a system without threads could
    /// keep those waiting for as long as others connect.
    pub(crate) fn reserve_new(&self) -> io::Result<Reserved> {
        let spare = {
            let mut spare = self.spare();
            let owed = spare.owed;
            spare.take(owed, self.0.host.host_time())
        };
        self.reserved(spare)
    }
    /// An idle thread if there is one. This starts none and tells nobody, so a waker can do it.
    #[cfg(feature = "web")]
    pub(crate) fn reserve_spare(&self) -> Option<Reserved> {
        let worker = self.spare().take(0, self.0.host.host_time())?;
        Some(self.holding(worker))
    }
    fn reserved(&self, spare: Option<Worker>) -> io::Result<Reserved> {
        let worker = match spare {
            Some(worker) => worker,
            None => self.start()?,
        };
        Ok(self.holding(worker))
    }
    fn holding(&self, worker: Worker) -> Reserved {
        Reserved {
            threads: self.clone(),
            worker: Some(worker),
        }
    }
    /// For a job that has found no thread and is to be tried again.
    #[cfg(feature = "web")]
    pub(crate) fn owe(&self) -> Owed {
        self.spare().owed += 1;
        Owed(self.clone())
    }
    fn start(&self) -> io::Result<Worker> {
        let started = self.spawn();
        let report = {
            let mut refusing = self.0.refusing.lock();
            let attempt = match &started {
                Err(error) => Err(crate::ListenerEvent::NoThread { kind: error.kind() }),
                Ok(_) => Ok(crate::Streak::Worker),
            };
            refusing.defer(&self.0.events, attempt)
        };
        if let Some(report) = report {
            report();
        }
        started
    }
    fn spawn(&self) -> io::Result<Worker> {
        #[cfg(test)]
        if self.0.barren.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let id = WorkerId(self.0.ids.fetch_add(1, Ordering::Relaxed));
        // One idle notice and one guaranteed slot for the unique reservation.
        let (tx, rx) = mpsc::sync_channel(2);
        let pool = Arc::downgrade(&self.0);
        let host = self.0.host;
        straumr_host::NamedThread::new(straumr_host::ThreadRole::Worker).spawn(move || {
            Self::work(&pool, id, &rx, host);
        })?;
        Ok(Worker {
            id,
            tx,
            notified: Arc::default(),
        })
    }
    /// Hand `job` to an idle thread, or start one. When no thread can be
    /// started the job comes back unstarted with the error.
    #[cfg(feature = "web")]
    pub(crate) fn submit(&self, job: Job) -> Result<(), (Job, io::Error)> {
        match self.reserve() {
            Ok(thread) => {
                thread.run(job);
                Ok(())
            }
            Err(error) => Err((job, error)),
        }
    }
    /// A thread of the pool: run jobs until none comes for a while. A
    /// panicking job ends its thread, which was in no idle list at the time.
    fn work(
        pool: &Weak<Pool>,
        id: WorkerId,
        jobs: &mpsc::Receiver<Message>,
        host: crate::clock::HostTime,
    ) {
        // A reservation lasts until its owner sends a job or gives it back.
        let mut until = Deadline::Never;
        loop {
            // real-time: see `rest`.
            let next = match until
                .step(straumr_base::time::TimeBase::System.reading(host.host_time()))
                .expect("one server clock")
            {
                straumr_base::time::Remaining::Unlimited => jobs.recv().map_err(Into::into),
                // real-time: as above.
                straumr_base::time::Remaining::For(step) => jobs.recv_timeout(step),
            };
            match next {
                Ok(Message::Run(Work {
                    job,
                    worker,
                    threads,
                })) => {
                    job();
                    until = threads.rest(worker, false);
                }

                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                notice @ (Ok(Message::Idle(_)) | Err(mpsc::RecvTimeoutError::Timeout)) => {
                    let Some(threads) = pool.upgrade().map(Self) else {
                        return;
                    };
                    let mut spare = threads.spare();
                    if let Ok(Message::Idle(flag)) = notice {
                        flag.store(false, Ordering::Relaxed);
                    }
                    let listed = spare.workers.iter().position(|spare| spare.worker.id == id);
                    let Some(at) = listed else {
                        until = Deadline::Never;
                        continue;
                    };
                    until = spare.workers[at].until;
                    // real-time: see `rest`.
                    if until
                        .passed(straumr_base::time::TimeBase::System.reading(host.host_time()))
                        .expect("one server clock")
                    {
                        spare.workers.remove(at);
                        return;
                    }
                }
            }
        }
    }
}
/// A job that waits for another try to get a thread. A new connection that takes a spare one
/// leaves as many as there are of these.
#[cfg(feature = "web")]
pub(crate) struct Owed(Threads);
#[cfg(feature = "web")]
impl Drop for Owed {
    fn drop(&mut self) {
        self.0.spare().owed -= 1;
    }
}

/// A thread that waits for one job. Dropped without one, it is idle again at
/// once, and starts its idle timer.
pub(crate) struct Reserved {
    threads: Threads,
    worker: Option<Worker>,
}
impl Reserved {
    pub fn run(mut self, job: Job) {
        if let Some(worker) = self.worker.take() {
            let tx = worker.tx.clone();
            let work = Work {
                job,
                worker,
                threads: self.threads.clone(),
            };
            // It ends only while it is listed as idle, or by the panic of a
            // job it has.
            assert!(
                tx.try_send(Message::Run(work)).is_ok(),
                "a reserved thread ended"
            );
        }
    }
}
impl Drop for Reserved {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.threads.rest(worker, true);
        }
    }
}

#[cfg(all(test, feature = "web"))]
mod tests;
