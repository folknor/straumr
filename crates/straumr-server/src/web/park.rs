//! Where the connections of [`super::blocking::Server`] wait without a
//! thread: between requests, before the first one, between the messages of a
//! parked session, for the peer to take what one has sent, and while the
//! application waits for something of its own. One thread watches them all
//! through the system's readiness poller (epoll on Linux and Android, kqueue on the BSDs and
//! macOS, `poll` elsewhere) and hands each that has work to the server's
//! [`Threads`], which reuses threads that have just finished.
use super::sync::{Job, Threads};
use crate::{
    ListenerEvent, Streak, WaitsFor,
    blocking::endpoint::{Bell, Endpoint},
    events::{Failing, Hold, WeakSink},
    time::Deadline,
};
use std::task::{Wake, Waker};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    sync::{Arc, MutexGuard, Weak, mpsc},
    time::{Duration, Instant},
};
use straumr_base::{Lock, Signal, panics::contain};
use straumr_time::{Clock, Timer};

/// Why a parked connection runs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    Ready,
    Expired,
    Notified,
    Stopping,
    /// The poller has ended, and nobody runs it again after this. The server
    /// has cut it off by then, so it finds that and ends by itself.
    Finished,
}

/// What a registration waits for, apart from its times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Interest {
    Input,
    /// Room for output. The end of the peer's input is no reason to run: there
    /// would be another at once, for as long as it takes nothing.
    Room,
    /// Room, but not before the poller's retry time has passed.
    Later,
    /// Nothing of the socket: the application waits, and calls
    /// [`Poller::rouse`] through its waker.
    Called,
    /// Either of these, a ring or a call, whichever comes first: a connection
    /// with many things under way. With neither it waits like one that is called.
    Duplex {
        input: bool,
        room: bool,
    },
}
impl Interest {
    fn input(self) -> bool {
        matches!(self, Self::Input | Self::Duplex { input: true, .. })
    }
    fn room(self) -> bool {
        matches!(
            self,
            Self::Room | Self::Later | Self::Duplex { room: true, .. }
        )
    }
    fn watches(self) -> bool {
        self.input() || self.room()
    }
    fn hears_calls(self) -> bool {
        matches!(self, Self::Called | Self::Duplex { .. })
    }
}

/// Whom a registration is for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Key {
    /// The number of the connection, by which it is found again.
    pub id: u64,
    /// That of its listener.
    pub listener: usize,
}
#[cfg(test)]
impl From<u64> for Key {
    fn from(id: u64) -> Self {
        Self { id, listener: 0 }
    }
}

pub(crate) type Task = Box<dyn FnOnce(Reason) + Send>;

/// When a parked connection runs again by itself. The first two are of the server's clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Times {
    /// It has something to do in between.
    pub wake: Option<Instant>,
    /// Its time is up. Kept apart, so that a wake that found no thread does
    /// not take this along.
    pub end: Option<Instant>,
    /// By the time of the system: when to look again at what that may not tell of. A clock
    /// that stands still must not keep anybody from it.
    pub look: Option<Instant>,
}
impl Times {
    fn next(self) -> Option<Instant> {
        self.wake.into_iter().chain(self.end).min()
    }
    fn after(self, now: Now) -> Self {
        Self {
            wake: self.wake.filter(|at| *at > now.clock),
            end: self.end.filter(|at| *at > now.clock),
            look: self.look.filter(|at| *at > now.system),
        }
    }
    /// Look at `at` at the latest.
    pub(super) fn look_at(&mut self, at: Option<Instant>) {
        self.look = self.look.into_iter().chain(at).min();
    }
}

/// One look at both times: that of the server's clock, and the system's.
#[derive(Clone, Copy, Debug)]
struct Now {
    clock: Instant,
    system: Instant,
}

/// Until when the watcher sleeps, by either time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Until {
    clock: Deadline,
    system: Option<Instant>,
}

/// Whose time it is. Simultaneous retries keep their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Due {
    Parked(u64),
    /// The serial number of a job that found no thread.
    Deferred(u64),
}

struct Parked {
    socket: Endpoint,
    interest: Interest,
    serial: u64,
    times: Times,
    /// The system did not take the socket for watching, or was not given it. There is no
    /// word of it but by the look in its times.
    unwatched: bool,
    /// It is on the list of those the watcher is to run.
    roused: bool,
    task: Task,
}
impl Parked {
    fn watched(&self) -> bool {
        !self.unwatched && self.interest.watches()
    }
}

/// A connection that found no thread, bound to why it runs.
struct Deferred {
    /// Those that were still ahead: each is worth another try. The look is there for the
    /// usual retry at the latest.
    times: Times,
    job: Job,
}

#[derive(Default)]
struct Table {
    parked: HashMap<u64, Parked>,
    /// The next time of each of the parked and the deferred by the server's clock, and no
    /// others: a session parks again for every message, always with the same one.
    timers: BTreeSet<(Instant, Due)>,
    /// The same for the system's time.
    looks: BTreeSet<(Instant, Due)>,
    /// Those the watcher is to run, on somebody's word. Each is there once for
    /// a registration, which may be gone by now. All words are the same, so
    /// whoever has the mark under that key is meant.
    roused: Vec<u64>,
    /// The watcher is to run everybody, since the server stops.
    stopping: bool,
    /// Counts registrations and deferred jobs, to tell one from the next with the same key.
    serial: u64,
    /// When the poller wakes up next, if it is waiting.
    next: Option<Until>,
    /// By serial number.
    backlog: BTreeMap<u64, Deferred>,
    /// The same, not in there yet: the watcher says when they are tried again.
    refused: Vec<(Times, Job)>,
    /// The watcher is to leave.
    done: bool,
    /// It has taken along whoever was there, and sees to nobody else.
    closed: bool,
    /// The system took none of the last sockets that it was given for watching.
    refusing: bool,
}
impl Table {
    fn claim(&mut self, key: u64) -> Option<Parked> {
        let parked = self.parked.remove(&key)?;
        self.unlist(Due::Parked(key), parked.times);
        Some(parked)
    }
    fn undefer(&mut self, serial: u64) -> Option<Deferred> {
        let deferred = self.backlog.remove(&serial)?;
        self.unlist(Due::Deferred(serial), deferred.times);
        Some(deferred)
    }
    fn list(&mut self, due: Due, times: Times) {
        self.timers.extend(times.next().map(|at| (at, due)));
        self.looks.extend(times.look.map(|at| (at, due)));
    }
    fn unlist(&mut self, due: Due, times: Times) {
        if let Some(at) = times.next() {
            self.timers.remove(&(at, due));
        }
        if let Some(at) = times.look {
            self.looks.remove(&(at, due));
        }
    }
    /// The next moment something is due, `cap` at the latest. `system` is the time now.
    fn due(&self, system: Instant, cap: Option<Instant>) -> Until {
        if self.stopping || !self.roused.is_empty() {
            return Until {
                clock: Deadline::NEVER,
                system: Some(system),
            };
        }
        let look = self.looks.first().map(|(at, _)| *at);
        Until {
            clock: self
                .timers
                .first()
                .map_or(Deadline::NEVER, |(at, _)| Deadline::at(*at)),
            system: look.into_iter().chain(cap).min(),
        }
    }
}

pub(crate) struct Poller {
    clock: Arc<dyn Clock>,
    threads: Threads,
    retry: Duration,
    sys: sys::Sys,
    table: Lock<Table>,
    rung: Rung,
}

/// Wakes the poller's thread from its pause after a failed wait or a panic, as
/// the bell does from the wait. It stays rung too until somebody has seen it. Its lock
/// is the innermost, and is held for nothing else.
#[derive(Default)]
struct Rung(Lock<bool>, Signal);
impl Rung {
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.0.lock()
    }
    fn ring(&self) {
        *self.lock() = true;
        self.1.notify_all();
    }
    fn clear(&self) {
        *self.lock() = false;
    }
    fn wait(&self, timeout: Duration) {
        let _rung = self
            .1
            .wait_timeout_while(self.lock(), timeout, |rung| !*rung);
    }
}

/// Has the poller's thread look at the clock again. It is woken anywhere, under a lock of the
/// clock's for one, and takes none but that of the [`Rung`].
struct Stir(Weak<Poller>);
impl Wake for Stir {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(poller) = self.0.upgrade() {
            poller.wake();
        }
    }
}

impl Poller {
    /// Without its thread.
    fn idle(clock: Arc<dyn Clock>, threads: Threads, retry: Duration) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            clock,
            threads,
            retry: straumr_time::wait_step(retry),
            sys: sys::Sys::new()?,
            table: Lock::default(),
            rung: Rung::default(),
        }))
    }

    /// Start the poller's thread. It ends once the [`Watcher`] is dropped.
    pub fn start(
        clock: Arc<dyn Clock>,
        threads: Threads,
        retry: Duration,
    ) -> io::Result<(Arc<Self>, Watcher)> {
        let open = threads.events().hold();
        let poller = Self::idle(clock, threads, retry)?;
        let watching = std::sync::Arc::<_>::clone(&poller);
        let (closed, closing) = mpsc::channel();
        straumr_diagnostics::NamedThread::new("poll").spawn(move || watching.run(closed))?;
        let watcher = Watcher {
            poller: Arc::clone(&poller),
            closing,
            _open: open,
        };
        Ok((poller, watcher))
    }

    /// Of the server whose threads these are.
    fn events(&self) -> &WeakSink {
        self.threads.events()
    }

    /// Do not ask the clock under this: it is the application's, and may stop
    /// the server right there, which comes back here to say so.
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock()
    }

    /// Have the poller look at the table again, after a change to it.
    fn wake(&self) {
        self.rung.ring();
        self.sys.ring();
    }

    fn now(&self) -> Now {
        Now {
            clock: self.clock.now(),
            // real-time: for what the system does not tell of.
            system: Instant::now(),
        }
    }

    /// When the system may have what it has just refused.
    fn retry_at(&self) -> Option<Instant> {
        // real-time: it is the system's own.
        Deadline::after(Instant::now(), self.retry).instant()
    }

    /// Wait for what `interest` says of `socket`, for one of `times` or for
    /// a notification. This reads no clock of the application's. Returns the number of this registration.
    /// Once the poller has [ended](Reason::Finished), the task runs right here
    /// instead. So only a thread of the server's may call this.
    pub fn park(
        &self,
        key: impl Into<Key>,
        socket: Endpoint,
        interest: Interest,
        mut times: Times,
        task: Task,
    ) -> u64 {
        let Key { id: key, listener } = key.into();
        let mut table = self.table();
        if table.closed {
            drop(table);
            task(Reason::Finished);
            return 0;
        }
        let later = interest == Interest::Later;
        let refused = if later || !interest.watches() {
            None
        } else {
            let refused = self.sys.add(&socket, key, interest).err();
            let before = std::mem::replace(&mut table.refusing, refused.is_some());
            refused.map(|error| (error, !before))
        };
        // An immediate retry could just park again. Keep the key so a
        // notification or stop can still find a refused registration.
        // Only jobs already claimed and waiting for a thread go in the backlog.
        let unwatched = later || refused.is_some();
        if unwatched {
            times.look_at(self.retry_at());
        }
        // The system may not tell of the end of a wait for room. Whoever runs then finds
        // out by its next write, and `end` stays what it is.
        if !unwatched
            && interest.room()
            && let Some(step) = socket.room_look()
        {
            // real-time: it samples the socket.
            times.look_at(Deadline::after(Instant::now(), step).instant());
        }
        table.serial += 1;
        let serial = table.serial;
        let parked = Parked {
            socket,
            interest,
            serial,
            times,
            unwatched,
            roused: false,
            task,
        };
        table.list(Due::Parked(key), times);
        let sooner = |next: Until| {
            times.next().is_some_and(|at| Deadline::at(at) < next.clock)
                || times
                    .look
                    .is_some_and(|at| next.system.is_none_or(|next| at < next))
        };
        if table.next.is_some_and(sooner) {
            self.wake();
        }
        let old = table.parked.insert(key, parked);
        // Somebody else may run the connection to its end once the table is free.
        let report =
            refused.and_then(|(error, first)| first.then(|| (error, self.events().hold())));
        drop(table);
        debug_assert!(old.is_none(), "parked twice");
        if let Some((error, _open)) = report {
            let event = ListenerEvent::PollRegistrationFailed {
                id: key,
                listener,
                error,
            };
            self.events().emit(event);
        }
        serial
    }

    /// Before the task runs, which can park the socket again.
    fn unwatch(&self, key: u64, parked: &Parked) {
        if parked.watched() {
            self.sys.delete(&parked.socket, key, parked.interest);
        }
    }

    /// Claim the only task for this registration, if it is the one meant, while
    /// holding the table lock: another may have the key by now.
    /// Delete after unlocking, before returning it. Only that task can
    /// park the socket again, and it cannot run until the old registration is
    /// deleted. A concurrent notification cannot claim the removed entry.
    fn take_if(&self, key: u64, meant: impl FnOnce(&Parked) -> bool) -> Option<Parked> {
        let parked = {
            let mut table = self.table();
            if !table.parked.get(&key).is_some_and(meant) {
                return None;
            }
            table.claim(key)?
        };
        self.unwatch(key, &parked);
        Some(parked)
    }

    /// Run a connection now that waits for input. False if there is none: one
    /// whose peer has output to take first is not to be bothered.
    pub fn notify(&self, key: u64) -> bool {
        self.call(key, |parked| {
            matches!(parked.interest, Interest::Input | Interest::Duplex { .. })
        })
    }

    /// Run this very registration now, if it is still there.
    pub fn recall(&self, key: u64, serial: u64) {
        self.call(key, |parked| parked.serial == serial);
    }

    /// The caller may be a thread of the application's, which is to be left with
    /// no connection that it can neither run nor drop. So the thread for it comes
    /// first, and without one the watcher sees to it. This reads no clock.
    fn call(&self, key: u64, meant: impl FnOnce(&Parked) -> bool) -> bool {
        let serial = match self.table().parked.get(&key) {
            Some(parked) if meant(parked) => parked.serial,
            _ => return false,
        };
        // Whoever has the key after that has parked since, and looks for itself.
        let same = |parked: &Parked| parked.serial == serial;
        match self.threads.reserve() {
            Ok(thread) => {
                let Some(Parked { task, .. }) = self.take_if(key, same) else {
                    return false;
                };
                thread.run(Box::new(move || task(Reason::Notified)));
                true
            }
            Err(_) => self.mark(key, same),
        }
    }

    /// Have the watcher run a connection, soon. False if it is not there.
    fn mark(&self, key: u64, meant: impl FnOnce(&Parked) -> bool) -> bool {
        let mut table = self.table();
        let Some(parked) = table.parked.get_mut(&key) else {
            return false;
        };
        if !meant(parked) {
            return false;
        }
        if !std::mem::replace(&mut parked.roused, true) {
            table.roused.push(key);
            self.stir(&table);
        }
        true
    }

    /// Have the watcher run a connection whose application waits, soon. This is
    /// what a waker does, so it may be anywhere, under anybody's lock: it reads
    /// no clock, and neither runs nor drops anything of the application's.
    pub fn rouse(&self, key: u64) {
        self.mark(key, |parked| parked.interest.hears_calls());
    }

    /// Have the watcher run whatever is registered under this key, soon. The
    /// caller never holds the task: dropping one can run the application's
    /// code, which may wait for the very thread that asks.
    pub fn hurry(&self, key: u64) {
        self.mark(key, |_| true);
    }

    /// Wake the watcher for a change to the table, unless it is about to look.
    fn stir(&self, table: &Table) {
        if table.next.is_some() {
            self.wake();
        }
    }

    #[cfg(test)]
    pub fn parked(&self) -> usize {
        self.table().parked.len()
    }

    /// Drop what waits for room under this key.
    pub fn forget(&self, key: u64) {
        let room = |parked: &Parked| matches!(parked.interest, Interest::Room | Interest::Later);
        drop(self.take_if(key, room));
    }

    /// The server is stopping: everyone hears of it, from the watcher. Whoever
    /// stops the server may be unwinding, or be its clock, so this reads none,
    /// and neither runs nor drops anything of the application's.
    pub fn stopping(&self) {
        let mut table = self.table();
        table.stopping = true;
        self.stir(&table);
    }

    /// Have the watcher leave. Whoever is parked then has its last run.
    fn finish(&self) {
        let mut table = self.table();
        table.done = true;
        self.wake();
    }

    /// Give a connection a thread of the server's. Only the watcher does it so.
    fn dispatch(&self, parked: Parked, reason: Reason, now: Now) {
        let Parked { times, task, .. } = parked;
        self.attempt(times, Box::new(move || task(reason)), now);
    }
    /// The same for a job, with what is ahead of its times at `now`: once an
    /// attempt after it has failed, a time is spent, and only the usual retry is
    /// left.
    fn attempt(&self, times: Times, job: Job, now: Now) {
        let left = self.submit(times.after(now), job);
        debug_assert!(left.is_none(), "the watcher itself closes the table");
    }

    /// Hand a job to the threads, or keep it for a retry when no thread
    /// could be started. It comes back if the poller has ended as well. This
    /// reads no clock: one that panics would take the job along.
    #[must_use]
    pub fn submit(&self, times: Times, job: Job) -> Option<Job> {
        let Err((job, _)) = self.threads.submit(job) else {
            return None;
        };
        let mut table = self.table();
        if table.closed {
            return Some(job);
        }
        table.refused.push((times, job));
        self.stir(&table);
        None
    }

    /// Until when the watcher may wait now, a retry at most if it has `failed`
    /// to. None once the poller has finished. A change to the table before this
    /// counts here, and one after it rings. Whoever parks next compares its times with
    /// this, so the wait must really end then, also when nobody waits yet.
    fn plan(&self, failed: bool) -> Option<Until> {
        self.rung.clear();
        let mut table = self.table();
        if table.done {
            return None;
        }
        for (mut times, job) in std::mem::take(&mut table.refused) {
            // A time that has passed since is worth a try at once.
            times.look_at(self.retry_at());
            table.serial += 1;
            let serial = table.serial;
            table.list(Due::Deferred(serial), times);
            table.backlog.insert(serial, Deferred { times, job });
        }
        let cap = if failed { self.retry_at() } else { None };
        // real-time: for whoever is called for right now.
        let next = table.due(Instant::now(), cap);
        table.next = Some(next);
        Some(next)
    }

    /// The poller's thread. The clock may panic, which is a fault of the
    /// application's. It costs the others a pause, and nobody the watcher.
    fn run(self: &Arc<Self>, closed: mpsc::Sender<()>) {
        // Out here, since a streak goes on whatever has panicked.
        let (mut keys, mut waits) = (Vec::new(), Failing::default());
        while !self.table().done {
            contain(|| self.watch(&mut keys, &mut waits));
            self.pause();
        }
        self.close(closed);
    }

    /// Not to panic again and again. Only the end cuts it short, for a clock may
    /// have rung as well.
    fn pause(&self) {
        const PAUSE: Duration = Duration::from_millis(100);
        // real-time: it is the clock that has failed.
        let end = Deadline::after(Instant::now(), self.retry.min(PAUSE));
        loop {
            self.rung.clear();
            // real-time: as above.
            let left = end.left(Instant::now());
            if left.is_zero() || self.table().done {
                return;
            }
            self.rung.wait(left);
        }
    }

    /// Give everybody that is left the last run. If there is no thread for one,
    /// this is the thread, which nobody waits for once it has `closed`.
    fn close(&self, closed: mpsc::Sender<()>) {
        let (parked, backlog, refused) = {
            let mut table = self.table();
            table.closed = true;
            table.timers.clear();
            table.looks.clear();
            table.roused.clear();
            (
                std::mem::take(&mut table.parked),
                std::mem::take(&mut table.backlog),
                std::mem::take(&mut table.refused),
            )
        };
        drop(closed);
        let mut jobs: Vec<Job> = Vec::new();
        for (key, entry) in parked {
            self.unwatch(key, &entry);
            jobs.push(Box::new(move || (entry.task)(Reason::Finished)));
        }
        jobs.extend(backlog.into_values().map(|deferred| deferred.job));
        jobs.extend(refused.into_iter().map(|(_, job)| job));
        // Whoever gets a thread does not wait for one that has none.
        let left: Vec<Job> = jobs
            .into_iter()
            .filter_map(|job| {
                let (job, _) = self.threads.submit(job).err()?;
                Some(job)
            })
            .collect();
        for job in left {
            // What panics takes nobody else along: its connection reports it.
            contain(job);
        }
    }

    /// Until the poller is done. The `keys` of a round that panics are kept: the
    /// system names each only once. The sleep of the clock is not: it may be what has panicked.
    fn watch(self: &Arc<Self>, keys: &mut Vec<u64>, waits: &mut Failing) {
        let waker = Waker::from(Arc::new(Stir(Arc::downgrade(self))));
        let mut timer = Timer::new(Arc::clone(&self.clock), waker);
        let mut left = |next: Until| timer.wait(next.clock).left(next.system).unwrap_or_default();
        while let Some(next) = self.plan(false) {
            let timeout = if keys.is_empty() {
                left(next)
            } else {
                Duration::ZERO
            };
            match self.sys.wait(keys, timeout) {
                Ok(()) => {
                    let waited = Streak::Wait(WaitsFor::Connections);
                    if let Some(event) = waits.succeeded(waited) {
                        self.events().emit(event);
                    }
                }
                // It says nothing of the next wait. Whatever is due is due all the same.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.wait_failed(waits, error);
                    // Even a permanent wait failure must leave this worker serving
                    // deadlines and notifications for already parked connections.
                    // Back off to avoid spinning while readiness is unavailable.
                    let Some(next) = self.plan(true) else {
                        return;
                    };
                    self.rung.wait(left(next));
                }
            }
            // Asked before anybody is claimed. What falls due from here on is
            // found in the next round.
            let now = self.now();
            for key in keys.drain(..) {
                self.ready(key, now);
            }
            self.run_due(now);
        }
    }

    fn wait_failed(&self, waits: &mut Failing, error: io::Error) {
        if waits.failed() {
            let waits_for = WaitsFor::Connections;
            self.events()
                .emit(ListenerEvent::PollWaitFailed { waits_for, error });
        }
    }

    /// A notification may have claimed the registration since the system
    /// returned this key. A new socket watch tolerates spurious readiness,
    /// but an old event must never bypass a retry delay or an application wait.
    fn ready(&self, key: u64, now: Now) {
        if let Some(parked) = self.take_if(key, Parked::watched) {
            self.dispatch(parked, Reason::Ready, now);
        }
    }

    /// Run what is due at `now`, and try again what found no thread.
    fn run_due(&self, now: Now) {
        let (expired, backlog) = {
            let mut table = self.table();
            table.next = None;
            let mut expired = Vec::new();
            // Forgotten here, and not once they have run: another stop may come
            // meanwhile, and whoever parks again has heard of this one.
            if std::mem::take(&mut table.stopping) {
                let everybody: Vec<u64> = table.parked.keys().copied().collect();
                for key in everybody {
                    let parked = table.claim(key).expect("just seen");
                    expired.push(((key, parked), Reason::Stopping));
                }
            }
            let mut backlog = Vec::new();
            loop {
                let first = |list: &BTreeSet<(Instant, Due)>, now| {
                    let (at, due) = list.first().copied()?;
                    (at <= now).then_some(due)
                };
                let (due, reason) = if let Some(due) = first(&table.timers, now.clock) {
                    (due, Reason::Expired)
                } else if let Some(due) = first(&table.looks, now.system) {
                    (due, Reason::Ready)
                } else {
                    break;
                };
                match due {
                    Due::Parked(key) => {
                        let parked = table.claim(key).expect("only the parked are listed");
                        expired.push(((key, parked), reason));
                    }
                    Due::Deferred(serial) => {
                        backlog.push(table.undefer(serial).expect("listed as it is deferred"));
                    }
                }
            }
            for key in std::mem::take(&mut table.roused) {
                if table.parked.get(&key).is_some_and(|parked| parked.roused) {
                    let parked = table.claim(key).expect("just seen");
                    expired.push(((key, parked), Reason::Notified));
                }
            }
            (expired, backlog)
        };
        // Without the lock, which whoever ends the server waits for.
        for ((key, parked), reason) in expired {
            self.unwatch(key, &parked);
            self.dispatch(parked, reason, now);
        }
        for Deferred { times, job } in backlog {
            self.attempt(times, job, now);
        }
    }
}

#[cfg(test)]
#[test]
fn web_diagnostics_reach_the_observer() {
    use straumr_diagnostics::{Event, set_observer};
    thread_local! {
        static EVENTS: std::cell::RefCell<Vec<Event>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    set_observer(|event| match event {
        Event::ServerPollRegistrationFailed { .. }
        | Event::ServerPollWaitFailed { .. }
        | Event::ServerPathLockUnavailable { .. }
        | Event::ServerSocketCleanupFailed { .. }
        | Event::ServerEvicted { .. }
        | Event::ServerRequestTimeout { .. } => {
            EVENTS.with(|events| events.borrow_mut().push(event));
        }
        _ => {}
    })
    .expect("only observer in the unit test binary");
    let kind = io::ErrorKind::WouldBlock;
    let poller = Poller::idle(crate::clock::system(), Threads::default(), Duration::ZERO).unwrap();
    let events = poller.events();
    events.emit(ListenerEvent::PollRegistrationFailed {
        id: 42,
        listener: 5,
        error: kind.into(),
    });
    let mut waits = Failing::default();
    for _ in 0..2 {
        poller.wait_failed(&mut waits, kind.into());
    }
    let server = 0;
    let connection = |id, listener| straumr_diagnostics::ServerConnection {
        server,
        id,
        listener,
    };
    let expected = vec![
        Event::ServerPollRegistrationFailed {
            connection: connection(42, 5),
            kind,
        },
        Event::ServerPollWaitFailed {
            server,
            waits_for: WaitsFor::Connections,
            kind,
        },
    ];
    #[cfg(unix)]
    let expected = {
        let error = io::Error::from(kind);
        let scratch = straumr_test_support::Scratch::new("unlocked");
        // It cannot be opened as a file.
        let lock = scratch.path().join(".s.sock.straumr-lock");
        std::fs::create_dir(&lock).unwrap();
        let kind = io::ErrorKind::IsADirectory;
        drop(super::local::bind(scratch.path().join("s.sock")).unwrap());
        super::local::cleanup_failed(&error);
        let mut events = expected;
        // Once to bind the path and once to remove it.
        events.extend([Event::ServerPathLockUnavailable { kind }; 2]);
        events.push(Event::ServerSocketCleanupFailed { kind: error.kind() });
        events
    };
    #[cfg(feature = "tokio")]
    let expected = {
        let mut app = super::App::default();
        app.request_timeout(Duration::ZERO);
        let mut request = super::Request::build(crate::Method::GET, "/")
            .header("host", "a")
            .body("")
            .unwrap();
        (request.info.id, request.info.listener) = (7, 2);
        let reply = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(app.call(request));
        assert!(reply.timed_out());
        assert_eq!(reply.response().status(), 503);
        super::runtime::evict_idle_connection();
        let mut events = expected;
        events.push(Event::ServerRequestTimeout { id: 7, listener: 2 });
        events.push(Event::ServerEvicted {
            connection: connection(1, 3),
        });
        events
    };
    EVENTS.with(|events| assert_eq!(*events.borrow(), expected));
}

/// Ends the poller when it is dropped, also by a panic. It waits until everybody
/// parked is in the hands of the poller's thread, and not for what becomes of
/// them: their last run may drop what is the application's, which may wait for
/// this very thread.
pub(crate) struct Watcher {
    poller: Arc<Poller>,
    closing: mpsc::Receiver<()>,
    /// The poller can have something to report until it has closed. It has no hold of the
    /// channel itself, since whoever is left may know it for longer.
    _open: Hold,
}
impl Drop for Watcher {
    fn drop(&mut self) {
        self.poller.finish();
        let _closed = self.closing.recv();
    }
}

core::cfg_select! {
    any(target_os = "linux", target_os = "android") => {
        mod epoll;
        use epoll as sys;
        #[cfg(test)]
        mod fallback;
    }
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ) => {
        mod kqueue;
        use kqueue as sys;
        #[cfg(test)]
        mod fallback;
    }
    _ => {
        mod fallback;
        use fallback as sys;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::endpoint::fill;
    use crate::clock::system;
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        thread,
    };
    use straumr_test_support::{AskedClock, HandClock, Peer};

    /// A poller that goes wrong fails the test, and does not hold it up.
    const LIMIT: Duration = Duration::from_secs(5);

    fn tcp(socket: &Endpoint) -> &TcpStream {
        match socket {
            Endpoint::Tcp(socket, _) => socket,
            #[cfg(unix)]
            Endpoint::Unix(_) => unreachable!("there are only TCP sockets here"),
        }
    }
    fn until(end: Instant) -> Times {
        Times {
            wake: None,
            end: Some(end),
            look: None,
        }
    }
    fn pair() -> (Peer, Endpoint) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Peer::connect(listener.local_addr().unwrap(), LIMIT);
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        (
            client,
            Endpoint::Tcp(Arc::new(server), crate::blocking::endpoint::Security::Plain),
        )
    }

    macro_rules! backend {
        ($name:ident, $sys:ty) => {
            #[test]
            fn $name() {
                let sys = <$sys>::new().unwrap();
                let (mut client, socket) = pair();
                let (_quiet, other) = pair();
                sys.add(&socket, 7, Interest::Input).unwrap();
                sys.add(&other, 8, Interest::Input).unwrap();
                let mut keys = Vec::new();
                // Rings and quiet sockets are not reported.
                sys.ring();
                sys.wait(&mut keys, Duration::from_millis(20)).unwrap();
                sys.wait(&mut keys, Duration::from_millis(20)).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                client.write_all(b"x").unwrap();
                let end = Instant::now() + Duration::from_secs(5);
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [7]);
                // Deleted, it stays quiet though its input is unread.
                sys.delete(&socket, 7, Interest::Input);
                keys.clear();
                sys.wait(&mut keys, Duration::from_millis(20)).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                // Added again, it is reported again.
                sys.add(&socket, 9, Interest::Input).unwrap();
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [9]);
                sys.delete(&socket, 9, Interest::Input);
                keys.clear();
                // A full socket is not reported for its unread input, nor for
                // the end of it.
                client.shutdown(std::net::Shutdown::Write).unwrap();
                fill(tcp(&socket));
                let end = Instant::now() + LIMIT;
                sys.add(&socket, 10, Interest::Room).unwrap();
                sys.ring();
                for _ in 0..2 {
                    sys.wait(&mut keys, Duration::from_millis(20)).unwrap();
                }
                assert!(keys.is_empty(), "{keys:?}");
                let reading = thread::spawn(move || {
                    std::io::copy(&mut client, &mut std::io::sink()).unwrap();
                });
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [10]);
                sys.delete(&socket, 10, Interest::Room);
                // Whichever comes first of the two, and nothing once deleted.
                for (input, room) in [(true, true), (false, true), (true, false)] {
                    let both = Interest::Duplex { input, room };
                    keys.clear();
                    sys.add(&socket, 11, both).unwrap();
                    while keys.is_empty() && Instant::now() < end {
                        sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                    }
                    assert!(keys.contains(&11) && keys.iter().all(|key| *key == 11));
                    sys.delete(&socket, 11, both);
                }
                keys.clear();
                sys.wait(&mut keys, Duration::from_millis(20)).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                socket.shutdown(std::net::Shutdown::Write).unwrap();
                reading.join().unwrap();
            }
        };
    }
    /// Registering takes no event from whoever waits, which would never see
    /// it again: it comes once.
    #[test]
    fn a_change_takes_no_event_along() {
        let sys = sys::Sys::new().unwrap();
        let (mut client, ready) = pair();
        let (_quiet, other) = pair();
        sys.add(&ready, 7, Interest::Input).unwrap();
        client.write_all(b"x").unwrap();
        // Peeking leaves it there.
        let socket = tcp(&ready);
        let end = Instant::now() + Duration::from_secs(5);
        while socket.peek(&mut [0]).is_err() {
            assert!(Instant::now() < end, "it never arrives");
            thread::yield_now();
        }
        for _ in 0..3 {
            sys.add(&other, 8, Interest::Input).unwrap();
            sys.delete(&other, 8, Interest::Input);
        }
        let mut keys = Vec::new();
        while keys.is_empty() && Instant::now() < end {
            sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
        }
        assert_eq!(keys, [7]);
    }

    /// Also one whose own time has long passed, and one nobody watches.
    #[test]
    fn whoever_is_hurried_runs_on_a_thread_of_the_server() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        for interest in [Interest::Input, Interest::Room, Interest::Later] {
            let (_peer, socket) = pair();
            if interest == Interest::Room {
                fill(tcp(&socket));
            }
            let tx = tx.clone();
            let task = Box::new(move |_| tx.send(thread::current().id()).unwrap());
            let end = until(Instant::now() + Duration::from_secs(60));
            poller.park(1, socket, interest, end, task);
            poller.hurry(1);
            let ran = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_ne!(ran, thread::current().id());
            assert!(poller.table().timers.is_empty());
        }
        poller.hurry(1);
        assert!(poller.table().roused.is_empty());
        drop(watcher);

        // Without the watcher, to see what is left in the table.
        let poller = Arc::new(Poller {
            clock: system(),
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        let (_peer, socket) = pair();
        let past = Instant::now();
        poller.park(1, socket, Interest::Later, until(past), Box::new(drop));
        poller.hurry(1);
        assert_eq!(poller.table().roused, [1]);
        poller.forget(1);
        assert!(poller.table().timers.is_empty());
        poller.finish();
    }

    /// Only a wait for room in a Unix socket is cut into steps. An earlier wake stays, the
    /// end is not touched, and nothing is left once the connection is claimed.
    #[cfg(unix)]
    #[test]
    fn a_wait_for_room_in_a_unix_socket_is_looked_at_again() {
        // It stands still, which does not keep anybody from looking.
        let clock = HandClock::new();
        let poller = Arc::new(Poller {
            clock: clock.handle(),
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        let (near, _far) = std::os::unix::net::UnixStream::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        let unix = Endpoint::Unix(Arc::new(near));
        let (_peer, tcp) = pair();
        let both = |room| Interest::Duplex { input: true, room };
        let start = clock.time();
        let end = Some(start + LIMIT);
        for (socket, interest, steps) in [
            (&unix, Interest::Room, true),
            (&unix, both(true), true),
            (&unix, both(false), false),
            (&unix, Interest::Input, false),
            // It is looked at in any case.
            (&unix, Interest::Later, false),
            (&tcp, Interest::Room, false),
        ] {
            for wake in [None, Some(start), Some(start + LIMIT)] {
                let look = None;
                let times = Times { wake, end, look };
                let before = Instant::now();
                poller.park(1, socket.clone(), interest, times, Box::new(drop));
                let parked = poller.take_if(1, |_| true).unwrap();
                assert_eq!((parked.times.wake, parked.times.end), (wake, end));
                let sample = |at| at - before < LIMIT;
                assert_eq!(parked.times.look.is_some_and(sample), steps, "{interest:?}");
                let table = poller.table();
                assert!(table.timers.is_empty() && table.looks.is_empty());
            }
        }
        poller.finish();
    }

    backend!(native_backend, sys::Sys);
    backend!(poll_backend, fallback::Sys);

    #[test]
    fn stale_readiness_cannot_end_a_retry_pause_or_an_application_wait() {
        let poller = Arc::new(Poller {
            clock: system(),
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        let (mut peer, socket) = pair();
        peer.write_all(b"x").unwrap();
        for interest in [
            Interest::Later,
            Interest::Called,
            Interest::Duplex {
                input: false,
                room: false,
            },
        ] {
            poller.park(
                1,
                socket.clone(),
                Interest::Input,
                Times::default(),
                Box::new(drop),
            );
            let mut keys = Vec::new();
            let start = Instant::now();
            while keys.is_empty() {
                assert!(start.elapsed() < LIMIT);
                poller.sys.wait(&mut keys, LIMIT).unwrap();
            }
            // Another thread claims the task and parks again before the
            // watcher gets to this entry in its batch.
            assert!(poller.notify(1));
            let serial = poller.park(
                1,
                socket.clone(),
                interest,
                Times::default(),
                Box::new(drop),
            );
            poller.ready(keys[0], poller.now());
            assert_eq!(poller.parked(), 1, "{interest:?}");
            poller.recall(1, serial);
        }
        poller.finish();
    }

    #[test]
    fn readiness_and_notification_claim_a_parked_task_once() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (mut client, socket) = pair();
        let (sent, received) = mpsc::channel();
        poller.park(
            1,
            socket.clone(),
            Interest::Input,
            Times::default(),
            Box::new(move |reason| sent.send(reason).unwrap()),
        );
        let ready = std::sync::Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                ready.wait();
                poller.notify(1);
            });
            ready.wait();
            client.write_all(b"x").unwrap();
        });
        let reason = received.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(reason, Reason::Ready | Reason::Notified));
        assert!(!poller.notify(1));
        let (sent, received) = mpsc::channel();
        poller.park(
            2,
            socket,
            Interest::Input,
            Times::default(),
            Box::new(move |reason| sent.send(reason).unwrap()),
        );
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            Reason::Ready
        );
        drop(watcher);
    }

    #[test]
    fn parks_expires_notifies_and_stops() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let task = |tx: mpsc::Sender<(u64, Reason)>, key| -> Task {
            Box::new(move |why| tx.send((key, why)).unwrap())
        };
        let (mut client, socket) = pair();
        let (_c2, quiet) = pair();
        let (_c3, late) = pair();
        let soon = Instant::now() + Duration::from_millis(30);
        poller.park(
            1,
            socket,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 1),
        );
        poller.park(
            2,
            quiet.clone(),
            Interest::Input,
            until(soon),
            task(tx.clone(), 2),
        );
        poller.park(
            3,
            late,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 3),
        );
        client.write_all(b"x").unwrap();
        let mut got = [
            rx.recv_timeout(LIMIT).unwrap(),
            rx.recv_timeout(LIMIT).unwrap(),
        ];
        got.sort_by_key(|g| g.0);
        assert_eq!(got, [(1, Reason::Ready), (2, Reason::Expired)]);
        assert!(Instant::now() >= soon);
        assert!(poller.notify(3));
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (3, Reason::Notified));
        assert!(!poller.notify(3));
        poller.park(
            4,
            quiet,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 4),
        );
        poller.stopping();
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (4, Reason::Stopping));
        // The end is the last anybody hears, whoever comes after it at once.
        let (_c5, left) = pair();
        poller.park(
            5,
            left,
            Interest::Input,
            Times::default(),
            task(tx.clone(), 5),
        );
        drop(watcher);
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (5, Reason::Finished));
        let (_c6, late) = pair();
        poller.park(6, late, Interest::Input, Times::default(), task(tx, 6));
        assert_eq!(rx.try_recv(), Ok((6, Reason::Finished)));
    }

    /// Only one that waits for that, once for each registration, and never on
    /// the thread that calls.
    #[test]
    fn whoever_is_roused_runs_on_a_thread_of_the_server() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        // A peer that has gone would be a reason to run as well.
        let (_peer, socket) = pair();
        let park = |interest| {
            let tx = tx.clone();
            let task = Box::new(move |why| tx.send((why, thread::current().id())).unwrap());
            poller.park(1, socket.clone(), interest, Times::default(), task);
        };
        poller.rouse(1);
        for _ in 0..3 {
            park(Interest::Called);
            assert!(!poller.notify(1));
            poller.forget(1);
            for _ in 0..100 {
                poller.rouse(1);
            }
            let (why, ran) = rx.recv_timeout(LIMIT).unwrap();
            assert_eq!(why, Reason::Notified);
            assert_ne!(ran, thread::current().id());
        }
        // One with a socket to wait for as well hears both, whatever that says.
        for (input, room) in [(false, false), (true, false)] {
            for ring in [true, false] {
                park(Interest::Duplex { input, room });
                if ring {
                    assert!(poller.notify(1));
                } else {
                    poller.rouse(1);
                }
                assert!(rx.recv_timeout(LIMIT).is_ok());
            }
        }
        park(Interest::Later);
        poller.rouse(1);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(watcher);

        // Without the watcher, to see what is left in the table.
        let poller = Arc::new(Poller {
            clock: system(),
            threads: Threads::default(),
            retry: Duration::from_secs(60),
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        let (_peer, socket) = pair();
        poller.park(
            1,
            socket,
            Interest::Called,
            Times::default(),
            Box::new(drop),
        );
        assert!(poller.table().timers.is_empty());
        for _ in 0..100 {
            poller.rouse(1);
        }
        assert_eq!(poller.table().roused, [1]);
        let now = Instant::now();
        assert_eq!(poller.table().due(now, None).system, Some(now));
        poller.finish();
    }

    /// A ring is for a connection that waits for input. The rest is for the
    /// registration that is meant, or for one that waits for room.
    #[test]
    fn a_registration_is_claimed_only_by_whoever_means_it() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
        let (tx, rx) = mpsc::channel();
        let park = |interest| {
            // Later is not looked at for a minute, whatever room there is.
            let (_peer, socket) = pair();
            let tx = tx.clone();
            let task = Box::new(move |why| tx.send(why).unwrap());
            poller.park(1, socket, interest, Times::default(), task)
        };
        let old = park(Interest::Later);
        assert!(!poller.notify(1));
        poller.recall(1, old + 1);
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        poller.recall(1, old);
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), Reason::Notified);
        let new = park(Interest::Later);
        poller.recall(1, old);
        assert!(poller.table().parked[&1].serial == new);
        poller.forget(1);
        assert!(poller.table().parked.is_empty());
        let (_peer, socket) = pair();
        poller.park(1, socket, Interest::Input, Times::default(), Box::new(drop));
        poller.forget(1);
        assert!(poller.notify(1));
        drop(watcher);
        assert!(rx.try_recv().is_err());
    }

    /// The clock is the application's, and stops the server wherever it is
    /// asked. That needs the table.
    #[test]
    fn the_poller_never_calls_the_clock_under_its_table_lock() {
        use std::{cell::Cell, sync::OnceLock};
        static POLLER: OnceLock<Arc<Poller>> = OnceLock::new();
        thread_local! {
            static INSIDE: Cell<bool> = const { Cell::new(false) };
        }
        let clock = AskedClock::new(|| {
            // To run what is parked, the poller asks again.
            if let Some(poller) = POLLER.get()
                && !INSIDE.replace(true)
            {
                poller.stopping();
                INSIDE.set(false);
            }
        });
        let poller = Arc::new(Poller {
            clock,
            threads: Threads::default(),
            retry: Duration::from_millis(1),
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        assert!(POLLER.set(Arc::clone(&poller)).is_ok());
        let (done, waits) = mpsc::channel();
        thread::spawn(move || {
            let (closed, closing) = mpsc::channel();
            let watching = Arc::clone(&poller);
            thread::spawn(move || watching.run(closed));
            let watcher = Watcher {
                poller: Arc::clone(&poller),
                closing,
                _open: poller.events().hold(),
            };
            let (tx, rx) = mpsc::channel();
            for interest in [Interest::Input, Interest::Later] {
                let (_peer, socket) = pair();
                let tx = tx.clone();
                let task = Box::new(move |_| tx.send(()).unwrap());
                poller.park(1, socket, interest, until(Instant::now()), task);
                poller.hurry(1);
                rx.recv_timeout(LIMIT).unwrap();
            }
            // Whether or not the watcher has come to any of it.
            for failed in [false, true] {
                assert!(poller.plan(failed).is_some());
            }
            poller.run_due(poller.now());
            drop(watcher);
            assert!(poller.plan(true).is_none());
            done.send(()).unwrap();
        });
        waits.recv_timeout(LIMIT * 2).expect("it waits for itself");
    }

    /// The system names a socket once, and that is not lost with the panic.
    #[test]
    fn a_clock_that_panics_costs_a_pause_and_nobody_the_poller() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        static PANICS: AtomicU32 = AtomicU32::new(0);
        let clock = AskedClock::new(|| {
            let watches = thread::current().name() == Some("straumr-poll");
            let panics = || PANICS.try_update(SeqCst, SeqCst, |n| n.checked_sub(1));
            assert!(!watches || panics().is_err(), "test clock panic");
        });
        let (poller, watcher) =
            Poller::start(clock, Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let (mut client, socket) = pair();
        for panics in 1..=3 {
            let sent = tx.clone();
            let task = Box::new(move |why| sent.send(why).unwrap());
            poller.park(1, socket.clone(), Interest::Input, Times::default(), task);
            // The watcher waits by now, or is about to.
            thread::sleep(Duration::from_millis(20));
            PANICS.store(panics, SeqCst);
            client.write_all(b"x").unwrap();
            assert_eq!(rx.recv_timeout(LIMIT), Ok(Reason::Ready));
            std::io::Read::read_exact(&mut tcp(&socket), &mut [0]).unwrap();
            PANICS.store(0, SeqCst);
        }
        drop(watcher);
    }

    /// Without a thread for any of them, and while one takes its time.
    #[test]
    fn the_end_leaves_nobody_behind_and_waits_for_nobody() {
        for unwinds in [false, true] {
            let threads = Threads::default();
            threads.set_barren(true);
            let retry = Duration::from_secs(60);
            let (poller, watcher) = Poller::start(system(), threads, retry).unwrap();
            let (tx, rx) = mpsc::channel();
            let (go, held) = mpsc::channel::<()>();
            // One that was called, and has a panic coming, and one still parked.
            let (_peer, socket) = pair();
            let sent = tx.clone();
            let task = Box::new(move |why| {
                held.recv_timeout(LIMIT).unwrap();
                sent.send(why).unwrap();
                panic!("test panic of a connection");
            });
            poller.park(1, socket, Interest::Input, Times::default(), task);
            assert!(poller.notify(1));
            let (_other, socket) = pair();
            let task = Box::new(move |why| {
                assert!(!thread::panicking());
                tx.send(why).unwrap();
            });
            poller.park(2, socket, Interest::Input, Times::default(), task);
            let left = Arc::downgrade(&poller);
            let ends = move || {
                let _watcher = watcher;
                assert!(!unwinds, "test panic of a listener");
            };
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(ends));
            assert_eq!(ended.is_err(), unwinds);
            drop(poller);
            go.send(()).unwrap();
            // The first may have been claimed before the end, or not.
            let told = [rx.recv_timeout(LIMIT), rx.recv_timeout(LIMIT)];
            assert!(told.iter().all(Result::is_ok), "{told:?}");
            assert!(told.contains(&Ok(Reason::Finished)), "{told:?}");
            let start = Instant::now();
            while left.strong_count() > 0 {
                assert!(start.elapsed() < LIMIT, "the poller goes on");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// A ring that comes before the pause ends it too, and only one.
    #[test]
    fn a_pause_misses_no_ring() {
        let rung = Rung::default();
        rung.ring();
        let start = Instant::now();
        rung.wait(LIMIT);
        assert!(start.elapsed() < LIMIT);
        rung.clear();
        let short = Duration::from_millis(20);
        let start = Instant::now();
        rung.wait(short);
        assert!(start.elapsed() >= short);
    }

    #[test]
    fn a_wait_always_ends_when_the_table_says() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        // Nobody has parked yet. A time further away than what is noted
        // here wakes nobody up, so there is none.
        let start = Instant::now();
        let next = loop {
            if let Some(next) = poller.table().next {
                break next;
            }
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::yield_now();
        };
        assert_eq!((next.clock, next.system), (Deadline::NEVER, None));
        drop(watcher);
    }

    /// The system refuses what cannot be polled. Such a connection is looked
    /// at now and then, and whoever wants it finds it meanwhile.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_socket_nobody_watches_is_looked_at_in_turn() {
        const RETRY: Duration = Duration::from_millis(40);
        // Epoll takes the same descriptor only once.
        let refused = |poller: &Poller| {
            let (peer, socket) = pair();
            poller.sys.add(&socket, 99, Interest::Input).unwrap();
            (peer, socket)
        };
        let (poller, watcher) = Poller::start(system(), Threads::default(), RETRY).unwrap();
        let (tx, rx) = mpsc::channel();
        let (_peer, socket) = refused(&poller);
        let sent = tx.clone();
        let start = Instant::now();
        let task = Box::new(move |why| sent.send((why, start.elapsed())).unwrap());
        poller.park(
            1,
            socket,
            Interest::Input,
            until(start + Duration::from_secs(60)),
            task,
        );
        let (why, after) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(why == Reason::Ready && after >= RETRY, "{why:?} {after:?}");
        drop(watcher);

        let (poller, watcher) =
            Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
        for (key, reason) in [
            (1, Reason::Notified),
            (2, Reason::Stopping),
            (3, Reason::Expired),
        ] {
            let (_peer, socket) = refused(&poller);
            let tx = tx.clone();
            let end = Instant::now() + Duration::from_millis(if key == 3 { 20 } else { 30_000 });
            let task = Box::new(move |why| tx.send((why, Duration::ZERO)).unwrap());
            poller.park(key, socket, Interest::Input, until(end), task);
            match key {
                1 => assert!(poller.notify(1)),
                2 => poller.stopping(),
                _ => {}
            }
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().0, reason);
            assert!(poller.table().timers.is_empty());
        }
        drop(watcher);
    }

    /// A connection that was not given to the system says nothing of the streak, and the
    /// channel is open until the poller has closed, whoever else still knows it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn refused_sockets_are_told_once_per_streak() {
        let (tx, events) = mpsc::sync_channel(8);
        let sink = crate::EventSink::new(tx);
        let threads = Threads::of_server(Duration::ZERO, sink.weak());
        let (poller, watcher) =
            Poller::start(system(), threads.clone(), Duration::from_secs(60)).unwrap();
        drop(sink);
        // Epoll takes the same descriptor only once.
        let (_peer, refused) = pair();
        poller.sys.add(&refused, 99, Interest::Input).unwrap();
        let (_other, taken) = pair();
        let park = |key, socket: &Endpoint, interest| {
            let task = Box::new(drop);
            let key = Key {
                id: key,
                listener: 9,
            };
            poller.park(key, socket.clone(), interest, Times::default(), task);
        };
        park(1, &refused, Interest::Input);
        park(2, &taken, Interest::Called);
        park(3, &taken, Interest::Later);
        park(4, &refused, Interest::Input);
        park(5, &taken, Interest::Input);
        park(6, &refused, Interest::Input);
        for expected in [1, 6] {
            match events.try_recv().unwrap() {
                ListenerEvent::PollRegistrationFailed {
                    id,
                    listener,
                    error,
                } => {
                    assert_eq!((id, listener), (expected, 9));
                    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(events.try_recv().unwrap_err(), mpsc::TryRecvError::Empty);
        drop(watcher);
        let end = events.try_recv().unwrap_err();
        assert_eq!(end, mpsc::TryRecvError::Disconnected);
        drop(threads);
    }

    /// The wait in progress holds the sockets it began with.
    #[test]
    fn a_connection_taken_from_the_fallback_can_be_closed() {
        let sys = fallback::Sys::new().unwrap();
        let (mut peer, socket) = pair();
        sys.add(&socket, 7, Interest::Input).unwrap();
        // The bell has rung for that, so this wait does not last.
        sys.wait(&mut Vec::new(), Duration::from_secs(5)).unwrap();
        thread::scope(|scope| {
            let waiting = scope.spawn(|| sys.wait(&mut Vec::new(), Duration::from_secs(60)));
            while !sys.is_waiting() {
                assert!(!waiting.is_finished(), "nothing ended it");
                thread::yield_now();
            }
            sys.delete(&socket, 7, Interest::Input);
            drop(socket);
            assert_eq!(std::io::Read::read(&mut peer, &mut [0]).unwrap(), 0);
            waiting.join().unwrap().unwrap();
        });
        assert!(!sys.is_waiting());
    }

    /// What is to be looked at comes by the system's time, and what is up by that of the clock,
    /// which nobody but its own sleep tells the watcher of.
    #[test]
    fn a_poller_on_a_clock_that_stands_still_looks_and_expires() {
        const HOUR: Duration = Duration::from_secs(3600);
        let clock = HandClock::new();
        let (poller, watcher) = Poller::start(
            clock.handle(),
            Threads::default(),
            crate::DEFAULT_POLL_RETRY,
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        let end = Some(clock.time() + HOUR);
        for (key, look) in [(1, Some(Instant::now())), (2, None)] {
            let (peer, socket) = pair();
            let times = Times {
                wake: None,
                end,
                look,
            };
            let tx = tx.clone();
            let task = move |why| {
                drop(peer);
                tx.send((key, why)).unwrap();
            };
            poller.park(key, socket, Interest::Input, times, Box::new(task));
        }
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (1, Reason::Ready));
        straumr_test_support::eventually("a sleep of the watcher", || clock.waits(HOUR));
        assert_eq!(poller.parked(), 1);
        clock.advance(HOUR);
        assert_eq!(rx.recv_timeout(LIMIT).unwrap(), (2, Reason::Expired));
        drop(watcher);
    }

    #[test]
    fn unrelated_events_do_not_retry_a_failed_dispatch_early() {
        let clock = HandClock::new();
        let poller = Arc::new(Poller {
            clock: clock.handle(),
            threads: Threads::default(),
            retry: Duration::from_secs(10),
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        let start = poller.now();
        let (tx, rx) = mpsc::channel();
        poller.threads.set_barren(true);
        for (id, times) in [
            (1, Times::default()),
            (2, until(start.clock + Duration::from_secs(4))),
        ] {
            let tx = tx.clone();
            let job: Job = Box::new(move || tx.send(id).unwrap());
            assert!(poller.submit(times, job).is_none());
        }
        poller.plan(false);
        poller.threads.set_barren(false);
        for second in [1, 4, 9, 10] {
            // The first looks at the system's time alone, a little after the start.
            let passed = Duration::from_secs(second);
            let system = if second == 10 { passed * 2 } else { passed };
            poller.run_due(Now {
                clock: start.clock + passed,
                system: start.system + system,
            });
            match second {
                4 => assert_eq!(rx.recv_timeout(LIMIT).unwrap(), 2),
                10 => assert_eq!(rx.recv_timeout(LIMIT).unwrap(), 1),
                _ => assert_eq!(
                    poller.table().backlog.len(),
                    if second == 1 { 2 } else { 1 }
                ),
            }
        }
        poller.finish();
    }

    #[test]
    fn a_failed_dispatch_keeps_the_times_still_ahead() {
        const HOUR: Duration = Duration::from_secs(3600);
        let threads = Threads::default();
        threads.set_barren(true);
        // Without its thread, so that nobody empties the backlog.
        let poller = Arc::new(Poller {
            clock: HandClock::new().handle(),
            threads,
            retry: HOUR * 2,
            sys: sys::Sys::new().unwrap(),
            table: Lock::default(),
            rung: Rung::default(),
        });
        let now = poller.now();
        let end = Some(now.clock + HOUR);
        let times = Times {
            wake: Some(now.clock),
            end,
            look: Some(now.system),
        };
        poller.attempt(times, Box::new(|| {}), now);
        poller.plan(false);
        let left = |poller: &Poller| {
            let table = poller.table();
            let (_, deferred) = table.backlog.first_key_value().unwrap();
            assert_eq!(table.backlog.len(), 1);
            deferred.times
        };
        // The look is the usual retry by now.
        let times = left(&poller);
        assert_eq!((times.wake, times.end), (None, end));
        assert!(times.look.unwrap() > now.system + HOUR);
        let due = poller.table().due(now.system, None);
        assert_eq!(due.clock, Deadline::at(now.clock + HOUR));
        assert_eq!(due.system, times.look);
        // Tried after its end as well, it gets the usual retry alone.
        let later = Now {
            clock: now.clock + HOUR * 2,
            ..now
        };
        poller.run_due(later);
        poller.plan(false);
        let times = left(&poller);
        assert_eq!((times.wake, times.end), (None, None));
        assert!(times.look.unwrap() > now.system + HOUR);
        assert_eq!(poller.table().due(now.system, None).clock, Deadline::NEVER);
    }

    #[test]
    fn parking_again_and_again_leaves_one_timer() {
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let (_client, socket) = pair();
        let late = until(Instant::now() + Duration::from_secs(3600));
        for _ in 0..100 {
            poller.park(1, socket.clone(), Interest::Input, late, Box::new(drop));
            assert_eq!(poller.table().timers.len(), 1);
            assert!(poller.notify(1));
            assert!(poller.table().timers.is_empty());
        }
        drop(watcher);
    }
}
